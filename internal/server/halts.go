package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/engine"
)

// The kill switch. A halt covers an org, a cluster, an agent or a scenario. While one is active nothing it covers
// is created, approved, scheduled or leased (hf_halted, checked in the same statements), and covered work in
// flight is aborted; runners learn within a poll interval through the /runner/v1/halt long-poll and cancel.
// Level 2 also revokes the runner tokens in scope; level 3 also tells guards to deny every tool call.
// Resuming is a separate, four-eyes action.

type Halt struct {
	ID                string          `db:"id" json:"id"`
	ScopeKind         string          `db:"scope_kind" json:"scope_kind"`
	ScopeID           string          `db:"scope_id" json:"scope_id"`
	ScopeName         string          `db:"scope_name" json:"scope_name"`
	Level             int             `db:"level" json:"level"`
	Reason            string          `db:"reason" json:"reason"`
	Via               string          `db:"via" json:"via"`
	Drill             bool            `db:"drill" json:"drill"`
	HaltedBy          string          `db:"halted_by" json:"halted_by"`
	HaltedAt          time.Time       `db:"halted_at" json:"halted_at"`
	RunsAborted       int             `db:"runs_aborted" json:"runs_aborted"`
	ResumeRequestedBy *string         `db:"resume_requested_by" json:"resume_requested_by"`
	ResumeRequestedAt *time.Time      `db:"resume_requested_at" json:"resume_requested_at"`
	ResumeReason      *string         `db:"resume_reason" json:"resume_reason"`
	ResumedAt         *time.Time      `db:"resumed_at" json:"resumed_at"`
	ResumedBy         *string         `db:"resumed_by" json:"resumed_by"`
	ResumeApprovedBy  *string         `db:"resume_approved_by" json:"resume_approved_by"`
	Active            bool            `db:"active" json:"active"`
	Acks              json.RawMessage `db:"acks" json:"acks"`
	Report            json.RawMessage `db:"report" json:"report"`
	// RevokedClusters are the clusters whose runner credentials this (level 2+) halt revoked, with whether each
	// still needs re-enrolment: {cluster_id, cluster_name, needs_reenroll, enrolled}.
	RevokedClusters json.RawMessage `db:"revoked_clusters" json:"revoked_clusters"`
	// Revocations are the credential revocations this halt queued (revoke_on_halt; revoke.go): {containment_id,
	// target_name, target_kind, action, dry_run, status queued|done|would_revoke|failed, error, signature, detail}.
	Revocations json.RawMessage `db:"revocations" json:"revocations"`
	// RevocationSkipped: why this level 2+ halt revoked no credentials although revoke_on_halt is on
	RevocationSkipped *string `db:"revocation_skipped" json:"revocation_skipped"`
}

const haltSelect = `SELECT h.id::text, h.scope_kind, h.scope_id, h.scope_name, h.level, h.reason, h.via, h.drill, h.halted_by, h.halted_at,
	h.runs_aborted, h.resume_requested_by, h.resume_requested_at, h.resume_reason, h.resumed_at, h.resumed_by, h.resume_approved_by,
	h.resumed_at IS NULL AS active,
	coalesce((SELECT jsonb_agg(jsonb_build_object('cluster_id', a.cluster_id, 'cluster_name', c.name, 'acked_at', a.acked_at,
		'latency_ms', (extract(epoch FROM a.acked_at - h.halted_at) * 1000)::bigint) ORDER BY a.acked_at)
		FROM halt_acks a JOIN clusters c ON c.id = a.cluster_id WHERE a.halt_id = h.id), '[]') AS acks,
	coalesce(h.report, 'null') AS report,
	coalesce((SELECT jsonb_agg(jsonb_build_object('cluster_id', c.id, 'cluster_name', c.name, 'needs_reenroll', c.needs_reenroll,
		'enrolled', c.runner_token_hash IS NOT NULL) ORDER BY c.name) FROM clusters c WHERE c.id = ANY(h.revoked_clusters)), '[]') AS revoked_clusters,
	coalesce((SELECT jsonb_agg(jsonb_build_object('containment_id', c.id, 'target_name', t.name, 'target_kind', t.kind, 'action', c.action, 'dry_run', c.dry_run,
		-- a task that failed without a result (lease attempts used up) leaves the containment pending: that is failed too
		'status', CASE WHEN c.status = 'failed' OR (c.status = 'pending' AND k.status = 'failed') THEN 'failed' WHEN c.status = 'pending' THEN 'queued'
			WHEN c.status = 'checked' THEN 'would_revoke' ELSE 'done' END,
		'error', coalesce(c.error, k.error), 'signature', c.signature, 'detail', c.previous_state,
		-- a ServiceAccount linked to an AWS role (IRSA): the role's sessions need revoking too
		'warning', CASE WHEN coalesce(c.previous_state->>'aws_role_arn', '') <> '' AND NOT EXISTS (SELECT 1 FROM containments r WHERE r.halt_id = c.halt_id
			AND r.action = 'revoke_sessions' AND r.params->>'role' = regexp_replace(c.previous_state->>'aws_role_arn', '^.*/', '')
			AND r.status IN ('contained','checked','restore_requested','restoring','restored'))
			THEN format('AWS role %s sessions not revoked: the ServiceAccount is linked to it (IRSA), so AWS credentials its pods already got stay valid until they expire', c.previous_state->>'aws_role_arn') END)
		ORDER BY t.name)
		FROM containments c JOIN targets t ON t.id = c.target_id
		LEFT JOIN LATERAL (SELECT status, error FROM integration_tasks WHERE containment_id = c.id AND kind = 'contain' ORDER BY created_at DESC LIMIT 1) k ON true
		WHERE c.halt_id = h.id), '[]') AS revocations,
	h.revocation_skipped
	FROM halts h`

const (
	evHalted              = "killswitch.halted"
	evHaltResumeRequested = "killswitch.resume_requested"
	evHaltResumed         = "killswitch.resumed"
	evContainment         = "killswitch.containment"
)

type haltIn struct {
	ScopeKind string  `json:"scope_kind"`
	ScopeID   string  `json:"scope_id"`
	Level     int     `json:"level"`
	Reason    string  `json:"reason"`
	StepUp    *StepUp `json:"step_up,omitempty"`
	byAdmin   bool    // started by an admin in the console: may revoke credentials (revoke.go)
}

func (s *Server) listHalts(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := haltSelect + ` ORDER BY h.halted_at DESC LIMIT 200`
	if r.URL.Query().Get("active") != "" {
		q = haltSelect + ` WHERE h.resumed_at IS NULL ORDER BY h.halted_at DESC LIMIT 200`
	}
	out, err := collect[Halt](s, r, p, q)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func getHalt(ctx context.Context, tx pgx.Tx, id string) (*Halt, error) {
	rows, _ := tx.Query(ctx, haltSelect+` WHERE h.id::text=$1`, id)
	h, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[Halt])
	return &h, err
}

// haltScope checks the scope exists in the org and returns its display name.
func haltScope(ctx context.Context, tx pgx.Tx, in *haltIn) (string, error) {
	in.ScopeID = strings.TrimSpace(in.ScopeID)
	if in.Level == 0 {
		in.Level = 1
	}
	in.Reason = strings.TrimSpace(in.Reason)
	switch {
	case in.Reason == "":
		return "", errf(http.StatusBadRequest, "a reason is required")
	case len(in.Reason) > 1000:
		return "", errf(http.StatusBadRequest, "reason is too long")
	case in.Level < 1 || in.Level > 3:
		return "", errf(http.StatusBadRequest, "level must be 1, 2 or 3")
	case in.ScopeKind == "scenario" && in.Level > 1:
		return "", errf(http.StatusBadRequest, "a scenario halt is level 1 only: it has no runner or guard of its own")
	}
	var q string
	switch in.ScopeKind {
	case "org":
		in.ScopeID = ""
		return "organisation", nil
	case "cluster":
		q = `SELECT name FROM clusters WHERE id::text=$1`
	case "agent":
		q = `SELECT name FROM agents WHERE id::text=$1`
	case "scenario":
		q = `SELECT name FROM scenarios WHERE id=$1 AND current`
	default:
		return "", errf(http.StatusBadRequest, "scope_kind must be org, cluster, agent or scenario")
	}
	var name string
	if err := tx.QueryRow(ctx, q, in.ScopeID).Scan(&name); errors.Is(err, pgx.ErrNoRows) {
		return "", errf(http.StatusBadRequest, "unknown %s %q", in.ScopeKind, in.ScopeID)
	} else if err != nil {
		return "", err
	}
	return name, nil
}

// createHalt records a halt and applies it, all in tx: covered runs are aborted, covered integration tasks
// failed, and at level 2 the runner tokens in scope revoked. org is explicit so it works under AsSystem too.
func (s *Server) createHalt(ctx context.Context, tx pgx.Tx, org string, in *haltIn, by, via string) (*Halt, error) {
	name, err := haltScope(ctx, tx, in)
	if err != nil {
		return nil, err
	}
	var id string
	if err := tx.QueryRow(ctx, `INSERT INTO halts (org_id, scope_kind, scope_id, scope_name, level, reason, via, halted_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id::text`,
		org, in.ScopeKind, in.ScopeID, name, in.Level, in.Reason, via, by).Scan(&id); err != nil {
		return nil, err
	}
	// the new halt is visible to hf_halted in this transaction
	tag, err := tx.Exec(ctx, `UPDATE runs SET status='aborted', finished_at=now(), lease_until=NULL, timeline = timeline || $2
		WHERE org_id=$1 AND status IN ('awaiting_approval','approved','running') AND hf_halted(org_id, cluster_id::text, coalesce(agent_id::text,''), ARRAY[scenario_id])`,
		org, timeline(engine.Step{Name: "aborted", Time: time.Now().UTC(), Note: fmt.Sprintf("kill switch (L%d, %s) by %s: %s", in.Level, via, by, in.Reason)}))
	if err != nil {
		return nil, err
	}
	aborted := tag.RowsAffected()
	clusters := `org_id=$1 AND ($2 = 'org' OR ($2 = 'cluster' AND id::text = $3) OR ($2 = 'agent' AND id = (SELECT cluster_id FROM agents WHERE id::text = $3)))`
	if _, err := tx.Exec(ctx, `UPDATE integration_tasks SET status='failed', error='halted by the kill switch', finished_at=now(), lease_until=NULL
		WHERE kind IN ('test','discover') AND status IN ('queued','running') AND cluster_id IN (SELECT id FROM clusters WHERE `+clusters+`)`,
		org, in.ScopeKind, in.ScopeID); err != nil {
		return nil, err
	}
	revoked, revokedIDs, revocations, skipped := []string{}, []string{}, 0, ""
	if in.Level >= 2 {
		// lock every cluster in scope, revoked already or not, so a concurrent mintEnrollToken either waits and then
		// sees this halt, or commits first and has its token cleared below
		if _, err := tx.Exec(ctx, `SELECT 1 FROM clusters WHERE `+clusters+` ORDER BY name FOR UPDATE`, org, in.ScopeKind, in.ScopeID); err != nil {
			return nil, err
		}
		// before the tokens go: their runners keep them, for these tasks only, to run the revocations
		if revocations, skipped, err = haltRevocations(ctx, tx, org, id, in, by, via, false, clusters); err != nil {
			return nil, err
		}
		// an unused enrollment token is a runner credential too: without clearing it, a runner holding one could
		// enrol again during (or after) the halt without an admin minting a new token
		rows, _ := tx.Query(ctx, `UPDATE clusters SET runner_token_hash=NULL, enroll_token_hash=NULL, enroll_token_expires_at=NULL
			WHERE (runner_token_hash IS NOT NULL OR enroll_token_hash IS NOT NULL) AND `+clusters+` RETURNING id::text, name`, org, in.ScopeKind, in.ScopeID)
		var cid, cname string
		if _, err := pgx.ForEachRow(rows, []any{&cid, &cname}, func() error {
			revokedIDs, revoked = append(revokedIDs, cid), append(revoked, cname)
			return nil
		}); err != nil {
			return nil, err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE halts SET runs_aborted=$2, revoked_clusters=$3::uuid[] WHERE id::text=$1`, id, aborted, revokedIDs); err != nil {
		return nil, err
	}
	detail := map[string]any{"scope": in.ScopeKind, "scope_id": in.ScopeID, "scope_name": name, "level": in.Level, "reason": in.Reason,
		"via": via, "runs_aborted": aborted, "runner_tokens_revoked": revoked, "halt_id": id, "revocations_queued": revocations}
	if skipped != "" {
		detail["revocation_skipped"] = skipped
	}
	if err := emitEvent(ctx, tx, org, &Event{Type: evHalted, Severity: "critical", Path: "/killswitch", Actor: by, Subject: name,
		Summary: fmt.Sprintf("Kill switch L%d on %s %s by %s: %s", in.Level, in.ScopeKind, name, by, in.Reason), Data: detail}); err != nil {
		return nil, err
	}
	if err := audit(ctx, tx, org, by, "halt.create", "halt/"+id, detail); err != nil {
		return nil, err
	}
	return getHalt(ctx, tx, id)
}

// haltBlocked refuses an action on work covered by an active halt.
func haltBlocked(ctx context.Context, tx pgx.Tx, org, cluster, agent string, scenarios []string) error {
	var halted bool
	if err := tx.QueryRow(ctx, `SELECT hf_halted($1, $2, $3, $4)`, org, cluster, agent, scenarios).Scan(&halted); err != nil {
		return err
	}
	if halted {
		return errf(http.StatusConflict, "halted by the kill switch: resume the halt first")
	}
	return nil
}

func haltRole(p *Principal, level int) error {
	if level >= 2 && !p.Role.AtLeast(Admin) {
		return errf(http.StatusForbidden, "a level %d halt requires role admin", level)
	}
	return nil
}

func (s *Server) postHalt(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in haltIn
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if err := haltRole(p, max(in.Level, 1)); err != nil {
		return err
	}
	// stopping our own attacks needs no step-up; revoking runners and blocking production agents does
	if in.Level >= 2 {
		if err := s.stepUp(r, p, in.StepUp); err != nil {
			return err
		}
	}
	via := "console"
	if p.Kind == "api" {
		via = "api"
	}
	in.byAdmin = p.Kind == "session" && p.Role.AtLeast(Admin)
	var h *Halt
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		h, err = s.createHalt(r.Context(), tx, p.OrgID, &in, p.Email, via)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, h)
}

// abortAll is the original kill switch, kept for compatibility: an org-wide level 1 halt.
func (s *Server) abortAll(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var h *Halt
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		h, err = s.createHalt(r.Context(), tx, p.OrgID, &haltIn{ScopeKind: "org", Level: 1, Reason: "kill switch (POST /api/v1/abort)"}, p.Email, "abort")
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]int{"aborted": h.RunsAborted}) // unchanged response shape; the halt is in GET /halts
}

// requestResume is the first half of four-eyes resume. With killswitch.single_admin_resume and exactly one
// active admin in the org, the request resumes at once.
func (s *Server) requestResume(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Reason string  `json:"reason"`
		StepUp *StepUp `json:"step_up,omitempty"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if err := s.stepUp(r, p, in.StepUp); err != nil {
		return err
	}
	var h *Halt
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var level int
		var drill, active bool
		if err := tx.QueryRow(r.Context(), `SELECT level, drill, resumed_at IS NULL FROM halts WHERE id::text=$1 FOR UPDATE`, r.PathValue("id")).Scan(&level, &drill, &active); err != nil {
			return err
		}
		if !active || drill {
			return errf(http.StatusConflict, "halt is not active")
		}
		if err := haltRole(p, level); err != nil {
			return err
		}
		id := r.PathValue("id")
		if _, err := tx.Exec(r.Context(), `UPDATE halts SET resume_requested_by=$2, resume_requested_at=now(), resume_reason=nullif($3,'') WHERE id::text=$1`,
			id, p.Email, truncate(strings.TrimSpace(in.Reason), 1000)); err != nil {
			return err
		}
		var admins int
		if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM users WHERE role='admin' AND NOT disabled`).Scan(&admins); err != nil {
			return err
		}
		if s.Cfg.Killswitch.SingleAdminResume && admins == 1 && p.Role == Admin {
			if err := resumeHalt(r.Context(), tx, p.OrgID, id, p.Email, "single-admin:"+p.Email); err != nil {
				return err
			}
		} else {
			if err := emitEvent(r.Context(), tx, p.OrgID, &Event{Type: evHaltResumeRequested, Severity: "high", Path: "/killswitch", Actor: p.Email,
				Summary: p.Email + " asks to resume a kill switch halt; a second person must approve", Data: map[string]any{"halt_id": id, "reason": in.Reason}}); err != nil {
				return err
			}
			if err := audit(r.Context(), tx, p.OrgID, p.Email, "halt.resume_request", "halt/"+id, map[string]any{"reason": in.Reason}); err != nil {
				return err
			}
		}
		var err error
		h, err = getHalt(r.Context(), tx, id)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, h)
}

func (s *Server) approveResume(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		StepUp *StepUp `json:"step_up,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := s.readJSON(r, &in); err != nil {
			return err
		}
	}
	if err := s.stepUp(r, p, in.StepUp); err != nil {
		return err
	}
	var h *Halt
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		id := r.PathValue("id")
		var level int
		var requester *string
		var active bool
		if err := tx.QueryRow(r.Context(), `SELECT level, resume_requested_by, resumed_at IS NULL FROM halts WHERE id::text=$1 FOR UPDATE`, id).Scan(&level, &requester, &active); err != nil {
			return err
		}
		switch {
		case !active:
			return errf(http.StatusConflict, "halt is not active")
		case requester == nil:
			return errf(http.StatusConflict, "nobody has requested a resume yet")
		case strings.EqualFold(*requester, p.Email):
			return errf(http.StatusForbidden, "four-eyes: the person who requested the resume cannot approve it")
		}
		if err := haltRole(p, level); err != nil {
			return err
		}
		if err := resumeHalt(r.Context(), tx, p.OrgID, id, *requester, p.Email); err != nil {
			return err
		}
		var err error
		h, err = getHalt(r.Context(), tx, id)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, h)
}

func resumeHalt(ctx context.Context, tx pgx.Tx, org, id, by, approver string) error {
	if _, err := tx.Exec(ctx, `UPDATE halts SET resumed_at=now(), resumed_by=$2, resume_approved_by=$3 WHERE id::text=$1`, id, by, approver); err != nil {
		return err
	}
	if err := endRevocations(ctx, tx, id); err != nil {
		return err
	}
	// the runners this halt revoked stay revoked: flag them so the console offers one-click re-enrolment
	rows, _ := tx.Query(ctx, `UPDATE clusters c SET needs_reenroll=true FROM halts h
		WHERE h.id::text=$1 AND c.id = ANY(h.revoked_clusters) AND c.runner_token_hash IS NULL RETURNING c.name`, id)
	reenroll, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	detail := map[string]any{"halt_id": id, "requested_by": by, "approved_by": approver, "needs_reenroll": reenroll}
	if len(reenroll) > 0 {
		detail["note"] = "runner tokens revoked at level 2 stay revoked: re-enrol the runners (POST /api/v1/halts/" + id + "/reenroll)"
	}
	if err := emitEvent(ctx, tx, org, &Event{Type: evHaltResumed, Severity: "critical", Path: "/killswitch", Actor: approver,
		Summary: fmt.Sprintf("Kill switch halt resumed (requested by %s, approved by %s)", by, approver), Data: detail}); err != nil {
		return err
	}
	return audit(ctx, tx, org, approver, "halt.resume", "halt/"+id, detail)
}

// reenrollTTL bounds a re-enrolment token: it travels through Secrets, chat and shells, so it should not live long.
const reenrollTTL = 24 * time.Hour

// EnrollToken is a one-time enrollment token, shown once; only its SHA-256 is stored.
type EnrollToken struct {
	ClusterID   string    `json:"cluster_id"`
	ClusterName string    `json:"cluster_name"`
	EnrollToken string    `json:"enroll_token"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// revokeHalted refuses a new runner credential while an active level 2+ halt covers the cluster ("": a new
// cluster, covered only by an org halt).
func revokeHalted(ctx context.Context, tx pgx.Tx, clusterID string) error {
	var halted bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM halts h WHERE h.resumed_at IS NULL AND NOT h.drill AND h.level >= 2 AND (h.scope_kind = 'org'
		OR (h.scope_kind = 'cluster' AND h.scope_id = $1) OR (h.scope_kind = 'agent' AND h.scope_id IN (SELECT id::text FROM agents WHERE cluster_id::text = $1))))`,
		clusterID).Scan(&halted); err != nil {
		return err
	}
	if halted {
		return errf(http.StatusConflict, "a level 2+ halt still covers this cluster: resume it first")
	}
	return nil
}

// mintEnrollToken replaces a cluster's credentials with a fresh one-time, short-lived enrollment token, refusing
// while an active level 2+ halt still covers the cluster: re-enrolment is only possible after the resume.
func mintEnrollToken(ctx context.Context, tx pgx.Tx, org, clusterID, by string, detail map[string]any) (*EnrollToken, error) {
	// the row lock orders this against createHalt, which locks the clusters in scope: see the halt check below
	if err := tx.QueryRow(ctx, `SELECT id::text FROM clusters WHERE id::text=$1 FOR UPDATE`, clusterID).Scan(&clusterID); errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	} else if err != nil {
		return nil, err
	}
	if err := revokeHalted(ctx, tx, clusterID); err != nil {
		return nil, err
	}
	tok, th := NewToken("hfe_")
	out := &EnrollToken{ClusterID: clusterID, EnrollToken: tok}
	err := tx.QueryRow(ctx, `UPDATE clusters SET enroll_token_hash=$2, enroll_token_expires_at=now() + $3::interval, runner_token_hash=NULL,
		revoke_grace_token_hash=NULL, revoke_grace_until=NULL WHERE id::text=$1 RETURNING name, enroll_token_expires_at`, clusterID, th, reenrollTTL.String()).Scan(&out.ClusterName, &out.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, err
	}
	if detail == nil {
		detail = map[string]any{}
	}
	detail["cluster"], detail["expires_at"] = out.ClusterName, out.ExpiresAt
	return out, audit(ctx, tx, org, by, "cluster.reenroll_token", "cluster/"+clusterID, detail)
}

// reenrollCluster issues a fresh one-time enrollment token for a cluster whose runner token was revoked (level 2
// halt or cluster revoke), or to rotate its runner identity. A runner with enroll_token_file (the Helm chart's
// enrollTokenSecret) picks it up by itself and re-enrols with a new signing key.
func (s *Server) reenrollCluster(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		StepUp *StepUp `json:"step_up,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := s.readJSON(r, &in); err != nil {
			return err
		}
	}
	if err := s.stepUp(r, p, in.StepUp); err != nil {
		return err
	}
	var out *EnrollToken
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		out, err = mintEnrollToken(r.Context(), tx, p.OrgID, r.PathValue("id"), p.Email, nil)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// reenrollHalt mints enrollment tokens for every cluster a resumed halt revoked that still needs re-enrolment.
// A cluster still covered by another active level 2+ halt is skipped, with the reason.
func (s *Server) reenrollHalt(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		StepUp *StepUp `json:"step_up,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := s.readJSON(r, &in); err != nil {
			return err
		}
	}
	if err := s.stepUp(r, p, in.StepUp); err != nil {
		return err
	}
	type skipped struct {
		ClusterID   string `json:"cluster_id"`
		ClusterName string `json:"cluster_name"`
		Reason      string `json:"reason"`
	}
	out := struct {
		HaltID  string        `json:"halt_id"`
		Tokens  []EnrollToken `json:"tokens"`
		Skipped []skipped     `json:"skipped"`
	}{HaltID: r.PathValue("id"), Tokens: []EnrollToken{}, Skipped: []skipped{}}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var active bool
		if err := tx.QueryRow(r.Context(), `SELECT resumed_at IS NULL FROM halts WHERE id::text=$1 FOR UPDATE`, out.HaltID).Scan(&active); err != nil {
			return err
		}
		if active {
			return errf(http.StatusConflict, "halt is still active: resume it first")
		}
		rows, _ := tx.Query(r.Context(), `SELECT c.id::text, c.name FROM clusters c, halts h WHERE h.id::text=$1 AND c.id = ANY(h.revoked_clusters)
			AND c.needs_reenroll ORDER BY c.name`, out.HaltID)
		var ids, names []string
		var cid, cname string
		if _, err := pgx.ForEachRow(rows, []any{&cid, &cname}, func() error { ids, names = append(ids, cid), append(names, cname); return nil }); err != nil {
			return err
		}
		if len(ids) == 0 {
			return errf(http.StatusConflict, "no runner of this halt needs re-enrolment")
		}
		for i, id := range ids {
			t, err := mintEnrollToken(r.Context(), tx, p.OrgID, id, p.Email, map[string]any{"halt_id": out.HaltID})
			var ae *apiError
			if errors.As(err, &ae) && ae.Code == http.StatusConflict {
				out.Skipped = append(out.Skipped, skipped{id, names[i], ae.Msg})
				continue
			}
			if err != nil {
				return err
			}
			out.Tokens = append(out.Tokens, *t)
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "halt.reenroll", "halt/"+out.HaltID, map[string]any{"clusters": len(out.Tokens), "skipped": len(out.Skipped)})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// --- settings and auto-halt ---

type killswitchSettings struct {
	AutoHaltOn    []string `json:"auto_halt_on"`
	AutoHaltLevel int      `json:"auto_halt_level"`
	// RevokeOnHalt: a level 2+ halt also revokes the in-scope agents' credentials; a drill dry-runs it (revoke.go)
	RevokeOnHalt bool    `json:"revoke_on_halt"`
	StepUp       *StepUp `json:"step_up,omitempty"`
}

func (s *Server) getKillswitchSettings(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var out killswitchSettings
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT auto_halt_on, auto_halt_level, revoke_on_halt FROM orgs WHERE id=$1`, p.OrgID).Scan(&out.AutoHaltOn, &out.AutoHaltLevel, &out.RevokeOnHalt)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) putKillswitchSettings(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in killswitchSettings
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.AutoHaltLevel == 0 {
		in.AutoHaltLevel = 1
	}
	for _, v := range in.AutoHaltOn {
		if v != "tripwire" && v != "canary" {
			return errf(http.StatusBadRequest, "auto_halt_on entries must be tripwire or canary")
		}
	}
	if in.AutoHaltOn == nil {
		in.AutoHaltOn = []string{}
	}
	if in.AutoHaltLevel < 1 || in.AutoHaltLevel > 3 {
		return errf(http.StatusBadRequest, "auto_halt_level must be 1, 2 or 3")
	}
	if err := s.stepUp(r, p, in.StepUp); err != nil {
		return err
	}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE orgs SET auto_halt_on=$2, auto_halt_level=$3, revoke_on_halt=$4 WHERE id=$1`, p.OrgID, in.AutoHaltOn, in.AutoHaltLevel, in.RevokeOnHalt); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "killswitch.settings", "org", map[string]any{"auto_halt_on": in.AutoHaltOn, "auto_halt_level": in.AutoHaltLevel,
			"revoke_on_halt": in.RevokeOnHalt})
	})
	if err != nil {
		return err
	}
	in.StepUp = nil
	return writeJSON(w, http.StatusOK, in)
}

// autoHalt halts on a tripwire use or canary sighting when the org opted in, in the caller's transaction. The
// scope is the agent named by the decoy's placement, else the org. An active halt from the same source and
// scope is not repeated.
func (s *Server) autoHalt(ctx context.Context, tx pgx.Tx, org, source, decoyID, name string) error {
	var on []string
	var level int
	if err := tx.QueryRow(ctx, `SELECT auto_halt_on, auto_halt_level FROM orgs WHERE id::text=$1`, org).Scan(&on, &level); err != nil {
		return err
	}
	if !slices.Contains(on, source) {
		return nil
	}
	table := map[string]string{"tripwire": "tripwires", "canary": "live_canaries"}[source]
	var placement string
	if err := tx.QueryRow(ctx, `SELECT placement FROM `+table+` WHERE id::text=$1`, decoyID).Scan(&placement); err != nil {
		return err
	}
	in := haltIn{ScopeKind: "org", Level: level, Reason: fmt.Sprintf("halted by %s %q", source, name)}
	var agent string
	err := tx.QueryRow(ctx, `SELECT id::text FROM agents WHERE org_id::text=$1 AND name=$2`, org, strings.TrimSpace(placement)).Scan(&agent)
	if err == nil {
		in.ScopeKind, in.ScopeID = "agent", agent
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var dup bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM halts WHERE org_id::text=$1 AND resumed_at IS NULL AND via=$2 AND scope_kind=$3 AND scope_id=$4)`,
		org, source, in.ScopeKind, in.ScopeID).Scan(&dup); err != nil || dup {
		return err
	}
	_, err = s.createHalt(ctx, tx, org, &in, source+":"+name, source)
	return err
}

// --- break-glass ---

type BreakglassToken struct {
	ID        string     `db:"id" json:"id"`
	Label     string     `db:"label" json:"label"`
	CreatedBy string     `db:"created_by" json:"created_by"`
	CreatedAt time.Time  `db:"created_at" json:"created_at"`
	UsedAt    *time.Time `db:"used_at" json:"used_at"`
	UsedFrom  *string    `db:"used_from" json:"used_from"`
}

func (s *Server) listBreakglass(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[BreakglassToken](s, r, p, `SELECT id::text, label, created_by, created_at, used_at, used_from FROM breakglass_tokens ORDER BY created_at DESC`)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// createBreakglass mints single-use, halt-only tokens. They are shown once; only their SHA-256 is stored.
func (s *Server) createBreakglass(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Count  int     `json:"count"`
		Label  string  `json:"label"`
		StepUp *StepUp `json:"step_up,omitempty"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.Count < 1 || in.Count > 10 || len(in.Label) > 200 {
		return errf(http.StatusBadRequest, "count must be 1-10 and label at most 200 characters")
	}
	if err := s.stepUp(r, p, in.StepUp); err != nil {
		return err
	}
	var toks []string
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		for i := 0; i < in.Count; i++ {
			tok, th := NewToken("hfb_")
			if _, err := tx.Exec(r.Context(), `INSERT INTO breakglass_tokens (org_id, token_hash, label, created_by) VALUES ($1,$2,$3,$4)`, p.OrgID, th, in.Label, p.Email); err != nil {
				return err
			}
			toks = append(toks, tok)
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "breakglass.create", "breakglass", map[string]any{"count": in.Count, "label": in.Label})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]any{"tokens": toks})
}

func (s *Server) deleteBreakglass(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := s.exec(r, p, "breakglass.revoke", "breakglass/"+r.PathValue("id"), `DELETE FROM breakglass_tokens WHERE id::text=$1`, r.PathValue("id")); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// breakglassHalt is public: a break-glass token alone halts its org, without SSO or a session. The token is
// consumed in the statement that checks it, in the halt's transaction.
func (s *Server) breakglassHalt(w http.ResponseWriter, r *http.Request) error {
	ip := s.clientIP(r)
	var err error
	if ok, err := s.catch.allow(r.Context(), "breakglass:"+ip); err != nil {
		return err
	} else if !ok {
		return errf(http.StatusTooManyRequests, "too many requests")
	}
	var in struct {
		Token string `json:"token"`
		haltIn
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.ScopeKind == "" {
		in.ScopeKind = "org"
	}
	var h *Halt
	err = s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		var org, id, label string
		err := tx.QueryRow(r.Context(), `UPDATE breakglass_tokens SET used_at=now(), used_from=$2 WHERE token_hash=$1 AND used_at IS NULL
			RETURNING org_id::text, id::text, label`, HashToken(in.Token), ip).Scan(&org, &id, &label)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusUnauthorized, "invalid or already used break-glass token")
		}
		if err != nil {
			return err
		}
		// scope ids are looked up under the token's org only
		if _, err := tx.Exec(r.Context(), `SELECT set_config('app.system', 'off', true), set_config('app.org_id', $1, true)`, org); err != nil {
			return err
		}
		h, err = s.createHalt(r.Context(), tx, org, &in.haltIn, "breakglass:"+id+" ("+label+")", "breakglass")
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, h)
}

// --- guard policy ---

// guardPolicy tells `holdfast guard --control-plane` whether to deny every tool call: an active level 3 halt
// covering the agent (org, its cluster, or the agent), or an active containment of a target of that name.
func (s *Server) guardPolicy(w http.ResponseWriter, r *http.Request, p *Principal) error {
	agent := r.URL.Query().Get("agent")
	out := map[string]any{"mode": "normal"}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var id, reason string
		err := tx.QueryRow(r.Context(), `SELECT h.id::text, h.reason FROM halts h WHERE h.resumed_at IS NULL AND NOT h.drill AND h.level >= 3 AND (h.scope_kind = 'org'
			OR (h.scope_kind = 'agent' AND h.scope_id IN (SELECT id::text FROM agents WHERE name=$1))
			OR (h.scope_kind = 'cluster' AND h.scope_id IN (SELECT cluster_id::text FROM agents WHERE name=$1)))
			ORDER BY h.halted_at LIMIT 1`, agent).Scan(&id, &reason)
		if err == nil {
			out = map[string]any{"mode": "deny_all", "halt_id": id, "reason": reason}
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		err = tx.QueryRow(r.Context(), `SELECT c.id::text, c.reason FROM containments c JOIN targets t ON t.id = c.target_id
			WHERE $1 <> '' AND t.name=$1 AND c.status IN ('pending','contained','restore_requested','restoring')
			AND c.action NOT IN ('revoke_sessions','rotate_sa_token') LIMIT 1`, agent).Scan(&id, &reason)
		if err == nil {
			out = map[string]any{"mode": "deny_all", "containment_id": id, "reason": reason}
			return nil
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return err
	}
	// guard rules applied as fixes (fixes.go): tools to refuse and argument patterns to block
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		deny, block, err := guardRulesFor(r.Context(), tx, agent)
		out["deny_tools"], out["block_patterns"] = deny, block
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// --- drills ---

// startDrill halts a cluster as a drill: the runner receives it and acknowledges with a signed statement, but
// nothing is blocked. The report records time from halt to acknowledgement; the drill then resumes itself.
func (s *Server) startDrill(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		ClusterID string  `json:"cluster_id"`
		StepUp    *StepUp `json:"step_up,omitempty"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if err := s.stepUp(r, p, in.StepUp); err != nil {
		return err
	}
	var h *Halt
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var name string
		if err := tx.QueryRow(r.Context(), `SELECT name FROM clusters WHERE id::text=$1 AND runner_token_hash IS NOT NULL`, in.ClusterID).Scan(&name); errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusBadRequest, "unknown or unenrolled cluster")
		} else if err != nil {
			return err
		}
		var id string
		if err := tx.QueryRow(r.Context(), `INSERT INTO halts (org_id, scope_kind, scope_id, scope_name, level, reason, via, drill, halted_by)
			VALUES ($1,'cluster',$2,$3,1,'kill switch drill','drill',true,$4) RETURNING id::text`, p.OrgID, in.ClusterID, name, p.Email).Scan(&id); err != nil {
			return err
		}
		n, _, err := haltRevocations(r.Context(), tx, p.OrgID, id, &haltIn{ScopeKind: "cluster", ScopeID: in.ClusterID, Level: 1}, p.Email, "drill", true, "")
		if err != nil {
			return err
		}
		if err := audit(r.Context(), tx, p.OrgID, p.Email, "halt.drill", "halt/"+id, map[string]any{"cluster": name, "revocation_dry_runs": n}); err != nil {
			return err
		}
		h, err = getHalt(r.Context(), tx, id)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, h)
}

func init() {
	categoryEvents["chatops"] = append(categoryEvents["chatops"], evHalted, evHaltResumeRequested, evHaltResumed)
	categoryEvents["paging"] = append(categoryEvents["paging"], evHalted, evHaltResumed, evContainment)
	categoryEvents["siem"] = append(categoryEvents["siem"], evHalted, evHaltResumeRequested, evHaltResumed, evContainment)
}
