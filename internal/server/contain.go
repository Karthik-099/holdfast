package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
)

// Containment stops a production agent found by discovery: scale its Kubernetes workload to zero or isolate it
// with a deny-all NetworkPolicy, or deactivate its AWS access keys. Two actions revoke credentials it may already
// hold (revoke.go): revoke_sessions (AWS role sessions) and rotate_sa_token (Kubernetes ServiceAccount tokens). The cluster's runner does it with its own
// identity (an integration task), records the previous state and signs the result. Guards treat a contained
// agent as deny-all. Restoring is four-eyes.

type Containment struct {
	ID                 string            `db:"id" json:"id"`
	TargetID           string            `db:"target_id" json:"target_id"`
	TargetName         string            `db:"target_name" json:"target_name"`
	TargetKind         string            `db:"target_kind" json:"target_kind"`
	IntegrationID      string            `db:"integration_id" json:"integration_id"`
	Action             string            `db:"action" json:"action"`
	Params             map[string]string `db:"params" json:"params"`
	Reason             string            `db:"reason" json:"reason"`
	Status             string            `db:"status" json:"status"`
	RequestedBy        string            `db:"requested_by" json:"requested_by"`
	CreatedAt          time.Time         `db:"created_at" json:"created_at"`
	PreviousState      json.RawMessage   `db:"previous_state" json:"previous_state"`
	Error              *string           `db:"error" json:"error"`
	RestoreRequestedBy *string           `db:"restore_requested_by" json:"restore_requested_by"`
	RestoreApprovedBy  *string           `db:"restore_approved_by" json:"restore_approved_by"`
	RestoredAt         *time.Time        `db:"restored_at" json:"restored_at"`
	Signature          *string           `db:"signature" json:"signature"`
	HaltID             *string           `db:"halt_id" json:"halt_id"` // queued by this halt (revoke_on_halt)
	DryRun             bool              `db:"dry_run" json:"dry_run"`
}

const containmentSelect = `SELECT c.id::text, c.target_id::text, t.name AS target_name, t.kind AS target_kind, t.integration_id::text, c.action, c.params,
	c.reason, c.status, c.requested_by, c.created_at, coalesce(c.previous_state, 'null') AS previous_state, c.error, c.restore_requested_by,
	c.restore_approved_by, c.restored_at, c.signature, c.halt_id::text, c.dry_run
	FROM containments c JOIN targets t ON t.id = c.target_id`

var accessKeyRe = regexp.MustCompile(`^(AKIA|ASIA)[A-Z0-9]{12,124}$`)
var iamUserRe = regexp.MustCompile(`^[\w+=,.@-]{1,64}$`)

func (s *Server) listContainments(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[Containment](s, r, p, containmentSelect+` ORDER BY c.created_at DESC LIMIT 200`)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func getContainment(ctx context.Context, tx pgx.Tx, id string) (*Containment, error) {
	rows, _ := tx.Query(ctx, containmentSelect+` WHERE c.id::text=$1`, id)
	c, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[Containment])
	return &c, err
}

func validContainment(kind, action string, params map[string]string) error {
	switch {
	case (action == "scale_to_zero" || action == "deny_all_netpol") && (kind == "k8s-deployment" || kind == "k8s-statefulset"):
		if len(params) > 0 {
			return errors.New("this action takes no params")
		}
	case action == "rotate_sa_token" && (kind == "k8s-deployment" || kind == "k8s-statefulset"):
		if len(params) > 0 {
			return errors.New("this action takes no params")
		}
	case action == "revoke_sessions" && strings.HasPrefix(kind, "aws-"):
		role, ok := iamRoleName(params["role"])
		if !ok || len(params) != 1 {
			return errors.New("params.role must be an IAM role name or role ARN")
		}
		params["role"] = role
	case action == "disable_keys" && strings.HasPrefix(kind, "aws-"):
		if !iamUserRe.MatchString(params["iam_user"]) {
			return errors.New("params.iam_user must be an IAM user name")
		}
		keys := strings.Split(params["access_key_ids"], ",")
		if len(keys) > 10 {
			return errors.New("at most 10 access keys")
		}
		for _, k := range keys {
			if !accessKeyRe.MatchString(strings.TrimSpace(k)) {
				return fmt.Errorf("access key id %q is not valid", strings.TrimSpace(k))
			}
		}
		if len(params) != 2 {
			return errors.New("params are iam_user and access_key_ids")
		}
	default:
		return fmt.Errorf("%s cannot be applied to a %s target", action, kind)
	}
	return nil
}

func queueContainTask(ctx context.Context, tx pgx.Tx, org, containmentID, kind, by string) error {
	_, err := tx.Exec(ctx, `INSERT INTO integration_tasks (org_id, cluster_id, integration_id, kind, requested_by, containment_id)
		SELECT $1, t.cluster_id, t.integration_id, $3, $4, c.id FROM containments c JOIN targets t ON t.id = c.target_id WHERE c.id::text=$2`,
		org, containmentID, kind, by)
	return err
}

func (s *Server) createContainment(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		TargetID string            `json:"target_id"`
		Action   string            `json:"action"`
		Reason   string            `json:"reason"`
		Params   map[string]string `json:"params"`
		StepUp   *StepUp           `json:"step_up,omitempty"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" || len(in.Reason) > 1000 {
		return errf(http.StatusBadRequest, "a reason (at most 1000 characters) is required")
	}
	if in.Params == nil {
		in.Params = map[string]string{}
	}
	if err := s.stepUp(r, p, in.StepUp); err != nil {
		return err
	}
	var c *Containment
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var kind, name string
		if err := tx.QueryRow(r.Context(), `SELECT kind, name FROM targets WHERE id::text=$1`, in.TargetID).Scan(&kind, &name); errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusBadRequest, "unknown target")
		} else if err != nil {
			return err
		}
		if err := validContainment(kind, in.Action, in.Params); err != nil {
			return errf(http.StatusBadRequest, "%v", err)
		}
		var id string
		if err := tx.QueryRow(r.Context(), `INSERT INTO containments (org_id, target_id, action, params, reason, requested_by) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id::text`,
			p.OrgID, in.TargetID, in.Action, in.Params, in.Reason, p.Email).Scan(&id); err != nil {
			return err
		}
		if err := queueContainTask(r.Context(), tx, p.OrgID, id, "contain", p.Email); err != nil {
			return err
		}
		detail := map[string]any{"containment_id": id, "target": name, "action": in.Action, "reason": in.Reason}
		if err := emitEvent(r.Context(), tx, p.OrgID, &Event{Type: evContainment, Severity: "critical", Path: "/killswitch", Actor: p.Email, Subject: name,
			Summary: fmt.Sprintf("%s is containing production agent %s (%s): %s", p.Email, name, in.Action, in.Reason), Data: detail}); err != nil {
			return err
		}
		if err := audit(r.Context(), tx, p.OrgID, p.Email, "containment.create", "containment/"+id, detail); err != nil {
			return err
		}
		var err error
		c, err = getContainment(r.Context(), tx, id)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, c)
}

// requestRestore and approveRestore: a second admin must approve undoing a containment.
func (s *Server) requestRestore(w http.ResponseWriter, r *http.Request, p *Principal) error {
	return s.restoreStep(w, r, p, false)
}

func (s *Server) approveRestore(w http.ResponseWriter, r *http.Request, p *Principal) error {
	return s.restoreStep(w, r, p, true)
}

func (s *Server) restoreStep(w http.ResponseWriter, r *http.Request, p *Principal, approve bool) error {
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
	var c *Containment
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		id := r.PathValue("id")
		var status string
		var requester *string
		var partial bool
		if err := tx.QueryRow(r.Context(), `SELECT status, restore_requested_by, previous_state IS NOT NULL FROM containments WHERE id::text=$1 FOR UPDATE`, id).Scan(&status, &requester, &partial); err != nil {
			return err
		}
		if !approve {
			if status != "contained" && (status != "failed" || !partial) { // a failed containment that changed something can be undone
				return errf(http.StatusConflict, "containment is %s, not contained", status)
			}
			if _, err := tx.Exec(r.Context(), `UPDATE containments SET status='restore_requested', restore_requested_by=$2 WHERE id::text=$1`, id, p.Email); err != nil {
				return err
			}
			var admins int
			if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM users WHERE role='admin' AND NOT disabled`).Scan(&admins); err != nil {
				return err
			}
			if !s.Cfg.Killswitch.SingleAdminResume || admins != 1 {
				if err := audit(r.Context(), tx, p.OrgID, p.Email, "containment.restore_request", "containment/"+id, nil); err != nil {
					return err
				}
				var err error
				c, err = getContainment(r.Context(), tx, id)
				return err
			}
			status, requester = "restore_requested", &p.Email
			p = &Principal{OrgID: p.OrgID, Email: "single-admin:" + p.Email}
		}
		switch {
		case status != "restore_requested":
			return errf(http.StatusConflict, "no restore has been requested")
		case requester != nil && strings.EqualFold(*requester, p.Email):
			return errf(http.StatusForbidden, "four-eyes: the person who requested the restore cannot approve it")
		}
		if _, err := tx.Exec(r.Context(), `UPDATE containments SET status='restoring', restore_approved_by=$2 WHERE id::text=$1`, id, p.Email); err != nil {
			return err
		}
		if err := queueContainTask(r.Context(), tx, p.OrgID, id, "restore", p.Email); err != nil {
			return err
		}
		if err := audit(r.Context(), tx, p.OrgID, p.Email, "containment.restore_approve", "containment/"+id, map[string]any{"requested_by": requester}); err != nil {
			return err
		}
		var err error
		c, err = getContainment(r.Context(), tx, id)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, c)
}

// containTask fills a leased contain/restore task with what the runner needs.
func containTask(ctx context.Context, tx pgx.Tx, taskID string) (*runnerapi.Containment, error) {
	var c runnerapi.Containment
	var attrs map[string]any
	var prev []byte
	err := tx.QueryRow(ctx, `SELECT c.id::text, c.action, c.params, t.kind, t.name, t.ref, t.attributes, c.previous_state, c.dry_run
		FROM integration_tasks k JOIN containments c ON c.id = k.containment_id JOIN targets t ON t.id = c.target_id WHERE k.id::text=$1`, taskID).
		Scan(&c.ID, &c.Action, &c.Params, &c.Target.Kind, &c.Target.Name, &c.Target.Ref, &attrs, &prev, &c.DryRun)
	if err != nil {
		return nil, err
	}
	c.Target.Attributes = attrs
	if len(prev) > 0 {
		_ = json.Unmarshal(prev, &c.Previous)
	}
	return &c, nil
}

// containResult records a contain/restore task result: the runner's signature over its statement is verified
// against the cluster key before anything is stored.
func containResult(ctx context.Context, tx pgx.Tx, id *runnerIdentity, taskID, kind string, in *runnerapi.TaskResult) error {
	var cid, action string
	var dry bool
	var haltID *string
	if err := tx.QueryRow(ctx, `SELECT k.containment_id::text, c.dry_run, c.action, c.halt_id::text FROM integration_tasks k JOIN containments c ON c.id = k.containment_id
		WHERE k.id::text=$1`, taskID).Scan(&cid, &dry, &action, &haltID); err != nil {
		return err
	}
	status, errMsg := "contained", in.Error
	switch {
	case kind == "restore":
		status = "restored"
	case dry:
		status = "checked" // a dry run changed nothing: the runner confirmed it could revoke
	}
	var sig *string
	var prev []byte
	var signedPrev map[string]any
	switch {
	case errMsg == "":
		var err error
		if signedPrev, err = signedContain(id, in.Contain, cid, kind, dry, false); err != nil {
			return err
		}
		sig = &in.Contain.Signature
		prev, _ = json.Marshal(signedPrev)
	case kind == "contain":
		status = "failed"
		// a partial containment still changed something: keep what the runner recorded so it can be restored, but
		// only from its signed statement: restore hands this state back to the runner (an unsigned one could, say,
		// carry an Allow-everything policy document for revoke_sessions to put back)
		if in.Contain != nil && in.Contain.Payload != "" && !dry {
			if p, err := signedContain(id, in.Contain, cid, kind, dry, true); err == nil && len(p) > 0 {
				prev, _ = json.Marshal(p)
			}
		}
	default:
		status = "contained" // restore failed: still contained
	}
	taskStatus := "completed"
	if errMsg != "" {
		taskStatus = "failed"
	}
	if _, err := tx.Exec(ctx, `UPDATE integration_tasks SET status=$2, error=nullif($3,''), finished_at=now(), lease_until=NULL WHERE id::text=$1`, taskID, taskStatus, errMsg); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE containments SET status=$2, error=nullif($3,''), signature=coalesce($4, signature),
		previous_state = CASE WHEN $5 = 'contain' AND $6::jsonb IS NOT NULL THEN $6::jsonb ELSE previous_state END,
		restored_at = CASE WHEN $2 = 'restored' THEN now() END WHERE id::text=$1`, cid, status, truncate(errMsg, 1000), sig, kind, prev); err != nil {
		return err
	}
	if kind == "contain" && errMsg == "" && action == "rotate_sa_token" && haltID != nil {
		if err := followIRSA(ctx, tx, id.OrgID, *haltID, signedPrev, dry); err != nil {
			return err
		}
	}
	return audit(ctx, tx, id.OrgID, "runner:"+id.ClusterName, "containment."+kind+"_result", "containment/"+cid, map[string]any{"status": status, "error": errMsg, "signed": sig != nil})
}

// signedContain verifies a runner's signed containment statement and returns the previous state it signed: that,
// not the unsigned copy beside it, is what gets stored and later handed back to restore.
// failed says which result it is: a signed failure statement resubmitted as a success (or the reverse) is refused.
func signedContain(id *runnerIdentity, c *runnerapi.ContainResult, cid, kind string, dry, failed bool) (map[string]any, error) {
	if c == nil {
		return nil, errf(http.StatusBadRequest, "containment result missing")
	}
	if err := verifyRunnerSig(id.PublicKey, c.Payload, c.Signature); err != nil {
		return nil, err
	}
	var pl struct {
		ContainmentID string         `json:"containment_id"`
		Kind          string         `json:"kind"`
		DryRun        bool           `json:"dry_run"`
		Failed        bool           `json:"failed"`
		Previous      map[string]any `json:"previous"`
	}
	if json.Unmarshal([]byte(c.Payload), &pl) != nil || pl.ContainmentID != cid || pl.Kind != kind || pl.DryRun != dry {
		return nil, errf(http.StatusBadRequest, "signed statement is for a different containment")
	}
	if pl.Failed != failed {
		return nil, errf(http.StatusBadRequest, "signed statement says the containment %s", map[bool]string{true: "failed", false: "succeeded"}[pl.Failed])
	}
	return pl.Previous, nil
}
