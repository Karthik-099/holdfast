package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
)

// Credential revocation on the kill switch. Halting an agent stops its process, but a cloud session or token it
// already holds keeps working until it expires. With the org setting revoke_on_halt (off by default), a level 2+
// halt queues a revocation containment for every discovered target linked to an agent in its scope (a target
// resolved like blast radius: by full name, or the agent's sandbox.workload and namespace; for Kubernetes, on the
// agent's cluster): revoke_sessions for an
// AWS target running as a role, rotate_sa_token for a Kubernetes Deployment or StatefulSet. A drill queues the
// same as dry runs, which change nothing and only check the runner's permissions. The halt lists each revocation
// with its status and the runner's signature; one that fails or never runs shows as failed, never as done.
//
// Only two kinds of halt revoke: one an admin starts in the console, and an automatic (tripwire or canary) halt
// of one agent. Break-glass, incident webhooks, Slack, API tokens and org-wide automatic halts never do; the halt
// records why (revocation_skipped).
//
// A level 2 halt also revokes the runner token, yet the runner is what executes revocations. So the old token
// of a cluster with revocations to run is kept for revokeGrace and accepted (runnerAuthRevoke) only to lease and
// report those revocation tasks of an unresumed halt, and only with proof of the cluster's signing key.

const (
	revokeGrace = 15 * time.Minute
	proofSkew   = 60 * time.Second
)

var roleARNRe = regexp.MustCompile(`^arn:aws(?:-[a-z]+)*:iam::\d{12}:role/(?:[\w+=,.@-]+/)*([\w+=,.@-]{1,64})$`)

// iamRoleName accepts a role name or role ARN and returns the name (IAM calls take the name, without path).
func iamRoleName(s string) (string, bool) {
	if m := roleARNRe.FindStringSubmatch(s); m != nil {
		return m[1], true
	}
	return s, iamUserRe.MatchString(s) // same character set and length as user names
}

// revocationSkipped says why a level 2+ halt from via does not revoke credentials, or "" when it may.
func revocationSkipped(via string, in *haltIn) string {
	switch {
	case via == "console" && in.byAdmin, (via == "tripwire" || via == "canary") && in.ScopeKind == "agent":
		return ""
	case via == "console":
		return "credentials are revoked only for halts an admin starts in the console"
	case via == "tripwire" || via == "canary":
		return "an automatic halt of the whole organisation does not revoke credentials: only one of a specific agent does"
	case via == "api":
		return "halts started with an API token do not revoke credentials"
	}
	return fmt.Sprintf("halts from %s do not revoke credentials", via)
}

// queueRevocations queues revocation containments of halt for the agents in its scope and returns how many.
func queueRevocations(ctx context.Context, tx pgx.Tx, org, haltID, scopeKind, scopeID, by, reason string, dry bool) (int, error) {
	rows, _ := tx.Query(ctx, `SELECT t.id::text, t.kind, coalesce(t.attributes->>'role', '') FROM targets t
		WHERE t.org_id::text = $1 AND (t.kind IN ('k8s-deployment','k8s-statefulset') OR (t.kind LIKE 'aws-%' AND coalesce(t.attributes->>'role', '') <> ''))
		AND ($2 <> 'cluster' OR t.cluster_id::text = $3)
		-- the agent's own workload or AWS target, resolved like blast radius and exposure (workloadGrants): by full
		-- target name, or by the agent's sandbox.workload (+ sandbox.namespace). Never by a bare workload name: a
		-- staging halt must not restart the prod workload of the same name.
		AND EXISTS (SELECT 1 FROM agents a WHERE a.org_id = t.org_id
			AND (t.name = a.name OR t.ref = (a.config->>'sandbox.workload')
			     OR t.ref = replace(coalesce(a.config->>'sandbox.workload',''), '/', '/' || coalesce(a.config->>'sandbox.namespace','') || '/'))
			-- a workload in another cluster is another agent
			AND (t.kind LIKE 'aws-%' OR t.cluster_id = a.cluster_id)
			AND ($2 = 'org' OR ($2 = 'cluster' AND a.cluster_id::text = $3) OR ($2 = 'agent' AND a.id::text = $3)))
		ORDER BY t.name`, org, scopeKind, scopeID)
	type tgt struct{ id, kind, role string }
	var ts []tgt
	var t tgt
	if _, err := pgx.ForEachRow(rows, []any{&t.id, &t.kind, &t.role}, func() error { ts = append(ts, t); return nil }); err != nil {
		return 0, err
	}
	n := 0
	for _, t := range ts {
		action, params := "rotate_sa_token", map[string]string{}
		if t.kind != "k8s-deployment" && t.kind != "k8s-statefulset" {
			action, params = "revoke_sessions", map[string]string{"role": t.role}
		}
		if err := validContainment(t.kind, action, params); err != nil {
			continue // not a role ARN discovery would report; nothing to revoke
		}
		if err := insertRevocation(ctx, tx, org, t.id, action, params, reason, by, haltID, dry); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func insertRevocation(ctx context.Context, tx pgx.Tx, org, target, action string, params map[string]string, reason, by, haltID string, dry bool) error {
	var id string
	if err := tx.QueryRow(ctx, `INSERT INTO containments (org_id, target_id, action, params, reason, requested_by, halt_id, dry_run)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id::text`, org, target, action, params, reason, by, haltID, dry).Scan(&id); err != nil {
		return err
	}
	return queueContainTask(ctx, tx, org, id, "contain", by)
}

// haltRevocations queues revocations for a new halt if the org opted in and the halt may revoke: a level 2+ halt
// for real, a drill as a dry run. It returns how many it queued, or why it queued none (recorded on the halt).
// Clusters whose runner token the halt is about to revoke keep it for revokeGrace, for these tasks only;
// clusters is the halt's cluster filter ($1 org, $2 scope kind, $3 scope id).
func haltRevocations(ctx context.Context, tx pgx.Tx, org, haltID string, in *haltIn, by, via string, drill bool, clusters string) (int, string, error) {
	var on bool
	if err := tx.QueryRow(ctx, `SELECT revoke_on_halt FROM orgs WHERE id::text=$1`, org).Scan(&on); err != nil || !on || (in.Level < 2 && !drill) {
		return 0, "", err
	}
	if !drill {
		if skip := revocationSkipped(via, in); skip != "" {
			_, err := tx.Exec(ctx, `UPDATE halts SET revocation_skipped=$2 WHERE id::text=$1`, haltID, skip)
			return 0, skip, err
		}
	}
	reason := fmt.Sprintf("kill switch L%d halt: revoke credentials the agent already holds", in.Level)
	if drill {
		reason = "kill switch drill: dry run of credential revocation"
	}
	n, err := queueRevocations(ctx, tx, org, haltID, in.ScopeKind, in.ScopeID, by, reason, drill)
	if err != nil {
		return n, "", err
	}
	if n == 0 {
		skip := "no discovered workload or AWS role resolves to the agents in scope (match by the agent's name or its sandbox.workload and namespace)"
		_, err := tx.Exec(ctx, `UPDATE halts SET revocation_skipped=$2 WHERE id::text=$1`, haltID, skip)
		return 0, skip, err
	}
	if drill {
		return n, "", nil
	}
	_, err = tx.Exec(ctx, `UPDATE clusters SET revoke_grace_token_hash=runner_token_hash, revoke_grace_until=now() + $5::interval
		WHERE runner_token_hash IS NOT NULL AND `+clusters+` AND id IN (SELECT k.cluster_id FROM integration_tasks k JOIN containments c ON c.id = k.containment_id
			WHERE c.halt_id::text = $4 AND k.status = 'queued')`, org, in.ScopeKind, in.ScopeID, haltID, revokeGrace.String())
	return n, "", err
}

// endRevocations runs when a halt resumes: its revocations that no runner finished will not run or report late,
// after the incident, and are recorded as failed; the grace tokens it kept stop working.
func endRevocations(ctx context.Context, tx pgx.Tx, haltID string) error {
	if _, err := tx.Exec(ctx, `WITH k AS (UPDATE integration_tasks SET status='failed', error='halt resumed before a runner reported it', finished_at=now(), lease_until=NULL
			WHERE status IN ('queued','running') AND containment_id IN (SELECT id FROM containments WHERE halt_id::text=$1) RETURNING containment_id)
		UPDATE containments SET status='failed', error='the halt was resumed before a runner reported this revocation (it may or may not have been applied)'
		WHERE status='pending' AND id IN (SELECT containment_id FROM k)`, haltID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE clusters c SET revoke_grace_token_hash=NULL, revoke_grace_until=NULL FROM halts h
		WHERE h.id::text=$1 AND c.id = ANY(h.revoked_clusters)`, haltID)
	return err
}

// followIRSA: a recreated ServiceAccount linked to an AWS role (IRSA annotation) leaves the AWS credentials its
// pods already got valid. Queue revoke_sessions for that role on an AWS target running as it; with none, the halt
// shows a warning (haltSelect) instead of a plain done.
func followIRSA(ctx context.Context, tx pgx.Tx, org, haltID string, prev map[string]any, dry bool) error {
	arn, _ := prev["aws_role_arn"].(string)
	if !roleARNRe.MatchString(arn) {
		return nil
	}
	role, _ := iamRoleName(arn)
	var target string
	err := tx.QueryRow(ctx, `SELECT t.id::text FROM targets t, halts h WHERE t.org_id::text=$1 AND t.kind LIKE 'aws-%' AND t.attributes->>'role' = $2
		AND h.id::text = $3 AND ($4 OR h.resumed_at IS NULL)
		AND NOT EXISTS (SELECT 1 FROM containments c WHERE c.halt_id = h.id AND c.action = 'revoke_sessions' AND c.params->>'role' = $5)
		ORDER BY t.name LIMIT 1`, org, arn, haltID, dry, role).Scan(&target)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return insertRevocation(ctx, tx, org, target, "revoke_sessions", map[string]string{"role": role},
		"kill switch: revoke the AWS role behind the agent's ServiceAccount (IRSA)", "holdfast", haltID, dry)
}

// runnerAuthRevoke is runnerAuth that also accepts, until revoke_grace_until, a runner token a level 2+ halt
// revoked from a cluster with revocations to run, when the request carries proof of the cluster's signing key
// (runnerapi.ProofHeader over LeaseProof, or ResultProof for taskID). That identity is RevokeOnly: it can lease
// and report only the revocation tasks of unresumed halts. A bearer token alone is not enough: it would hand the
// integration credentials of those tasks to whoever stole it.
func (s *Server) runnerAuthRevoke(r *http.Request, version, taskID string) (*runnerIdentity, error) {
	id, err := s.runnerAuth(r, version)
	var ae *apiError
	if err == nil || !errors.As(err, &ae) || ae.Code != http.StatusUnauthorized || bearer(r) == "" {
		return id, err
	}
	g := runnerIdentity{RevokeOnly: true}
	e := s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT c.id, c.name, c.org_id, c.public_key, o.suspended FROM clusters c JOIN orgs o ON o.id = c.org_id
			WHERE c.revoke_grace_token_hash=$1 AND c.revoke_grace_until > now()`, HashToken(bearer(r))).Scan(&g.ClusterID, &g.ClusterName, &g.OrgID, &g.PublicKey, &g.Suspended)
	})
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, err
	}
	if e != nil {
		return nil, e
	}
	if !validProof(r.Header.Get(runnerapi.ProofHeader), g.PublicKey, g.ClusterID, taskID, time.Now()) {
		return nil, err // the same 401: no hint that the token is still in its grace window
	}
	return &g, nil
}

// validProof checks "<unix seconds>.<signature>" over the lease or result message, within proofSkew of now.
func validProof(h, pubPEM, clusterID, taskID string, now time.Time) bool {
	ts, sig, ok := strings.Cut(h, ".")
	sec, err := strconv.ParseInt(ts, 10, 64)
	if !ok || err != nil {
		return false
	}
	t := time.Unix(sec, 0)
	if d := now.Sub(t); d > proofSkew || d < -proofSkew {
		return false
	}
	msg := runnerapi.LeaseProof(clusterID, t)
	if taskID != "" {
		msg = runnerapi.ResultProof(clusterID, taskID, t)
	}
	return verifyRunnerSig(pubPEM, msg, sig) == nil
}

// revokeOnlyTask refuses a RevokeOnly identity any task but a revocation of an unresumed halt.
func revokeOnlyTask(ctx context.Context, tx pgx.Tx, id *runnerIdentity, taskID string) error {
	if !id.RevokeOnly {
		return nil
	}
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM integration_tasks k JOIN containments c ON c.id = k.containment_id JOIN halts h ON h.id = c.halt_id
		WHERE k.id::text=$1 AND k.kind='contain' AND h.resumed_at IS NULL)`, taskID).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return errNotFound
	}
	return nil
}
