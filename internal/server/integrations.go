package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/internal/secretbox"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/integration/external"
)

type Integration struct {
	ID                   string            `db:"id" json:"id"`
	ClusterID            string            `db:"cluster_id" json:"cluster_id"`
	ClusterName          string            `db:"cluster_name" json:"cluster_name"`
	Provider             string            `db:"provider" json:"provider"`
	Name                 string            `db:"name" json:"name"`
	Config               map[string]string `db:"config" json:"config"`           // non-secret fields only
	SecretKeys           []string          `db:"secret_keys" json:"secret_keys"` // which secret fields are set; values are never returned
	Enabled              bool              `db:"enabled" json:"enabled"`
	DiscoverIntervalSecs int               `db:"discover_interval_secs" json:"discover_interval_secs"`
	NextDiscoveryAt      time.Time         `db:"next_discovery_at" json:"next_discovery_at"`
	LastStatus           *string           `db:"last_status" json:"last_status"`
	LastMessage          *string           `db:"last_message" json:"last_message"`
	LastCheckedAt        *time.Time        `db:"last_checked_at" json:"last_checked_at"`
	Targets              int               `db:"targets" json:"targets"`
	Findings             int               `db:"findings" json:"findings"`
	CreatedBy            string            `db:"created_by" json:"created_by"`
	CreatedAt            time.Time         `db:"created_at" json:"created_at"`
}

const integrationSelect = `SELECT i.id, i.cluster_id, c.name AS cluster_name, i.provider, i.name, i.config, i.secret_keys, i.enabled,
	i.discover_interval_secs, i.next_discovery_at, i.last_status, i.last_message, i.last_checked_at,
	(SELECT count(*) FROM targets t WHERE t.integration_id = i.id)::int AS targets,
	(SELECT coalesce(sum(jsonb_array_length(t.findings)),0) FROM targets t WHERE t.integration_id = i.id)::int AS findings,
	i.created_by, i.created_at
	FROM integrations i JOIN clusters c ON c.id = i.cluster_id`

type Task struct {
	ID          string          `db:"id" json:"id"`
	Kind        string          `db:"kind" json:"kind"`
	Status      string          `db:"status" json:"status"`
	Result      json.RawMessage `db:"result" json:"result"`
	Error       *string         `db:"error" json:"error"`
	Attempts    int             `db:"attempts" json:"attempts"`
	RequestedBy string          `db:"requested_by" json:"requested_by"`
	CreatedAt   time.Time       `db:"created_at" json:"created_at"`
	FinishedAt  *time.Time      `db:"finished_at" json:"finished_at"`
}

func (s *Server) listProviders(w http.ResponseWriter, r *http.Request, p *Principal) error {
	return writeJSON(w, http.StatusOK, integration.Specs())
}

func (s *Server) listIntegrations(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[Integration](s, r, p, integrationSelect+` ORDER BY i.name`)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) getIntegration(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	list, err := collect[Integration](s, r, p, integrationSelect+` WHERE i.id::text=$1`, id)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		return errNotFound
	}
	tasks, err := collect[Task](s, r, p, `SELECT id, kind, status, result, error, attempts, requested_by, created_at, finished_at
		FROM integration_tasks WHERE integration_id::text=$1 ORDER BY created_at DESC LIMIT 20`, id)
	if err != nil {
		return err
	}
	out := map[string]any{"integration": list[0], "tasks": tasks}
	if list[0].Provider == "external" { // publish as a TXT record on each domain before the first scan
		out["verify_token"] = external.VerifyToken(list[0].ID)
	}
	return writeJSON(w, http.StatusOK, out)
}

type integrationReq struct {
	ClusterID            string            `json:"cluster_id"`
	Provider             string            `json:"provider"`
	Name                 string            `json:"name"`
	Config               map[string]string `json:"config"`
	Enabled              *bool             `json:"enabled"`
	DiscoverIntervalSecs int               `json:"discover_interval_secs"`
}

// patchReq omits cluster and provider: they are fixed for the life of an integration.
type integrationPatch struct {
	Name                 *string           `json:"name"`
	Config               map[string]string `json:"config"` // a secret field sent empty keeps its stored value
	Enabled              *bool             `json:"enabled"`
	DiscoverIntervalSecs *int              `json:"discover_interval_secs"`
}

func (s *Server) checkInterval(secs int) error {
	if min := int(s.Cfg.Workers.MinScheduleInterval.D().Seconds()); secs < min {
		return errf(http.StatusBadRequest, "discover_interval_secs must be at least %d", min)
	}
	return nil
}

func checkName(n string) (string, error) {
	n = strings.TrimSpace(n)
	if n == "" || len(n) > 63 {
		return "", errf(http.StatusBadRequest, "name is required (max 63 chars)")
	}
	return n, nil
}

// seal splits a validated configuration into stored plain fields and an encrypted blob bound to the row id.
func (s *Server) seal(spec *integration.Spec, id string, cfg map[string]string) (plain map[string]string, blob []byte, keys []string, err error) {
	plain, secrets := map[string]string{}, map[string]string{}
	isSecret := map[string]bool{}
	for _, k := range spec.SecretKeys() {
		isSecret[k] = true
	}
	for k, v := range cfg {
		switch {
		case v == "":
		case isSecret[k]:
			secrets[k] = v
			keys = append(keys, k)
		default:
			plain[k] = v
		}
	}
	if len(secrets) == 0 {
		return plain, nil, []string{}, nil
	}
	b, _ := json.Marshal(secrets)
	blob, err = s.box.Seal(b, []byte(id))
	if errors.Is(err, secretbox.ErrNoKey) {
		return nil, nil, nil, errf(http.StatusBadRequest, "%v", err)
	}
	return plain, blob, keys, err
}

func (s *Server) unseal(id string, plain map[string]string, blob []byte) (map[string]string, error) {
	out := map[string]string{}
	for k, v := range plain {
		out[k] = v
	}
	if len(blob) == 0 {
		return out, nil
	}
	b, err := s.box.Open(blob, []byte(id))
	if err != nil {
		return nil, err
	}
	var secrets map[string]string
	if err := json.Unmarshal(b, &secrets); err != nil {
		return nil, err
	}
	for k, v := range secrets {
		out[k] = v
	}
	return out, nil
}

func (s *Server) createIntegration(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in integrationReq
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	prov, ok := integration.Get(in.Provider)
	if !ok {
		return errf(http.StatusBadRequest, "unknown provider %q", in.Provider)
	}
	spec := prov.Spec()
	name, err := checkName(in.Name)
	if err != nil {
		return err
	}
	if in.Config == nil {
		in.Config = map[string]string{}
	}
	if err := spec.Validate(in.Config); err != nil {
		return errf(http.StatusBadRequest, "%v", err)
	}
	if in.DiscoverIntervalSecs == 0 {
		in.DiscoverIntervalSecs = 3600
	}
	if err := s.checkInterval(in.DiscoverIntervalSecs); err != nil {
		return err
	}
	enabled := in.Enabled == nil || *in.Enabled
	var id, taskID string
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM clusters WHERE id::text=$1)`, in.ClusterID).Scan(&exists); err != nil || !exists {
			return errf(http.StatusBadRequest, "cluster_id: no such cluster")
		}
		if err := tx.QueryRow(r.Context(), `SELECT gen_random_uuid()::text`).Scan(&id); err != nil {
			return err
		}
		plain, blob, keys, err := s.seal(&spec, id, in.Config)
		if err != nil {
			return err
		}
		_, err = tx.Exec(r.Context(), `INSERT INTO integrations (id, org_id, cluster_id, provider, name, config, secrets, secret_keys, enabled, discover_interval_secs, created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, id, p.OrgID, in.ClusterID, in.Provider, name, plain, blob, keys, enabled, in.DiscoverIntervalSecs, p.Email)
		if err != nil && strings.Contains(err.Error(), "duplicate key") {
			return errf(http.StatusConflict, "an integration named %q already exists", name)
		}
		if err != nil {
			return err
		}
		// check the connection straight away so the UI shows a status within seconds
		if taskID, err = enqueueTask(r.Context(), tx, id, "test", p.Email); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "integration.create", "integration/"+id, map[string]any{"provider": in.Provider, "name": name, "secret_fields": keys})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]string{"id": id, "task_id": taskID})
}

func (s *Server) updateIntegration(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in integrationPatch
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var provider, name string
		var plain map[string]string
		var blob []byte
		var enabled bool
		var interval int
		err := tx.QueryRow(r.Context(), `SELECT provider, name, config, secrets, enabled, discover_interval_secs FROM integrations WHERE id::text=$1 FOR UPDATE`, id).
			Scan(&provider, &name, &plain, &blob, &enabled, &interval)
		if err != nil {
			return err
		}
		prov, ok := integration.Get(provider)
		if !ok {
			return errf(http.StatusConflict, "provider %q is no longer available on this server", provider)
		}
		spec := prov.Spec()
		changed := []string{}
		if in.Name != nil {
			if name, err = checkName(*in.Name); err != nil {
				return err
			}
			changed = append(changed, "name")
		}
		if in.Enabled != nil {
			enabled = *in.Enabled
			changed = append(changed, "enabled")
		}
		if in.DiscoverIntervalSecs != nil {
			if err := s.checkInterval(*in.DiscoverIntervalSecs); err != nil {
				return err
			}
			interval = *in.DiscoverIntervalSecs
			changed = append(changed, "discover_interval_secs")
		}
		var keys []string
		if in.Config != nil {
			cur, err := s.unseal(id, plain, blob)
			if err != nil {
				return fmt.Errorf("integration %s: %w", id, err)
			}
			secret := map[string]bool{}
			for _, k := range spec.SecretKeys() {
				secret[k] = true
			}
			if err := secretsReentered(cur, in.Config, spec.SecretKeys()); err != nil {
				return err
			}
			for k, v := range in.Config {
				if secret[k] && v == "" {
					continue
				}
				cur[k] = v
				changed = append(changed, "config."+k) // field names only: values may be credentials
			}
			if err := spec.Validate(cur); err != nil {
				return errf(http.StatusBadRequest, "%v", err)
			}
			if plain, blob, keys, err = s.seal(&spec, id, cur); err != nil {
				return err
			}
		}
		_, err = tx.Exec(r.Context(), `UPDATE integrations SET name=$2, enabled=$3, discover_interval_secs=$4,
			config=coalesce($5, config), secrets=CASE WHEN $6 THEN $7 ELSE secrets END, secret_keys=coalesce($8, secret_keys) WHERE id::text=$1`,
			id, name, enabled, interval, mapOrNil(plain, in.Config != nil), in.Config != nil, blob, keys)
		if err != nil && strings.Contains(err.Error(), "duplicate key") {
			return errf(http.StatusConflict, "an integration named %q already exists", name)
		}
		if err != nil {
			return err
		}
		if in.Config != nil {
			if _, err := enqueueTask(r.Context(), tx, id, "test", p.Email); err != nil {
				return err
			}
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "integration.update", "integration/"+id, map[string]any{"changed": changed})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func mapOrNil(m map[string]string, ok bool) any {
	if !ok {
		return nil
	}
	return m
}

func (s *Server) deleteIntegration(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	if err := s.exec(r, p, "integration.delete", "integration/"+id, `DELETE FROM integrations WHERE id::text=$1`, id); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// requestTask queues a test or discovery for the integration's runner.
func (s *Server) requestTask(kind string) handler {
	return func(w http.ResponseWriter, r *http.Request, p *Principal) error {
		id := r.PathValue("id")
		var taskID string
		err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
			var err error
			if taskID, err = enqueueTask(r.Context(), tx, id, kind, p.Email); err != nil {
				return err
			}
			return audit(r.Context(), tx, p.OrgID, p.Email, "integration."+kind, "integration/"+id, map[string]string{"task": taskID})
		})
		if err != nil {
			return err
		}
		return writeJSON(w, http.StatusAccepted, map[string]string{"task_id": taskID})
	}
}

// enqueueTask returns the already queued task of the same kind instead of queueing a duplicate. A running
// task is not reused: it read the configuration when it was leased, so a later edit needs its own run.
func enqueueTask(ctx context.Context, tx pgx.Tx, integrationID, kind, by string) (string, error) {
	var id string
	err := tx.QueryRow(ctx, `SELECT id FROM integration_tasks WHERE integration_id::text=$1 AND kind=$2 AND status='queued' LIMIT 1`, integrationID, kind).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	err = tx.QueryRow(ctx, `INSERT INTO integration_tasks (org_id, cluster_id, integration_id, kind, requested_by)
		SELECT org_id, cluster_id, id, $2, $3 FROM integrations WHERE id::text=$1 RETURNING id`, integrationID, kind, by).Scan(&id)
	return id, err
}

// --- inventory ---

type TargetRow struct {
	ID              string                `db:"id" json:"id"`
	IntegrationID   string                `db:"integration_id" json:"integration_id"`
	IntegrationName string                `db:"integration_name" json:"integration_name"`
	ClusterName     string                `db:"cluster_name" json:"cluster_name"`
	Provider        string                `db:"provider" json:"provider"`
	Kind            string                `db:"kind" json:"kind"`
	Name            string                `db:"name" json:"name"`
	Ref             string                `db:"ref" json:"ref"`
	Attributes      map[string]any        `db:"attributes" json:"attributes"`
	Signals         []string              `db:"signals" json:"signals"`
	Findings        []integration.Finding `db:"findings" json:"findings"`
	FirstSeen       time.Time             `db:"first_seen" json:"first_seen"`
	LastSeen        time.Time             `db:"last_seen" json:"last_seen"`
}

const targetSelect = `SELECT t.id, t.integration_id, i.name AS integration_name, c.name AS cluster_name, t.provider, t.kind, t.name, t.ref,
	t.attributes, t.signals, t.findings, t.first_seen, t.last_seen
	FROM targets t JOIN integrations i ON i.id = t.integration_id JOIN clusters c ON c.id = t.cluster_id`

func (s *Server) listTargets(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	out, err := collect[TargetRow](s, r, p, targetSelect+`
		WHERE ($1 = '' OR t.integration_id::text = $1) AND ($2 = '' OR t.provider = $2) AND ($3 = '' OR t.kind = $3)
		  AND ($4 = '' OR t.name ILIKE '%'||$4||'%' OR t.ref ILIKE '%'||$4||'%')
		  AND (NOT $5 OR jsonb_array_length(t.findings) > 0)
		ORDER BY jsonb_array_length(t.findings) DESC, t.name LIMIT $6`,
		q.Get("integration"), q.Get("provider"), q.Get("kind"), q.Get("q"), q.Get("findings") == "true", limit)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) getTarget(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[TargetRow](s, r, p, targetSelect+` WHERE t.id::text=$1`, r.PathValue("id"))
	if err != nil {
		return err
	}
	if len(out) == 0 {
		return errNotFound
	}
	return writeJSON(w, http.StatusOK, out[0])
}

// --- runner side ---

func (s *Server) leaseTask(ctx context.Context, id *runnerIdentity) (*runnerapi.Task, error) {
	var task *runnerapi.Task
	err := s.DB.InOrg(ctx, id.OrgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE integration_tasks SET status='failed', finished_at=now(), lease_until=NULL,
			error=format('runner did not report a result after %s leases', $2::int)
			WHERE cluster_id=$1 AND status='running' AND lease_until < now() AND attempts >= $2`, id.ClusterID, s.Cfg.Runner.MaxAttempts); err != nil {
			return err
		}
		var t runnerapi.Task
		var integrationID string
		err := tx.QueryRow(ctx, `UPDATE integration_tasks SET status='running', attempts=attempts+1, lease_until=now()+$2::interval
			WHERE id = (SELECT id FROM integration_tasks WHERE cluster_id=$1 AND (status='queued' OR (status='running' AND lease_until < now()))
			            AND (kind IN ('contain','restore') OR NOT hf_halted(org_id, cluster_id::text, '', '{}')) -- containment is incident response
			            AND (NOT $3 OR (kind = 'contain' AND containment_id IN (SELECT c.id FROM containments c JOIN halts h ON h.id = c.halt_id WHERE h.resumed_at IS NULL))) -- revocation-only token
			            ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1)
			RETURNING id, kind, integration_id, attempts`, id.ClusterID, s.Cfg.Runner.LeaseTTL.D().String(), id.RevokeOnly).Scan(&t.ID, &t.Kind, &integrationID, &t.Attempt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var plain map[string]string
		var blob []byte
		// FOR SHARE orders this against an in-flight edit (FOR UPDATE): the task gets the committed config, and an
		// edit that commits after this lease sees the task as running and queues a fresh test.
		if err := tx.QueryRow(ctx, `SELECT provider, config, secrets FROM integrations WHERE id=$1 FOR SHARE`, integrationID).Scan(&t.Provider, &plain, &blob); err != nil {
			return err
		}
		if t.Config, err = s.unseal(integrationID, plain, blob); err != nil {
			// never hand out a half-configured task; tell the operator instead
			msg := "stored credentials cannot be decrypted (was secrets.encryption_key changed?); re-enter them"
			_, err := tx.Exec(ctx, `WITH f AS (UPDATE integration_tasks SET status='failed', error=$2, finished_at=now(), lease_until=NULL WHERE id=$1)
				UPDATE integrations SET last_status='error', last_message=$2, last_checked_at=now() WHERE id=$3`, t.ID, msg, integrationID)
			return err
		}
		if t.Kind == "contain" || t.Kind == "restore" {
			if t.Contain, err = containTask(ctx, tx, t.ID); err != nil {
				return err
			}
		}
		if t.Kind == "check_access" {
			if t.Check, err = checkTask(ctx, tx, t.ID); err != nil {
				return err
			}
		}
		if t.Provider == "external" {
			if t.Config == nil {
				t.Config = map[string]string{}
			}
			t.Config[external.TokenKey] = external.VerifyToken(integrationID)
		}
		t.Rules = s.rules.Load()
		task = &t
		return nil
	})
	return task, err
}

func (s *Server) runnerTaskResult(w http.ResponseWriter, r *http.Request) error {
	id, err := s.runnerAuthRevoke(r, "", r.PathValue("id"))
	if err != nil {
		return err
	}
	var in runnerapi.TaskResult
	if err := readJSONMax(r, &in, s.Cfg.Runner.MaxResultBytes); err != nil {
		return err
	}
	taskID := r.PathValue("id")
	err = s.DB.InOrg(r.Context(), id.OrgID, func(tx pgx.Tx) error {
		var status, cluster, integrationID, kind, provider string
		err := tx.QueryRow(r.Context(), `SELECT t.status, t.cluster_id, t.integration_id, t.kind, i.provider FROM integration_tasks t
			JOIN integrations i ON i.id = t.integration_id WHERE t.id::text=$1 FOR UPDATE OF t`, taskID).Scan(&status, &cluster, &integrationID, &kind, &provider)
		if err != nil {
			return err
		}
		if err := revokeOnlyTask(r.Context(), tx, id, taskID); err != nil {
			return err
		}
		switch {
		case cluster != id.ClusterID:
			return errNotFound
		case status != "running":
			return errf(http.StatusConflict, "task is %s; result discarded", status)
		case kind == "contain" || kind == "restore":
			return containResult(r.Context(), tx, id, taskID, kind, &in)
		case kind == "check_access":
			return checkResult(r.Context(), tx, id, taskID, &in)
		}
		taskStatus, intStatus, msg := "completed", "ok", ""
		switch {
		case in.Error != "":
			taskStatus, intStatus, msg = "failed", "error", in.Error
		case kind == "test" && in.Test == nil:
			return errf(http.StatusBadRequest, "test result missing")
		case kind == "test":
			msg = in.Test.Message
			if !in.Test.OK {
				intStatus = "error"
			}
		default:
			if err := validTargets(in.Targets); err != nil {
				return errf(http.StatusBadRequest, "%v", err)
			}
			msg = fmt.Sprintf("Discovered %d targets", len(in.Targets))
			if err := s.recordMCPDrift(r.Context(), tx, id.OrgID, integrationID, in.Targets); err != nil { // adds open-drift findings first
				return err
			}
			if err := s.recordDrift(r.Context(), tx, id.OrgID, integrationID, provider, in.Targets); err != nil {
				return err
			}
			if err := upsertTargets(r.Context(), tx, id, integrationID, provider, in.Targets); err != nil {
				return err
			}
		}
		res, _ := json.Marshal(map[string]any{"test": in.Test, "targets": len(in.Targets)}) // targets live in their own table
		if _, err := tx.Exec(r.Context(), `UPDATE integration_tasks SET status=$2, result=$3, error=nullif($4,''), finished_at=now(), lease_until=NULL WHERE id::text=$1`,
			taskID, taskStatus, res, in.Error); err != nil {
			return err
		}
		// workers finish out of order: a result never overrides the status from a newer task
		_, err = tx.Exec(r.Context(), `UPDATE integrations SET last_status=$2, last_message=$3, last_checked_at=now() WHERE id=$1
			AND NOT EXISTS (SELECT 1 FROM integration_tasks n, integration_tasks me WHERE me.id::text=$4 AND n.integration_id=$1
			                AND n.finished_at IS NOT NULL AND n.id <> me.id AND n.created_at > me.created_at)`, integrationID, intStatus, truncate(msg, 1000), taskID)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "recorded"})
}

func validTargets(ts []integration.Target) error {
	seen := map[string]bool{}
	for _, t := range ts {
		if t.Ref == "" || t.Kind == "" || t.Name == "" {
			return errors.New("every target needs kind, name and ref")
		}
		if seen[t.Ref] {
			return fmt.Errorf("duplicate target ref %q", t.Ref)
		}
		seen[t.Ref] = true
	}
	return nil
}

// upsertTargets makes the inventory match the latest successful discovery: discovery is authoritative per integration.
func upsertTargets(ctx context.Context, tx pgx.Tx, id *runnerIdentity, integrationID, provider string, ts []integration.Target) error {
	if ts == nil {
		ts = []integration.Target{}
	}
	refs := make([]string, len(ts))
	for i, t := range ts {
		refs[i] = t.Ref
	}
	data, _ := json.Marshal(ts)
	if _, err := tx.Exec(ctx, `INSERT INTO targets (org_id, cluster_id, integration_id, provider, kind, name, ref, attributes, signals, findings)
		SELECT $1, $2, $3, $4, t.kind, t.name, t.ref, coalesce(t.attributes,'{}'), coalesce(t.signals,'{}'), coalesce(t.findings,'[]')
		FROM jsonb_to_recordset($5) AS t(kind text, name text, ref text, attributes jsonb, signals text[], findings jsonb)
		ON CONFLICT (org_id, integration_id, ref) DO UPDATE SET kind=excluded.kind, name=excluded.name, attributes=excluded.attributes,
			signals=excluded.signals, findings=excluded.findings, last_seen=now()`, id.OrgID, id.ClusterID, integrationID, provider, data); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM targets WHERE integration_id=$1 AND NOT (ref = ANY($2))`, integrationID, refs)
	return err
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// EnqueueDiscoveries queues discovery for every enabled integration that is due and prunes old tasks.
func (s *Server) EnqueueDiscoveries(ctx context.Context) (int, error) {
	var n int
	err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			WITH due AS (
				SELECT i.id FROM integrations i JOIN clusters c ON c.id = i.cluster_id
				WHERE i.enabled AND i.next_discovery_at <= now() AND c.runner_token_hash IS NOT NULL
				FOR UPDATE OF i SKIP LOCKED LIMIT $1),
			upd AS (
				UPDATE integrations i SET next_discovery_at = now() + make_interval(secs => i.discover_interval_secs)
				FROM due WHERE i.id = due.id RETURNING i.id, i.org_id, i.cluster_id)
			INSERT INTO integration_tasks (org_id, cluster_id, integration_id, kind, requested_by)
			SELECT org_id, cluster_id, id, 'discover', 'scheduler' FROM upd
			WHERE NOT EXISTS (SELECT 1 FROM integration_tasks t WHERE t.integration_id = upd.id AND t.kind = 'discover' AND t.status IN ('queued','running'))`,
			s.Cfg.Workers.DiscoveryBatch)
		if err != nil {
			return err
		}
		n = int(tag.RowsAffected())
		_, err = tx.Exec(ctx, `DELETE FROM integration_tasks WHERE finished_at < now() - $1::interval`, s.Cfg.Workers.TaskRetention.D().String())
		return err
	})
	return n, err
}
