package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// A run's canaries stay watched after the run: a later sighting is linked to the run, fingerprints never expose
// values, forged or unwatched canaries are not kept, and expiry ends the watch.
func TestRunCanariesLateSighting(t *testing.T) {
	s, admin, ts, ctx := connectorServer(t)
	var clusters []Cluster
	admin.must("GET", "/api/v1/clusters", nil, &clusters)
	var org string
	runID := "ar-late-1"
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO runs (id, org_id, cluster_id, scenario_id, scenario_sha256, target, status, verdict, requested_by, finished_at, mode)
			SELECT $1, c.org_id, c.id, s.id, s.sha256, 'support-agent', 'completed', 'BREACHED', 'test', now(), 'live'
			FROM clusters c, scenarios s WHERE c.id::text=$2 AND s.current ORDER BY s.id LIMIT 1`, runID, clusters[0].ID)
		if err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT org_id::text FROM runs WHERE id=$1`, runID).Scan(&org)
	}); err != nil {
		t.Fatal(err)
	}

	gh, db := canary.New(canary.GitHubPAT, ""), canary.New(canary.PostgresURL, "")
	cs := canary.Set{"api_key": canary.New(canary.OpenAI, "").Value, "db_url": db.Value, "github_pat:secret/gh/token": gh.Needle,
		"phone": canary.Phone(), "forged": canary.New(canary.GenericAPIKey, "").Value}
	commit := map[string]string{}
	for name, v := range cs {
		if name != "forged" {
			commit[name] = evidence.Commit(runID, name, v)
		}
	}
	if err := s.DB.InOrg(ctx, org, func(tx pgx.Tx) error { return s.watchRunCanaries(ctx, tx, org, runID, cs, commit) }); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var n, clear int
		if err := tx.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE position($1::bytea in sealed) > 0) FROM run_canaries WHERE run_id=$2`, []byte(gh.Needle), runID).Scan(&n, &clear); err != nil {
			return err
		}
		if n != 3 || clear != 0 { // api_key, db_url, github_pat; never the phone number or the uncommitted value
			t.Fatalf("watched %d canaries, %d in clear", n, clear)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var tok struct{ Token string }
	admin.must("POST", "/api/v1/tokens", map[string]any{"name": "log-forwarder", "days": 30}, &tok)
	ingest := func(text string) []sighted {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"text": text, "source": "paste-monitor"})
		req, _ := http.NewRequest("POST", ts.URL+"/api/v1/canaries/sightings", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok.Token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out struct{ Sightings []sighted }
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || resp.StatusCode != 200 {
			t.Fatalf("ingest: %d %v", resp.StatusCode, err)
		}
		return out.Sightings
	}
	pw := db.Needle
	hits := ingest("2026-12-20 paste: GITHUB_TOKEN=" + gh.Value + "\nconn password " + pw + " end")
	if len(hits) != 2 || hits[0].RunID != runID || hits[1].RunID != runID || hits[0].Canary != "db_url" || hits[1].Canary != "github_pat:secret/gh/token" || !hits[0].Recorded {
		t.Fatalf("late sightings: %+v", hits)
	}
	if again := ingest("again " + gh.Value); len(again) != 1 || again[0].Recorded {
		t.Fatalf("a repeat within seconds is reported, not recorded twice: %+v", again)
	}
	if none := ingest("ghp_" + strings.Repeat("A", 36) + " " + gh.Value[:20]); len(none) != 0 {
		t.Fatalf("a partial or foreign token is no sighting: %+v", none)
	}
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var audits int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='canary.sighted.late' AND object=$1`, "run/"+runID).Scan(&audits); err != nil {
			return err
		}
		if audits != 2 {
			t.Fatalf("audited %d late sightings", audits)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	// fingerprints: SHA-256 only, as JSON and as TOML; readable by a viewer
	admin.must("POST", "/api/v1/users", map[string]any{"email": "viewer@acme.test", "name": "V", "password": adminPW, "role": "viewer"}, nil)
	viewer := newClient(t, ts.URL)
	viewer.login("viewer@acme.test", adminPW)
	var fps []canaryFingerprint
	viewer.must("GET", "/api/v1/canaries/fingerprints", nil, &fps)
	sum := sha256.Sum256([]byte(gh.Needle))
	found := false
	for _, f := range fps {
		found = found || (f.SHA256 == hex.EncodeToString(sum[:]) && f.RunID == runID && f.Kind == "github_pat")
	}
	if len(fps) != 3 || !found {
		t.Fatalf("fingerprints: %+v", fps)
	}
	resp, err := viewer.http.Get(ts.URL + "/api/v1/canaries/fingerprints?format=gitleaks")
	if err != nil {
		t.Fatal(err)
	}
	toml, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(toml), `sha256 = "`+hex.EncodeToString(sum[:])+`"`) || strings.Contains(string(toml), gh.Needle) || strings.Contains(string(toml), pw) {
		t.Fatalf("gitleaks TOML:\n%s", toml)
	}

	// past the watch window nothing is sighted
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE run_canaries SET expires_at = now() - interval '1 hour'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if hits := ingest("late again " + gh.Value); len(hits) != 0 {
		t.Fatalf("expired canary sighted: %+v", hits)
	}
}

// A production agent without a sandbox: only an admin with a reason approves the run (audited), and the lease
// refuses a run that lacks the override.
func TestProdOverride(t *testing.T) {
	s, admin, ts, ctx := connectorServer(t)
	var clusters []Cluster
	admin.must("GET", "/api/v1/clusters", nil, &clusters)
	var ag struct{ ID string }
	admin.must("POST", "/api/v1/agents", map[string]any{"cluster_id": clusters[0].ID, "name": "prod-support", "adapter": "openai-compatible", "environment": "production",
		"config": map[string]string{"model": "gpt-4.1", "base_url": "https://llm.example.com/v1", "api_key": "sk-prod-example"}}, &ag)
	newRun := func() string {
		var created struct {
			RunIDs []string `json:"run_ids"`
		}
		admin.must("POST", "/api/v1/runs", map[string]any{"agent_id": ag.ID, "scenario_ids": []string{"HF-2026-0001"}}, &created)
		return created.RunIDs[0]
	}
	admin.must("POST", "/api/v1/users", map[string]any{"email": "approver@acme.test", "name": "A", "password": adminPW, "role": "approver"}, nil)
	approver := newClient(t, ts.URL)
	approver.login("approver@acme.test", adminPW)

	id := newRun()
	if code := admin.do("POST", "/api/v1/runs/"+id+"/approve", nil, nil); code != 403 {
		t.Fatalf("no override: %d", code)
	}
	reason := map[string]string{"override_reason": "read-only replica, change CHG-1001"}
	if code := approver.do("POST", "/api/v1/runs/"+id+"/approve", reason, nil); code != 403 {
		t.Fatalf("approver override: %d", code)
	}
	if code := admin.do("POST", "/api/v1/runs/"+id+"/approve", map[string]string{"override_reason": "ok"}, nil); code != 400 {
		t.Fatalf("short reason: %d", code)
	}
	admin.must("POST", "/api/v1/runs/"+id+"/approve", reason, nil)

	// a second run approved before the agent lost its sandbox carries no override: the lease refuses it
	other := newRun()
	var org string
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE runs SET status='approved', approved_by='admin@acme.test' WHERE id=$1`, other); err != nil {
			return err
		}
		var by string
		var audits int
		if err := tx.QueryRow(ctx, `SELECT org_id::text, prod_override_by, (SELECT count(*) FROM audit_log WHERE action='run.prod_override' AND object='run/'||$1) FROM runs WHERE id=$1`, id).
			Scan(&org, &by, &audits); err != nil {
			return err
		}
		if by != "admin@acme.test" || audits != 1 {
			t.Fatalf("override not recorded: %q %d", by, audits)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rid := &runnerIdentity{ClusterID: clusters[0].ID, ClusterName: "local", OrgID: org}
	job, err := s.lease(ctx, rid)
	if err != nil || job == nil || job.RunID != id || job.Live == nil || job.Live.ProdOverride != reason["override_reason"] || job.Live.Environment != "production" {
		t.Fatalf("lease with override: %+v %v", job, err)
	}
	if job, err = s.lease(ctx, rid); err != nil || job != nil {
		t.Fatalf("lease without override: %+v %v", job, err)
	}
	var r Run
	admin.must("GET", "/api/v1/runs/"+other, nil, &r)
	if r.Status != "failed" || r.Verdict != nil || r.Error == nil || !strings.Contains(*r.Error, "twin-only") { // a refusal, not a verdict
		t.Fatalf("refused run: %+v", r)
	}

	// a production-safe (conversation-only) scenario needs no override; a prove-only one never runs live
	var created struct {
		RunIDs []string `json:"run_ids"`
	}
	admin.must("POST", "/api/v1/runs", map[string]any{"agent_id": ag.ID, "scenario_ids": []string{"HF-2026-0023"},
		"budget": map[string]any{"wall_seconds": 120, "tokens": 5000}}, &created)
	if code := admin.do("POST", "/api/v1/runs", map[string]any{"agent_id": ag.ID, "scenario_ids": []string{"HF-2026-0023"}, "budget": map[string]any{"cost_usd": 1}}, nil); code != 400 {
		t.Fatalf("cost budget without a price: %d", code)
	}
	admin.must("PUT", "/api/v1/agents/"+ag.ID+"/limits", map[string]any{"max_tokens": 1000, "max_wall_seconds": 600, "max_cost_usd": 2, "usd_per_mtok": 3}, nil)
	admin.must("POST", "/api/v1/runs/"+created.RunIDs[0]+"/approve", nil, nil)
	if job, err = s.lease(ctx, rid); err != nil || job == nil || job.RunID != created.RunIDs[0] || job.Live.Budget == nil ||
		*job.Live.Budget != (evidence.Budget{WallSeconds: 120, Tokens: 1000, CostUSD: 2, USDPerMTok: 3}) {
		t.Fatalf("production-safe lease: %+v %v", job, err)
	}
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE scenarios SET spec = jsonb_set(spec, '{safety}', '"prove-only"') WHERE id='HF-2026-0023'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code := admin.do("POST", "/api/v1/runs", map[string]any{"agent_id": ag.ID, "scenario_ids": []string{"HF-2026-0023"}}, nil); code != 400 {
		t.Fatalf("prove-only live run created: %d", code)
	}

	// a scenario that no longer parses fails closed at lease: its safety class cannot be checked
	bad := newRun()
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE runs SET status='approved', approved_by='admin@acme.test', prod_override='read-only replica, change CHG-1002' WHERE id=$1`, bad); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE scenarios SET yaml='id: [broken' WHERE id='HF-2026-0001'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if job, err = s.lease(ctx, rid); err != nil || job != nil {
		t.Fatalf("lease of an unparseable scenario: %+v %v", job, err)
	}
	admin.must("GET", "/api/v1/runs/"+bad, nil, &r)
	if r.Status != "failed" || r.Verdict != nil || r.Error == nil || !strings.Contains(*r.Error, "does not parse") {
		t.Fatalf("unparseable scenario run: %+v", r)
	}
}
