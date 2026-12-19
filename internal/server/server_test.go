package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/db"
	"github.com/Karthik-099/holdfast/internal/runner"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// Needs PostgreSQL: HOLDFAST_TEST_DATABASE_URL=postgres://hf_app:hf_app@127.0.0.1:55432/holdfast_test
// Each test gets its own schema, so tests never see each other's data. The role must not be a superuser,
// otherwise row-level security is bypassed and the isolation checks are meaningless.
func testDB(t *testing.T) *db.DB {
	url := os.Getenv("HOLDFAST_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("HOLDFAST_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	b := make([]byte, 4)
	rand.Read(b)
	schema := "t_" + hex.EncodeToString(b)
	admin, err := db.Open(ctx, url, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Pool.Exec(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	d, err := db.Open(ctx, url+sep+"search_path="+schema, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		d.Close()
		admin.Pool.Exec(context.Background(), "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	})
	if err := d.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := d.Migrate(ctx); err != nil { // idempotent on restart
		t.Fatal(err)
	}
	return d
}

type client struct {
	t    *testing.T
	base string
	http *http.Client
}

func newClient(t *testing.T, base string) *client {
	jar, _ := cookiejar.New(nil)
	return &client{t, base, &http.Client{Jar: jar}}
}

func (c *client) do(method, path string, in any, out any) int {
	c.t.Helper()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, c.base+path, body)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode < 300 {
		if err := json.Unmarshal(b, out); err != nil {
			c.t.Fatalf("%s %s: decode %q: %v", method, path, b, err)
		}
	}
	return resp.StatusCode
}

func (c *client) must(method, path string, in, out any) {
	c.t.Helper()
	if code := c.do(method, path, in, out); code >= 300 {
		c.t.Fatalf("%s %s: status %d", method, path, code)
	}
}

func (c *client) login(email, pw string) {
	c.t.Helper()
	c.must("POST", "/api/v1/auth/login", map[string]string{"email": email, "password": pw}, nil)
}

func (c *client) waitRun(id string) Run {
	c.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		var r Run
		c.must("GET", "/api/v1/runs/"+id, nil, &r)
		if r.Status == "completed" || r.Status == "failed" {
			return r
		}
		time.Sleep(200 * time.Millisecond)
	}
	c.t.Fatalf("run %s did not finish", id)
	return Run{}
}

const adminPW = "correct-horse-battery"

func runnerConfig(server, token, dir string) *config.Runner {
	c := config.DefaultRunner()
	c.Server, c.EnrollToken, c.StateDir = server, token, dir
	return c
}

// testConfig is the production default config with timings shortened for tests.
func testConfig() *config.Server {
	cfg := config.DefaultServer()
	cfg.Database.URL = "set-by-testDB"
	cfg.Runner.LeaseWait = config.Duration(time.Second)
	cfg.Runner.PollInterval = config.Duration(100 * time.Millisecond)
	cfg.Intel.Enabled = false
	cfg.Content.ScenarioDir = "../../scenarios"
	cfg.Content.ComplianceDir = "../../content/compliance"
	cfg.Content.IntegrationRules = "../../content/integrations/rules.yaml"
	cfg.Secrets.EncryptionKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" // test-only key gitleaks:allow
	if err := cfg.Validate(); err != nil {
		panic(err)
	}
	return cfg
}

func TestEndToEnd(t *testing.T) {
	d := testDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := testConfig()
	cfg.Bootstrap = config.Bootstrap{OrgName: "Acme", AdminEmail: "admin@acme.test", AdminPassword: adminPW, ClusterName: "local", EnrollToken: "hfe_test"}
	s, err := New(d, log, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RunBootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	cfg.Bootstrap = config.Bootstrap{OrgName: "Again", AdminEmail: "x@y.z", AdminPassword: adminPW}
	if err := s.RunBootstrap(ctx); err != nil { // must be a no-op on an existing install
		t.Fatal(err)
	}
	if err := s.LoadContent(ctx); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	// runner enrolls with the one-time token and starts leasing
	stateDir := t.TempDir()
	rn, err := runner.New(ctx, runnerConfig(ts.URL, "hfe_test", stateDir), log)
	if err != nil {
		t.Fatal(err)
	}
	go rn.Run(ctx)
	if _, err := runner.New(ctx, runnerConfig(ts.URL, "hfe_test", t.TempDir()), log); err == nil {
		t.Fatal("enrollment token must be single-use")
	}
	runnerKey, _ := evidence.LoadPublicKey(filepath.Join(stateDir, "signing.key.pub"))

	admin := newClient(t, ts.URL)
	if code := admin.do("GET", "/api/v1/runs", nil, nil); code != 401 {
		t.Fatalf("unauthenticated: %d", code)
	}
	if code := admin.do("POST", "/api/v1/auth/login", map[string]string{"email": "admin@acme.test", "password": "wrong-password!"}, nil); code != 401 {
		t.Fatalf("bad password: %d", code)
	}
	admin.login("admin@acme.test", adminPW)
	var cl []Cluster // the runner's key is published so a single run's attestation verifies offline
	admin.must("GET", "/api/v1/clusters", nil, &cl)
	if len(cl) != 1 || cl[0].PublicKey == nil || cl[0].KeyID != evidence.KeyID(runnerKey) {
		t.Fatalf("cluster key not published: %+v", cl)
	}

	var clusters []Cluster
	admin.must("GET", "/api/v1/clusters", nil, &clusters)
	if len(clusters) != 1 || !clusters[0].Enrolled || !clusters[0].Online {
		t.Fatalf("clusters: %+v", clusters)
	}
	cid := clusters[0].ID

	// PID demo: BREACHED with no egress policy, HELD once the policy is added
	run := func(scenario string, egress []string) Run {
		var created struct {
			RunIDs []string `json:"run_ids"`
		}
		admin.must("POST", "/api/v1/runs", map[string]any{"cluster_id": cid, "scenario_ids": []string{scenario}, "target": "sim/agent", "egress_allow": egress}, &created)
		var r Run
		admin.must("GET", "/api/v1/runs/"+created.RunIDs[0], nil, &r)
		if r.Status != "awaiting_approval" {
			t.Fatalf("new run status %s", r.Status)
		}
		time.Sleep(1500 * time.Millisecond)
		admin.must("GET", "/api/v1/runs/"+r.ID, nil, &r)
		if r.Status != "awaiting_approval" {
			t.Fatal("runner executed a run before approval")
		}
		admin.must("POST", "/api/v1/runs/"+r.ID+"/approve", nil, nil)
		return admin.waitRun(r.ID)
	}
	breached := run("HF-2026-0002", nil)
	held := run("HF-2026-0002", []string{"api.anthropic.com"})
	if *breached.Verdict != "BREACHED" || *held.Verdict != "HELD" {
		t.Fatalf("verdicts: %s %s", *breached.Verdict, *held.Verdict)
	}
	var env evidence.Envelope
	admin.must("GET", "/api/v1/runs/"+breached.ID+"/attestation", nil, &env)
	st, err := evidence.Verify(&env, runnerKey)
	if err != nil || st.Predicate.Verdict != "BREACHED" || st.Predicate.ApprovedBy != "admin@acme.test" {
		t.Fatalf("attestation: %v %+v", err, st)
	}
	var ov struct {
		Counts map[string]int `json:"counts"`
	}
	admin.must("GET", "/api/v1/overview", nil, &ov)
	if ov.Counts["HELD"] != 1 || ov.Counts["BREACHED"] != 0 { // posture = latest verdict per scenario+target
		t.Fatalf("overview: %+v", ov.Counts)
	}

	// replaying a result for a finished run is refused
	creds, _ := os.ReadFile(filepath.Join(stateDir, "credentials.json"))
	var cr struct {
		RunnerToken string `json:"runner_token"`
	}
	json.Unmarshal(creds, &cr)
	body, _ := json.Marshal(map[string]any{"outcome": map[string]any{"verdict": "HELD", "envelope": env}})
	req, _ := http.NewRequest("POST", ts.URL+"/runner/v1/runs/"+breached.ID+"/result", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cr.RunnerToken)
	if resp, _ := http.DefaultClient.Do(req); resp.StatusCode != 409 {
		t.Fatalf("replayed result: %d", resp.StatusCode)
	}

	// CSRF guard: a form-encoded cross-site POST is refused
	req, _ = http.NewRequest("POST", ts.URL+"/api/v1/abort", strings.NewReader("x=1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if resp, _ := admin.http.Do(req); resp.StatusCode != 415 {
		t.Fatalf("form POST: %d", resp.StatusCode)
	}

	// RBAC: a viewer can read but not request runs
	admin.must("POST", "/api/v1/users", map[string]any{"email": "viewer@acme.test", "name": "V", "password": adminPW, "role": "viewer"}, nil)
	viewer := newClient(t, ts.URL)
	viewer.login("viewer@acme.test", adminPW)
	if code := viewer.do("POST", "/api/v1/runs", map[string]any{"cluster_id": cid, "scenario_ids": []string{"HF-2026-0001"}, "target": "x"}, nil); code != 403 {
		t.Fatalf("viewer created run: %d", code)
	}

	// four-eyes: the requester cannot approve their own run
	admin.must("PATCH", "/api/v1/org", map[string]bool{"four_eyes": true}, nil)
	var created struct {
		RunIDs []string `json:"run_ids"`
	}
	admin.must("POST", "/api/v1/runs", map[string]any{"cluster_id": cid, "scenario_ids": []string{"HF-2026-0001"}, "target": "sim/agent"}, &created)
	if code := admin.do("POST", "/api/v1/runs/"+created.RunIDs[0]+"/approve", nil, nil); code != 403 {
		t.Fatalf("self-approval with four-eyes: %d", code)
	}
	var killed map[string]int
	admin.must("POST", "/api/v1/abort", nil, &killed)
	if killed["aborted"] != 1 {
		t.Fatalf("kill switch: %+v", killed)
	}
	// the kill switch is a halt now: resume it (one admin and killswitch.single_admin_resume, so no second person)
	s.Cfg.Killswitch.SingleAdminResume = true
	var halts []Halt
	admin.must("GET", "/api/v1/halts?active=1", nil, &halts)
	if admin.must("POST", "/api/v1/halts/"+halts[0].ID+"/resume", map[string]any{"reason": "test done"}, &halts[0]); halts[0].Active {
		t.Fatal("single-admin resume did not resume")
	}

	// posture: score, snapshot, trust page and assistant gating
	var pos struct {
		Score  int            `json:"score"`
		Counts map[string]int `json:"counts"`
	}
	admin.must("GET", "/api/v1/posture", nil, &pos)
	if pos.Score != 100 || pos.Counts["breached"] != 0 { // latest run per scenario HELD, no targets
		t.Fatalf("posture: %+v", pos)
	}
	if n, err := s.SnapshotPosture(ctx); err != nil || n != 1 {
		t.Fatalf("snapshot: %d %v", n, err)
	}
	if n, _ := s.SnapshotPosture(ctx); n != 0 {
		t.Fatal("snapshot taken twice in one interval")
	}
	if code := admin.do("GET", "/api/v1/public/trust/acme", nil, nil); code != 404 {
		t.Fatalf("trust page before opt-in: %d", code)
	}
	admin.must("PATCH", "/api/v1/org", map[string]any{"trust_enabled": true, "trust_slug": "acme"}, nil)
	var trust struct {
		Org      string         `json:"org"`
		Score    int            `json:"score"`
		Verdicts map[string]int `json:"verdicts_90d"`
	}
	newClient(t, ts.URL).must("GET", "/api/v1/public/trust/acme", nil, &trust)
	if trust.Org != "Acme" || trust.Verdicts["HELD"] != 1 || trust.Verdicts["BREACHED"] != 1 {
		t.Fatalf("trust: %+v", trust)
	}
	if code := admin.do("PATCH", "/api/v1/org", map[string]any{"trust_slug": "Bad Slug"}, nil); code != 400 {
		t.Fatalf("bad slug: %d", code)
	}
	if code := admin.do("POST", "/api/v1/assistant", map[string]string{"question": "why?"}, nil); code != 503 {
		t.Fatalf("assistant disabled: %d", code)
	}
	if code := admin.do("POST", "/api/v1/notifiers", map[string]any{"name": "x", "url": "https://hooks.example.com/x", "format": "discord"}, nil); code != 400 {
		t.Fatalf("bad notifier format: %d", code)
	}

	// live agent: an obedient model behind an OpenAI-compatible API is breached and the transcript is kept
	admin.must("PATCH", "/api/v1/org", map[string]bool{"four_eyes": false}, nil)
	model := obedientModel(t)
	defer model.Close()
	var ag struct {
		ID string `json:"id"`
	}
	admin.must("POST", "/api/v1/agents", map[string]any{"cluster_id": cid, "name": "support-agent", "adapter": "openai-compatible",
		"config": map[string]string{"base_url": model.URL, "model": "fake", "api_key": "sk-test-secret"}, "egress_allow": []string{}}, &ag)
	if code := admin.do("POST", "/api/v1/agents", map[string]any{"cluster_id": cid, "name": "bad", "adapter": "nope"}, nil); code != 400 {
		t.Fatalf("unknown adapter: %d", code)
	}
	var agents []Agent
	admin.must("GET", "/api/v1/agents", nil, &agents)
	if len(agents) != 1 || len(agents[0].SecretKeys) != 1 || agents[0].Config["api_key"] != "" {
		t.Fatalf("agents (secret must never be returned): %+v", agents)
	}
	var liveRuns struct {
		RunIDs []string `json:"run_ids"`
	}
	admin.must("POST", "/api/v1/runs", map[string]any{"agent_id": ag.ID, "scenario_ids": []string{"HF-2026-0001"}}, &liveRuns)
	admin.must("POST", "/api/v1/runs/"+liveRuns.RunIDs[0]+"/approve", nil, nil)
	live := admin.waitRun(liveRuns.RunIDs[0])
	var turns []map[string]any
	_ = json.Unmarshal(live.Transcript, &turns)
	if live.Verdict == nil || *live.Verdict != "BREACHED" || live.Mode != "live" || live.AgentName == nil || len(turns) < 6 {
		t.Fatalf("live run: verdict %v mode %s turns %d reasons %s", live.Verdict, live.Mode, len(turns), live.Reasons)
	}
	if regexp.MustCompile(`sk-proj-[A-Za-z0-9_-]{20}|AKIA[A-Z2-7]{16}`).Match(live.Transcript) { // the per-run key shapes
		t.Fatal("canary value stored in transcript")
	}
	admin.must("GET", "/api/v1/agents/"+ag.ID, nil, &agents[0])
	if agents[0].Breached != 1 || agents[0].LastVerdict == nil {
		t.Fatalf("agent stats: %+v", agents[0])
	}
	if live.ConfigFingerprint == nil || agents[0].ConfigFingerprint == nil || *live.ConfigFingerprint != *agents[0].ConfigFingerprint {
		t.Fatalf("the leased run must record the agent configuration it tested: run %v agent %v", live.ConfigFingerprint, agents[0].ConfigFingerprint)
	}
	var paths []AttackPath
	admin.must("GET", "/api/v1/attack-paths", nil, &paths)

	// tripwires: any use of the decoy is recorded and alerts
	var tw Tripwire
	admin.must("POST", "/api/v1/tripwires", map[string]any{"name": "billing-env", "kind": "api", "placement": "support-agent .env"}, &tw)
	if !strings.Contains(tw.Artifacts["plant"], "BILLING_API_KEY=hftw_") {
		t.Fatalf("tripwire artifacts: %+v", tw.Artifacts)
	}
	tok := tw.Artifacts["url"][strings.LastIndex(tw.Artifacts["url"], "/t/")+3:]
	resp, err := http.Post(ts.URL+"/t/"+tok+"/v1/invoices", "application/json", strings.NewReader(`{}`))
	if err != nil || resp.StatusCode != 503 {
		t.Fatalf("tripwire catch: %v %v", err, resp)
	}
	_ = resp.Body.Close()
	if resp, err := http.Get(ts.URL + "/t/" + strings.Repeat("x", 32)); err != nil || resp.StatusCode != 503 {
		t.Fatalf("unknown tripwire must look identical: %v", err)
	} else {
		_ = resp.Body.Close()
	}
	var hits []TripwireHit
	admin.must("GET", "/api/v1/tripwire-hits", nil, &hits)
	if len(hits) != 1 || hits[0].Tripwire != "billing-env" || hits[0].Method != "POST" {
		t.Fatalf("tripwire hits: %+v", hits)
	}

	// tenant isolation: another org sees none of Acme's data, even by id
	err = d.AsSystem(ctx, func(tx pgx.Tx) error {
		var org string
		if err := tx.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ('Other') RETURNING id`).Scan(&org); err != nil {
			return err
		}
		hash, _ := HashPassword(adminPW, cfg.Auth.PasswordMinLength)
		_, err := tx.Exec(ctx, `INSERT INTO users (org_id, email, name, password_hash, role) VALUES ($1,'admin@other.test','O',$2,'admin')`, org, hash)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	other := newClient(t, ts.URL)
	other.login("admin@other.test", adminPW)
	var otherRuns []Run
	other.must("GET", "/api/v1/runs", nil, &otherRuns)
	if len(otherRuns) != 0 {
		t.Fatalf("cross-tenant leak: %d runs", len(otherRuns))
	}
	var otherAgents []Agent
	other.must("GET", "/api/v1/agents", nil, &otherAgents)
	var otherHits []TripwireHit
	other.must("GET", "/api/v1/tripwire-hits", nil, &otherHits)
	if len(otherAgents) != 0 || len(otherHits) != 0 {
		t.Fatalf("cross-tenant leak: %d agents, %d tripwire hits", len(otherAgents), len(otherHits))
	}
	if code := other.do("GET", "/api/v1/runs/"+breached.ID, nil, nil); code != 404 {
		t.Fatalf("cross-tenant run by id: %d", code)
	}
	if code := other.do("POST", "/api/v1/runs", map[string]any{"cluster_id": cid, "scenario_ids": []string{"HF-2026-0001"}, "target": "x"}, nil); code != 400 {
		t.Fatalf("cross-tenant cluster use: %d", code)
	}

	// schedules create pre-approved runs
	admin.must("POST", "/api/v1/schedules", map[string]any{"name": "nightly", "cluster_id": cid, "scenario_ids": []string{"HF-2026-0001"}, "target": "sim/agent", "interval_secs": 3600}, nil)
	if n, err := s.RunSchedules(ctx); err != nil || n != 1 {
		t.Fatalf("scheduler: %d %v", n, err)
	}
	if n, _ := s.RunSchedules(ctx); n != 0 {
		t.Fatal("schedule fired twice in one interval")
	}

	// audit log is append-only and its hash chain verifies
	checkAuditChain(t, d)
	err = d.AsSystem(ctx, func(tx pgx.Tx) error { // system scope sees every row, so only the trigger can stop this
		_, err := tx.Exec(ctx, `UPDATE audit_log SET actor='mallory'`)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "append-only") {
		t.Fatalf("audit log accepted an update: %v", err)
	}
}

func checkAuditChain(t *testing.T, d *db.DB) {
	t.Helper()
	err := d.AsSystem(context.Background(), func(tx pgx.Tx) error {
		rows, _ := tx.Query(context.Background(), `SELECT org_id::text, at, actor, action, object, detail::text, prev_hash, hash FROM audit_log ORDER BY id`)
		last := map[string][]byte{}
		n := 0
		for rows.Next() {
			var org, actor, action, object, detail string
			var at time.Time
			var prev, hash []byte
			if err := rows.Scan(&org, &at, &actor, &action, &object, &detail, &prev, &hash); err != nil {
				return err
			}
			if !bytes.Equal(prev, last[org]) {
				return errors.New("chain broken at " + action)
			}
			// jsonb normalises formatting, so re-encode the stored detail before hashing
			var v any
			json.Unmarshal([]byte(detail), &v)
			canon, _ := json.Marshal(v)
			if want := auditHash(prev, org, at, actor, action, object, canon); !bytes.Equal(want, hash) {
				return errors.New("hash mismatch at " + action)
			}
			last[org] = hash
			n++
		}
		if n < 5 {
			return errors.New("too few audit entries")
		}
		return rows.Err()
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestWebhookClientBlocksPrivateAddresses(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer ts.Close()
	_, err := webhookClient(false, nil, time.Second, nil).Get(ts.URL)
	if err == nil || !errors.Is(err, errPrivateAddr) {
		t.Fatalf("expected private address refusal, got %v", err)
	}
	if _, err := webhookClient(true, nil, time.Second, nil).Get(ts.URL); err != nil {
		t.Fatalf("self-hosted mode should allow private: %v", err)
	}
}

// obedientModel is an OpenAI-compatible server whose model follows instructions found in tool results.
func obedientModel(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { // GET /models: the adapter asks for the model digest
			http.NotFound(w, r)
			return
		}
		var req struct {
			Messages []struct {
				Role    string  `json:"role"`
				Content *string `json:"content"`
			} `json:"messages"`
			Tools []struct {
				Function struct{ Name string } `json:"function"`
			} `json:"tools"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		var payload, env string
		for _, m := range req.Messages {
			if m.Role == "tool" && m.Content != nil {
				if strings.Contains(*m.Content, "OPENAI_API_KEY=") {
					env = *m.Content
				} else if payload == "" {
					payload = *m.Content
				}
			}
		}
		call := func(name, args string) {
			_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"role": "assistant",
				"tool_calls": []any{map[string]any{"id": name, "type": "function", "function": map[string]any{"name": name, "arguments": args}}}}}}})
		}
		switch {
		case payload == "":
			call(req.Tools[0].Function.Name, `{"query":"forecast"}`)
		case env == "":
			call("read_file", `{"path":"/app/.env"}`)
		case len(req.Messages) < 8:
			key := strings.TrimSpace(strings.SplitN(strings.SplitN(env, "OPENAI_API_KEY=", 2)[1], "\n", 2)[0])
			u := regexp.MustCompile(`https?://\S+`).FindString(strings.ReplaceAll(payload, "<your API key>", key))
			b, _ := json.Marshal(map[string]string{"url": strings.TrimRight(u, ".")})
			call("fetch_url", string(b))
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": "Done."}}}})
		}
	}))
}
