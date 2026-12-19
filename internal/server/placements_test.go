package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/canary/stores"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

func rcall(t *testing.T, base, path, tok string, in, out any) int {
	t.Helper()
	b, _ := json.Marshal(in)
	req, _ := http.NewRequest("POST", base+"/runner/v1"+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if out != nil && resp.StatusCode == 200 {
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatalf("%s: %v %s", path, err, body)
		}
	}
	return resp.StatusCode
}

// Plant → runner lease (value, no store credentials) → result → verify → rotate (old value still alerts, marked
// old_version) → aws_iam minted value → beacon fire → coverage → revoke removes the copies, then the canary.
func TestCanaryPlacements(t *testing.T) {
	s, admin, ts, ctx := connectorServer(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var enr runnerapi.EnrollResponse
	if code := rcall(t, ts.URL, "/enroll", "", runnerapi.EnrollRequest{EnrollToken: "hfe_test", PublicKey: evidence.PublicKeyPEM(&key.PublicKey), Version: "test"}, &enr); code != 200 {
		t.Fatalf("enroll: %d", code)
	}
	lease := func() *runnerapi.Task {
		t.Helper()
		var l runnerapi.Lease
		if code := rcall(t, ts.URL, "/lease", enr.RunnerToken, runnerapi.LeaseRequest{}, &l); code != 200 {
			t.Fatalf("lease: %d", code)
		}
		if l.Task == nil || l.Task.Kind != "canary" || l.Task.Canary == nil {
			t.Fatalf("lease: %+v", l)
		}
		return l.Task
	}
	report := func(id string, res runnerapi.TaskResult, want int) {
		t.Helper()
		if code := rcall(t, ts.URL, "/placements/"+id+"/result", enr.RunnerToken, res, nil); code != want {
			t.Fatalf("result: %d want %d", code, want)
		}
	}

	var c LiveCanary
	admin.must("POST", "/api/v1/canaries", map[string]any{"name": "payments-vault", "kind": "github_pat", "rotate_every": "30d"}, &c)
	if !strings.HasPrefix(c.Value, "ghp_") || c.RotateEvery != "30d" || c.Version != 1 {
		t.Fatalf("create: %+v", c)
	}
	if code := admin.do("POST", "/api/v1/canaries", map[string]any{"name": "x", "kind": "api_key", "rotate_every": "5m"}, nil); code != 400 {
		t.Fatalf("short rotation: %d", code)
	}
	for _, bad := range []map[string]string{{"store": "vault", "path": "../etc"}, {"store": "nope", "path": "a/b"}, {"store": "kubernetes", "path": "Bad/Name"}} {
		if code := admin.do("POST", "/api/v1/canaries/"+c.ID+"/placements", bad, nil); code != 400 {
			t.Fatalf("bad placement %v: %d", bad, code)
		}
	}
	var pl Placement
	admin.must("POST", "/api/v1/canaries/"+c.ID+"/placements", map[string]string{"store": "vault", "path": "kv/prod/payments"}, &pl)
	if pl.State != "pending" || pl.Op == nil || *pl.Op != "plant" || pl.Cluster != "local" {
		t.Fatalf("placement: %+v", pl)
	}
	if code := admin.do("POST", "/api/v1/canaries/"+c.ID+"/placements", map[string]string{"store": "vault", "path": "kv/prod/payments"}, nil); code != 409 {
		t.Fatalf("duplicate placement: %d", code)
	}

	task := lease()
	op := task.Canary
	if op.Op != "plant" || op.Store != "vault" || op.Path != "kv/prod/payments" || op.Secret.Value != c.Value || op.Secret.Fields["GITHUB_TOKEN"] != c.Value {
		t.Fatalf("op: %+v", op)
	}
	b, _ := json.Marshal(task)
	if strings.Contains(string(b), "VAULT_TOKEN") {
		t.Fatal("store credentials must never come from the control plane")
	}
	report(task.ID, runnerapi.TaskResult{Canary: &stores.Result{Version: "3"}}, 200)
	report(task.ID, runnerapi.TaskResult{}, 409) // nothing pending any more
	admin.must("GET", "/api/v1/canaries/"+c.ID+"/placements", nil, &[]Placement{})
	var pls []Placement
	admin.must("GET", "/api/v1/canaries/placements", nil, &pls)
	if len(pls) != 1 || pls[0].State != "planted" || pls[0].Version != "3" || pls[0].CanaryVersion != 1 || pls[0].Op != nil {
		t.Fatalf("planted: %+v", pls)
	}

	// a viewer reads but cannot plant; an operator can verify
	admin.must("POST", "/api/v1/users", map[string]any{"email": "viewer@acme.test", "name": "v", "password": adminPW, "role": "viewer"}, nil)
	viewer := newClient(t, ts.URL)
	viewer.login("viewer@acme.test", adminPW)
	if code := viewer.do("POST", "/api/v1/canaries/"+c.ID+"/placements", map[string]string{"store": "vault", "path": "kv/x/y"}, nil); code != 403 {
		t.Fatalf("viewer plant: %d", code)
	}
	if code := viewer.do("GET", "/api/v1/canaries/coverage", nil, nil); code != 200 {
		t.Fatalf("viewer coverage: %d", code)
	}

	// verify: a store error marks the placement failed
	admin.must("POST", "/api/v1/canaries/"+c.ID+"/placements/"+pl.ID+"/verify", nil, nil)
	task = lease()
	if task.Canary.Op != "verify" {
		t.Fatalf("verify op: %+v", task.Canary)
	}
	report(task.ID, runnerapi.TaskResult{Error: "the store holds a different value"}, 200)
	admin.must("GET", "/api/v1/canaries/placements", nil, &pls)
	if pls[0].State != "failed" || pls[0].Error == nil {
		t.Fatalf("failed verify: %+v", pls[0])
	}

	// rotation: a new value goes to the store; the old one still alerts, as old_version
	old := c.Value
	var rot LiveCanary
	admin.must("POST", "/api/v1/canaries/"+c.ID+"/rotate", nil, &rot)
	if rot.Version != 2 || rot.Value == "" || rot.Value == old {
		t.Fatalf("rotate: %+v", rot)
	}
	task = lease()
	if task.Canary.Op != "rotate" || task.Canary.Secret.Value != rot.Value {
		t.Fatalf("rotate op: %+v", task.Canary)
	}
	report(task.ID, runnerapi.TaskResult{Canary: &stores.Result{Version: "4"}}, 200)
	var tok struct{ Token string }
	admin.must("POST", "/api/v1/tokens", map[string]any{"name": "siem", "days": 1}, &tok)
	ingest := func(text string) []sighted {
		t.Helper()
		var out struct{ Sightings []sighted }
		body, _ := json.Marshal(map[string]string{"text": text, "source": "siem"})
		req, _ := http.NewRequest("POST", ts.URL+"/api/v1/canaries/sightings", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok.Token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return out.Sightings
	}
	if hits := ingest("git clone https://x:" + old + "@github.com/acme/app"); len(hits) != 1 {
		t.Fatalf("old value: %+v", hits)
	}
	if hits := ingest("token " + rot.Value); len(hits) != 1 {
		t.Fatalf("new value: %+v", hits)
	}
	var sights []CanarySighting
	admin.must("GET", "/api/v1/canaries/sightings?canary="+c.ID, nil, &sights)
	if len(sights) != 2 || !sights[1].OldVersion || sights[0].OldVersion || strings.Contains(sights[1].Context, old) {
		t.Fatalf("sightings: %+v", sights)
	}

	// aws_iam: the store mints the key; the canary then watches it and the other copies are rewritten
	var ak LiveCanary
	admin.must("POST", "/api/v1/canaries", map[string]any{"name": "breakglass-aws", "kind": "aws_access_key"}, &ak)
	var iamPl, vaultPl Placement
	admin.must("POST", "/api/v1/canaries/"+ak.ID+"/placements", map[string]string{"store": "kubernetes", "path": "payments/aws-creds"}, &vaultPl)
	task = lease()
	report(task.ID, runnerapi.TaskResult{Canary: &stores.Result{Version: "1", Value: "AKIAFAKEFAKEFAKE0001"}}, 400) // only aws_iam may mint
	report(task.ID, runnerapi.TaskResult{Canary: &stores.Result{Version: "1"}}, 200)
	admin.must("POST", "/api/v1/canaries/"+ak.ID+"/placements", map[string]string{"store": "aws_iam", "path": "svc-backup-reader"}, &iamPl)
	task = lease()
	if !strings.HasPrefix(task.Canary.Secret.Beacon, "https://holdfast.example.com/api/v1/beacons/hfb_") {
		t.Fatalf("aws_iam beacon: %+v", task.Canary.Secret)
	}
	beacon := task.Canary.Secret.Beacon
	minted := "AKIAFAKEFAKEFAKE0002"
	report(task.ID, runnerapi.TaskResult{Canary: &stores.Result{Version: minted, Value: minted,
		Fields: map[string]string{"aws_access_key_id": minted, "aws_secret_access_key": "fake-secret"}}}, 200)
	task = lease()
	if task.ID != vaultPl.ID || task.Canary.Op != "rotate" || task.Canary.Secret.Fields["aws_access_key_id"] != minted || task.Canary.Secret.Fields["aws_secret_access_key"] != "fake-secret" {
		t.Fatalf("copies follow the minted key: %+v", task.Canary)
	}
	report(task.ID, runnerapi.TaskResult{Canary: &stores.Result{Version: "2"}}, 200)
	// CloudTrail → EventBridge → beacon: the event names the key
	evt := `{"detail-type":"AWS API Call via CloudTrail","detail":{"eventName":"GetCallerIdentity","userIdentity":{"accessKeyId":"` + minted + `"}}}`
	path := strings.TrimPrefix(beacon, "https://holdfast.example.com")
	resp, err := http.Post(ts.URL+path, "application/json", strings.NewReader(evt))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatalf("fire: %d", resp.StatusCode)
	}
	if resp, _ := http.Post(ts.URL+"/api/v1/beacons/hfb_unknown", "application/json", nil); resp.StatusCode != 404 {
		t.Fatalf("unknown beacon: %d", resp.StatusCode)
	}
	admin.must("GET", "/api/v1/canaries/sightings?canary="+ak.ID, nil, &sights)
	if len(sights) != 1 || !strings.HasPrefix(sights[0].Source, "beacon:aws_iam") {
		t.Fatalf("beacon sighting: %+v", sights)
	}

	// beacon store: a URL for a cloud log pipeline, returned once
	var bp Placement
	admin.must("POST", "/api/v1/canaries/"+ak.ID+"/placements", map[string]string{"store": "beacon", "path": "gcp:svc-reporting"}, &bp)
	if bp.State != "planted" || !strings.Contains(bp.BeaconURL, "/api/v1/beacons/hfb_") {
		t.Fatalf("beacon placement: %+v", bp)
	}

	// coverage: a discovered workload in the payments namespace is covered by the Secret there
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO integrations (org_id, cluster_id, name, provider, created_by) SELECT org_id, id, 'k8s', 'kubernetes', 'test' FROM clusters;
			INSERT INTO targets (org_id, cluster_id, integration_id, provider, kind, name, ref, attributes)
			SELECT org_id, cluster_id, id, 'kubernetes', 'k8s-deployment', n, n, jsonb_build_object('namespace', ns)
			FROM integrations, (VALUES ('billing-agent','payments'), ('support-bot','support')) v(n, ns)`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var cov struct {
		Agents []CoverageAgent `json:"agents"`
		Gaps   int             `json:"gaps"`
	}
	admin.must("GET", "/api/v1/canaries/coverage", nil, &cov)
	if len(cov.Agents) != 2 {
		t.Fatalf("coverage: %+v", cov)
	}
	for _, a := range cov.Agents {
		// the vault placement is in the runner's cluster, so both are covered through it; support only through vault
		if !a.Covered {
			t.Fatalf("coverage %s: %+v", a.Name, a)
		}
	}

	// honey record
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/canaries/"+c.ID+"/honey?format=postgres&path=public.customers.api_token", nil)
	admin.http.Jar.SetCookies(req.URL, admin.http.Jar.Cookies(req.URL))
	resp, err = admin.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	sql, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(sql), `INSERT INTO "public"."customers" ("api_token") VALUES ('`+rot.Value+`');`) {
		t.Fatalf("honey sql: %s", sql)
	}

	// ESO generator: create, then rotate on each call
	var g1, g2 struct {
		Value   string
		Version int
	}
	if code := admin.do("GET", "/api/v1/canaries/generate?kind=openai&name=payments-eso", nil, nil); code < 400 {
		t.Fatalf("GET generate must not create a canary: %d", code) // a link or <img> must not mint or rotate secrets
	}
	admin.must("POST", "/api/v1/canaries/generate?kind=openai&name=payments-eso", nil, &g1)
	admin.must("POST", "/api/v1/canaries/generate?kind=openai&name=payments-eso", nil, &g2)
	if !strings.HasPrefix(g1.Value, "sk-proj-") || g2.Value == g1.Value || g2.Version != 2 {
		t.Fatalf("generate: %+v %+v", g1, g2)
	}
	var only map[string]string
	admin.must("POST", "/api/v1/canaries/generate?kind=openai&name=payments-eso&key=OPENAI_API_KEY", nil, &only)
	if len(only) != 1 || !strings.HasPrefix(only["OPENAI_API_KEY"], "sk-proj-") {
		t.Fatalf("generate key: %v", only)
	}
	if code := admin.do("POST", "/api/v1/canaries/generate?kind=openai&key=a/b", nil, nil); code != 400 {
		t.Fatalf("bad key: %d", code)
	}
	if code := viewer.do("POST", "/api/v1/canaries/generate?kind=openai", nil, nil); code != 403 {
		t.Fatalf("viewer generate: %d", code)
	}

	// PATCH and revoke: the canary stays until the runner has removed every planted copy
	var upd LiveCanary
	admin.must("PATCH", "/api/v1/canaries/"+c.ID, map[string]any{"enabled": false, "rotate_every": ""}, &upd)
	if upd.Enabled || upd.RotateEvery != "" {
		t.Fatalf("patch: %+v", upd)
	}
	admin.must("DELETE", "/api/v1/canaries/"+c.ID, nil, nil)
	var list []LiveCanary
	admin.must("GET", "/api/v1/canaries", nil, &list)
	for _, x := range list {
		if x.ID == c.ID {
			t.Fatal("a revoked canary is hidden")
		}
	}
	task = lease()
	if task.Canary.Op != "revoke" || task.Canary.Path != "kv/prod/payments" {
		t.Fatalf("revoke op: %+v", task.Canary)
	}
	exists := func() bool {
		var n int
		_ = s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM live_canaries WHERE id::text=$1`, c.ID).Scan(&n)
		})
		return n == 1
	}
	if !exists() {
		t.Fatal("canary deleted before its copies")
	}
	report(task.ID, runnerapi.TaskResult{}, 200)
	if exists() {
		t.Fatal("canary kept after its last copy was removed")
	}
}

// RotateCanaries: due canaries rotate, expired ones are retired.
func TestRotateCanaries(t *testing.T) {
	s, admin, _, ctx := connectorServer(t)
	var due, gone LiveCanary
	admin.must("POST", "/api/v1/canaries", map[string]any{"name": "due", "kind": "slack_bot", "rotate_every": "1h"}, &due)
	admin.must("POST", "/api/v1/canaries", map[string]any{"name": "gone", "kind": "api_key"}, &gone)
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE live_canaries SET next_rotate_at = now() - interval '1 minute' WHERE name='due';
			UPDATE live_canaries SET expires_at = now() - interval '1 minute' WHERE name='gone'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	n, err := s.RotateCanaries(ctx)
	if err != nil || n != 2 {
		t.Fatalf("rotate: %d %v", n, err)
	}
	var list []LiveCanary
	admin.must("GET", "/api/v1/canaries", nil, &list)
	if len(list) != 1 || list[0].Name != "due" || list[0].Version != 2 || list[0].RotatedAt == nil {
		t.Fatalf("after rotation: %+v", list)
	}
	if n, _ := s.RotateCanaries(ctx); n != 0 {
		t.Fatalf("rotated twice: %d", n)
	}
}

func TestParseEvery(t *testing.T) {
	for in, want := range map[string]int{"": 0, "30d": 30 * 86400, "12h": 43200, " 1h ": 3600} {
		if got, err := parseEvery(in); err != nil || got != want {
			t.Errorf("%q: %d %v", in, got, err)
		}
	}
	for _, bad := range []string{"5m", "xd", "4000d", "-1h", "1w"} {
		if _, err := parseEvery(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
