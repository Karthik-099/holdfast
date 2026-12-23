package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// --- WebAuthn (no database) ---

func assertion(t *testing.T, key *ecdsa.PrivateKey, rpID, origin, typ string, challenge []byte, flags byte, count uint32) (cdj, ad, sig []byte) {
	t.Helper()
	cdj, _ = json.Marshal(map[string]string{"type": typ, "challenge": b64u(challenge), "origin": origin})
	h := sha256.Sum256([]byte(rpID))
	ad = append(h[:], flags, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(ad[33:], count)
	ch := sha256.Sum256(cdj)
	d := sha256.Sum256(append(append([]byte{}, ad...), ch[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, key, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return cdj, ad, sig
}

func TestWebAuthnAssertionES256(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	const rp, origin = "holdfast.acme.example", "https://holdfast.acme.example"
	ch := []byte("0123456789abcdef0123456789abcdef")
	cdj, ad, sig := assertion(t, key, rp, origin, "webauthn.get", ch, flagUP|flagUV, 7)
	if n, err := verifyAssertion(spki, -7, 6, rp, origin, ch, cdj, ad, sig); err != nil || n != 7 {
		t.Fatalf("valid assertion: %d %v", n, err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	bad := map[string]func() ([]byte, []byte, []byte, uint32){
		"wrong origin": func() ([]byte, []byte, []byte, uint32) {
			c, a, s := assertion(t, key, rp, "https://evil.example", "webauthn.get", ch, 5, 7)
			return c, a, s, 6
		},
		"wrong challenge": func() ([]byte, []byte, []byte, uint32) {
			c, a, s := assertion(t, key, rp, origin, "webauthn.get", []byte("other"), 5, 7)
			return c, a, s, 6
		},
		"wrong rp": func() ([]byte, []byte, []byte, uint32) {
			c, a, s := assertion(t, key, "evil.example", origin, "webauthn.get", ch, 5, 7)
			return c, a, s, 6
		},
		"create not get": func() ([]byte, []byte, []byte, uint32) {
			c, a, s := assertion(t, key, rp, origin, "webauthn.create", ch, 5, 7)
			return c, a, s, 6
		},
		"no user verified": func() ([]byte, []byte, []byte, uint32) {
			c, a, s := assertion(t, key, rp, origin, "webauthn.get", ch, flagUP, 7)
			return c, a, s, 6
		},
		"counter not higher": func() ([]byte, []byte, []byte, uint32) {
			c, a, s := assertion(t, key, rp, origin, "webauthn.get", ch, 5, 7)
			return c, a, s, 7
		},
		"other key": func() ([]byte, []byte, []byte, uint32) {
			c, a, s := assertion(t, other, rp, origin, "webauthn.get", ch, 5, 7)
			return c, a, s, 6
		},
		"tampered auth data": func() ([]byte, []byte, []byte, uint32) {
			c, a, s := assertion(t, key, rp, origin, "webauthn.get", ch, 5, 7)
			a[36]++
			return c, a, s, 6
		},
	}
	for name, f := range bad {
		c, a, s, stored := f()
		if _, err := verifyAssertion(spki, -7, stored, rp, origin, ch, c, a, s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := verifyAssertion(spki, -257, 6, rp, origin, ch, cdj, ad, sig); err == nil {
		t.Error("EC key accepted as RS256")
	}
}

func TestIncidentSignature(t *testing.T) {
	body := []byte(`{"event":{"event_type":"incident.triggered","data":{"id":"P1","title":"agent leak"}}}`)
	mac := hmac.New(sha256.New, []byte("pd-secret-0123456789"))
	mac.Write(body)
	good := hex.EncodeToString(mac.Sum(nil))
	for _, c := range []struct {
		hdr, val string
		ok       bool
	}{
		{"X-PagerDuty-Signature", "v1=" + good, true},
		{"X-PagerDuty-Signature", "v1=deadbeef,v1=" + good, true}, // secret rotation
		{"X-PagerDuty-Signature", "v1=" + strings.Repeat("0", 64), false},
		{"X-PagerDuty-Signature", good, false},
		{"X-Holdfast-Signature", "sha256=" + good, false}, // the wrong header for pagerduty
	} {
		h := http.Header{}
		h.Set(c.hdr, c.val)
		if got := incidentSignatureOK("pagerduty", "pd-secret-0123456789", h, body); got != c.ok {
			t.Errorf("%s %s: %v", c.hdr, c.val, got)
		}
	}
	if incidentSignatureOK("pagerduty", "", http.Header{"X-Pagerduty-Signature": {"v1=" + good}}, body) {
		t.Error("empty secret accepted")
	}
}

// --- end to end on Postgres ---

type ksEnv struct {
	s           *Server
	ts          *httptest.Server
	admin       *client
	admin2      *client
	cluster     string
	runnerToken string
	key         *ecdsa.PrivateKey
}

func killswitchServer(t *testing.T) *ksEnv {
	d := testDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	cfg := testConfig()
	cfg.Bootstrap = config.Bootstrap{OrgName: "Acme", AdminEmail: "admin@acme.test", AdminPassword: adminPW, ClusterName: "local", EnrollToken: "hfe_test"}
	t.Setenv("HF_TEST_PD_SECRET", "pd-secret-0123456789")
	cfg.Killswitch.IncidentWebhooks = []config.IncidentWebhook{{Name: "pd", Kind: "pagerduty", Org: "Acme", SecretEnv: "HF_TEST_PD_SECRET",
		Rules: []config.IncidentRule{{Match: "agent", Scope: "cluster:local", Level: 1}}}}
	s, err := New(d, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RunBootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadContent(ctx); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(s.Handler())
	s.Cfg.HTTP.PublicURL = "http://" + ts.Listener.Addr().String() // security keys bind to public_url, never the Host header
	ts.Start()
	t.Cleanup(ts.Close)
	e := &ksEnv{s: s, ts: ts, admin: newClient(t, ts.URL), admin2: newClient(t, ts.URL)}
	e.admin.login("admin@acme.test", adminPW)
	e.admin.must("POST", "/api/v1/users", map[string]any{"email": "admin2@acme.test", "name": "Second", "password": adminPW, "role": "admin"}, nil)
	e.admin2.login("admin2@acme.test", adminPW)
	e.key, _ = evidence.LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	var enr runnerapi.EnrollResponse
	e.runner(t, "/enroll", "", runnerapi.EnrollRequest{EnrollToken: "hfe_test", PublicKey: evidence.PublicKeyPEM(&e.key.PublicKey), Version: "test"}, &enr, 200)
	e.cluster, e.runnerToken = enr.ClusterID, enr.RunnerToken
	return e
}

func (e *ksEnv) runner(t *testing.T, path, tok string, in, out any, want int) {
	t.Helper()
	b, _ := json.Marshal(in)
	req, _ := http.NewRequest("POST", e.ts.URL+"/runner/v1"+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("runner %s: %d %s, want %d", path, resp.StatusCode, body, want)
	}
	if out != nil && len(body) > 0 {
		_ = json.Unmarshal(body, out)
	}
}

func (e *ksEnv) sql(t *testing.T, q string, args ...any) {
	t.Helper()
	if err := e.s.DB.AsSystem(context.Background(), func(tx pgx.Tx) error { _, err := tx.Exec(context.Background(), q, args...); return err }); err != nil {
		t.Fatal(err)
	}
}

func (e *ksEnv) approvedRun(t *testing.T) string {
	t.Helper()
	var ids []string
	err := e.s.DB.AsSystem(context.Background(), func(tx pgx.Tx) error {
		var org string
		if err := tx.QueryRow(context.Background(), `SELECT org_id::text FROM clusters WHERE id::text=$1`, e.cluster).Scan(&org); err != nil {
			return err
		}
		by := "test"
		var err error
		ids, err = insertRuns(context.Background(), tx, org, &createRunsReq{ClusterID: e.cluster, ScenarioIDs: []string{"HF-2026-0001"}, Target: "sim/agent", EgressAllow: []string{}},
			"test", "approved", &by, nil)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return ids[0]
}

func TestKillSwitch(t *testing.T) {
	e := killswitchServer(t)
	admin, admin2 := e.admin, e.admin2
	newRun := map[string]any{"cluster_id": e.cluster, "scenario_ids": []string{"HF-2026-0001"}, "target": "sim/agent"}
	var created struct {
		RunIDs []string `json:"run_ids"`
	}
	admin.must("POST", "/api/v1/runs", newRun, &created)
	admin.must("POST", "/api/v1/schedules", map[string]any{"name": "nightly", "cluster_id": e.cluster, "scenario_ids": []string{"HF-2026-0001"}, "target": "sim/agent", "interval_secs": 3600}, nil)

	// a reason is required
	if code := admin.do("POST", "/api/v1/halts", map[string]any{"scope_kind": "org", "level": 1, "reason": " "}, nil); code != 400 {
		t.Fatalf("halt without reason: %d", code)
	}
	var h Halt
	admin.must("POST", "/api/v1/halts", map[string]any{"scope_kind": "cluster", "scope_id": e.cluster, "level": 1, "reason": "agent misbehaving in staging"}, &h)
	if !h.Active || h.RunsAborted != 1 || h.ScopeName != "local" {
		t.Fatalf("halt: %+v", h)
	}
	var run Run
	admin.must("GET", "/api/v1/runs/"+created.RunIDs[0], nil, &run)
	if run.Status != "aborted" {
		t.Fatalf("covered run is %s", run.Status)
	}
	// nothing new: requests, approvals, schedules, leases
	if code := admin.do("POST", "/api/v1/runs", newRun, nil); code != 409 {
		t.Fatalf("run created while halted: %d", code)
	}
	if n, err := e.s.RunSchedules(context.Background()); err != nil || n != 0 {
		t.Fatalf("schedule fired while halted: %d %v", n, err)
	}
	e.sql(t, `INSERT INTO runs (id, org_id, cluster_id, scenario_id, scenario_sha256, target, egress_allow, status, requested_by)
		SELECT 'ar-waiting', r.org_id, r.cluster_id, r.scenario_id, r.scenario_sha256, r.target, '{}', 'awaiting_approval', 'someone@acme.test' FROM runs r LIMIT 1`)
	if code := admin.do("POST", "/api/v1/runs/ar-waiting/approve", nil, nil); code != 409 {
		t.Fatalf("approved while halted: %d", code)
	}
	queued := e.approvedRun(t)
	e.runner(t, "/lease", e.runnerToken, runnerapi.LeaseRequest{}, nil, 204)

	// the runner learns at once, and acknowledges with a signed statement
	var st runnerapi.HaltState
	start := time.Now()
	e.runner(t, "/halt", e.runnerToken, runnerapi.HaltWatch{}, &st, 200)
	if !st.Halted || st.HaltID != h.ID || time.Since(start) > time.Second {
		t.Fatalf("halt watch: %+v after %v", st, time.Since(start))
	}
	ack := func(id string, drill bool) runnerapi.HaltAck {
		b, _ := json.Marshal(runnerapi.HaltAckPayload{HaltID: id, ClusterID: e.cluster, ReceivedAt: time.Now().UTC().Format(time.RFC3339), Drill: drill})
		d := sha256.Sum256(b)
		sig, _ := ecdsa.SignASN1(rand.Reader, e.key, d[:])
		return runnerapi.HaltAck{HaltID: id, Payload: string(b), Signature: base64.StdEncoding.EncodeToString(sig)}
	}
	forged := ack(h.ID, false)
	forged.Payload = strings.Replace(forged.Payload, "false", "true", 1)
	e.runner(t, "/halt/ack", e.runnerToken, forged, nil, 400)
	e.runner(t, "/halt/ack", e.runnerToken, ack(h.ID, false), nil, 204)

	// resume is four-eyes: the requester cannot approve
	admin.must("POST", "/api/v1/halts/"+h.ID+"/resume", map[string]any{"reason": "fixed"}, &h)
	if !h.Active || h.ResumeRequestedBy == nil {
		t.Fatalf("resume request: %+v", h)
	}
	if code := admin.do("POST", "/api/v1/halts/"+h.ID+"/approve", map[string]any{}, nil); code != 403 {
		t.Fatalf("self-approved resume: %d", code)
	}
	admin2.must("POST", "/api/v1/halts/"+h.ID+"/approve", map[string]any{}, &h)
	if h.Active || h.ResumeApprovedBy == nil || *h.ResumeApprovedBy != "admin2@acme.test" {
		t.Fatalf("resumed: %+v", h)
	}
	var lease runnerapi.Lease
	e.runner(t, "/lease", e.runnerToken, runnerapi.LeaseRequest{}, &lease, 200)
	if lease.Run == nil || lease.Run.RunID != queued {
		t.Fatalf("lease after resume: %+v", lease)
	}

	// step-up: an API token is not a fresh sign-in; level 2 needs the password, and revokes the runner token
	var tok struct{ Token string }
	admin.must("POST", "/api/v1/tokens", map[string]any{"name": "cli", "days": 1}, &tok)
	cli := newClient(t, e.ts.URL)
	cli.http.Transport = bearerTransport(tok.Token)
	l2 := map[string]any{"scope_kind": "cluster", "scope_id": e.cluster, "level": 2, "reason": "token may be stolen"}
	if code := cli.do("POST", "/api/v1/halts", l2, nil); code != 403 {
		t.Fatalf("level 2 without step-up: %d", code)
	}
	l2["step_up"] = map[string]string{"password": "wrong-password-123"}
	if code := cli.do("POST", "/api/v1/halts", l2, nil); code != 403 {
		t.Fatalf("level 2 with a wrong password: %d", code)
	}
	l2["step_up"] = map[string]string{"password": adminPW}
	cli.must("POST", "/api/v1/halts", l2, &h)
	e.runner(t, "/halt", e.runnerToken, runnerapi.HaltWatch{}, nil, 401) // the runner cancels everything on 401
	admin.must("POST", "/api/v1/halts/"+h.ID+"/resume", map[string]any{}, nil)
	admin2.must("POST", "/api/v1/halts/"+h.ID+"/approve", map[string]any{}, nil)

	// level 3: guards deny every tool call
	var pol map[string]any
	admin.must("GET", "/api/v1/guard/policy?agent=x", nil, &pol)
	if pol["mode"] != "normal" {
		t.Fatalf("policy before: %v", pol)
	}
	admin.must("POST", "/api/v1/halts", map[string]any{"scope_kind": "org", "level": 3, "reason": "contain everything"}, &h)
	admin.must("GET", "/api/v1/guard/policy?agent=x", nil, &pol)
	if pol["mode"] != "deny_all" {
		t.Fatalf("policy under level 3: %v", pol)
	}
	admin.must("POST", "/api/v1/halts/"+h.ID+"/resume", map[string]any{}, nil)
	admin2.must("POST", "/api/v1/halts/"+h.ID+"/approve", map[string]any{}, nil)
	// levels 2 and 3 revoked the runner token: re-enrol with a fresh enrollment token
	var re struct {
		EnrollToken string `json:"enroll_token"`
	}
	admin.must("POST", "/api/v1/clusters/"+e.cluster+"/enroll-token", map[string]any{}, &re)
	var enr runnerapi.EnrollResponse
	e.runner(t, "/enroll", "", runnerapi.EnrollRequest{EnrollToken: re.EnrollToken, PublicKey: evidence.PublicKeyPEM(&e.key.PublicKey), Version: "test"}, &enr, 200)
	e.runnerToken = enr.RunnerToken

	// break-glass tokens are single use and need no session
	var bg struct{ Tokens []string }
	admin.must("POST", "/api/v1/breakglass", map[string]any{"count": 1, "label": "safe"}, &bg)
	anon := newClient(t, e.ts.URL)
	anon.must("POST", "/api/v1/halts/breakglass", map[string]any{"token": bg.Tokens[0], "reason": "SSO is down and the agent is leaking"}, &h)
	if h.Via != "breakglass" || h.ScopeKind != "org" {
		t.Fatalf("break-glass halt: %+v", h)
	}
	if code := anon.do("POST", "/api/v1/halts/breakglass", map[string]any{"token": bg.Tokens[0], "reason": "again"}, nil); code != 401 {
		t.Fatalf("break-glass token reused: %d", code)
	}
	admin.must("POST", "/api/v1/halts/"+h.ID+"/resume", map[string]any{}, nil)
	admin2.must("POST", "/api/v1/halts/"+h.ID+"/approve", map[string]any{}, nil)

	// auto-halt: a tripwire use halts the agent named by its placement
	admin.must("POST", "/api/v1/agents", map[string]any{"name": "billing-bot", "cluster_id": e.cluster, "adapter": "http-endpoint",
		"config": map[string]string{"url": "http://127.0.0.1:1/chat"}}, nil)
	admin.must("PUT", "/api/v1/killswitch/settings", map[string]any{"auto_halt_on": []string{"tripwire"}, "auto_halt_level": 1}, nil)
	admin.must("POST", "/api/v1/tripwires", map[string]any{"name": "billing-decoy", "kind": "url", "placement": "billing-bot"}, nil)
	var token string
	_ = e.s.DB.AsSystem(context.Background(), func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT token FROM tripwires WHERE name='billing-decoy'`).Scan(&token)
	})
	resp, err := http.Get(e.ts.URL + "/t/" + token + "/v1/export")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var active []Halt
	admin.must("GET", "/api/v1/halts?active=1", nil, &active)
	if len(active) != 1 || active[0].Via != "tripwire" || active[0].ScopeKind != "agent" || active[0].ScopeName != "billing-bot" || active[0].Reason != `halted by tripwire "billing-decoy"` {
		t.Fatalf("auto-halt: %+v", active)
	}
	admin.must("POST", "/api/v1/halts/"+active[0].ID+"/resume", map[string]any{}, nil)
	admin2.must("POST", "/api/v1/halts/"+active[0].ID+"/approve", map[string]any{}, nil)

	// incident webhook: signature required, one halt per incident
	body := `{"event":{"event_type":"incident.triggered","data":{"id":"PINC1","title":"support agent leaking data","service":{"summary":"agents"}}}}`
	post := func(sig string) int {
		req, _ := http.NewRequest("POST", e.ts.URL+"/integrations/incidents/pd", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-PagerDuty-Signature", sig)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	mac := hmac.New(sha256.New, []byte("pd-secret-0123456789"))
	mac.Write([]byte(body))
	good := "v1=" + hex.EncodeToString(mac.Sum(nil))
	if code := post("v1=" + strings.Repeat("ab", 32)); code != 401 {
		t.Fatalf("unsigned incident: %d", code)
	}
	if code := post(good); code != 201 {
		t.Fatalf("incident: %d", code)
	}
	if code := post(good); code != 200 {
		t.Fatalf("redelivered incident: %d", code)
	}
	admin.must("GET", "/api/v1/halts?active=1", nil, &active)
	if len(active) != 1 || active[0].Via != "pagerduty" || active[0].ScopeName != "local" {
		t.Fatalf("incident halt: %+v", active)
	}
	admin.must("POST", "/api/v1/halts/"+active[0].ID+"/resume", map[string]any{}, nil)
	admin2.must("POST", "/api/v1/halts/"+active[0].ID+"/approve", map[string]any{}, nil)

	// drill: delivered to the runner, blocks nothing, completes with a signed report
	admin.must("POST", "/api/v1/halts/drill", map[string]any{"cluster_id": e.cluster}, &h)
	if code := admin.do("POST", "/api/v1/runs", newRun, nil); code != 201 {
		t.Fatalf("a drill blocked a run: %d", code)
	}
	st = runnerapi.HaltState{}
	e.runner(t, "/halt", e.runnerToken, runnerapi.HaltWatch{}, &st, 200)
	if st.Halted || st.Drill != h.ID {
		t.Fatalf("drill watch: %+v", st)
	}
	e.runner(t, "/halt/ack", e.runnerToken, ack(h.ID, true), nil, 204)
	var all []Halt
	admin.must("GET", "/api/v1/halts", nil, &all)
	if all[0].ID != h.ID || all[0].Active || !strings.Contains(string(all[0].Report), `"latency_ms"`) {
		t.Fatalf("drill report: %+v", all[0])
	}

	// the old kill switch still works: an org-wide level 1 halt
	var killed map[string]int
	admin.must("POST", "/api/v1/abort", nil, &killed)
	admin.must("GET", "/api/v1/halts?active=1", nil, &active)
	if killed["aborted"] < 1 || len(active) != 1 || active[0].Via != "abort" || active[0].ScopeKind != "org" {
		t.Fatalf("abort: %v %+v", killed, active)
	}
	var audit []AuditEntry
	admin.must("GET", "/api/v1/audit", nil, &audit)
	var seen []string
	for _, a := range audit {
		if strings.HasPrefix(a.Action, "halt.") {
			seen = append(seen, a.Action)
		}
	}
	for _, want := range []string{"halt.create", "halt.resume_request", "halt.resume", "halt.ack", "halt.drill_complete"} {
		if !strings.Contains(strings.Join(seen, " "), want) {
			t.Errorf("audit has no %s: %v", want, seen)
		}
	}
}

type bearerTransport string

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(b))
	return http.DefaultTransport.RoundTrip(r)
}

// A security key registered through the API (a software ES256 key here) is accepted as step-up, once per challenge.
func TestWebAuthnStepUp(t *testing.T) {
	e := killswitchServer(t)
	host := strings.TrimPrefix(e.ts.URL, "http://")
	rp, origin := strings.Split(host, ":")[0], e.ts.URL
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	spki, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	credID := []byte("software-key-1")

	var opts struct {
		PublicKey struct{ Challenge string } `json:"publicKey"`
	}
	e.admin.must("POST", "/api/v1/webauthn/register/begin", map[string]any{}, &opts)
	ch, _ := unb64u(opts.PublicKey.Challenge)
	cdj, _ := json.Marshal(map[string]string{"type": "webauthn.create", "challenge": b64u(ch), "origin": origin})
	h := sha256.Sum256([]byte(rp))
	ad := append(h[:], flagUP|flagUV|flagAT, 0, 0, 0, 0)
	ad = append(ad, make([]byte, 16)...) // aaguid
	ad = append(ad, 0, byte(len(credID)))
	ad = append(ad, credID...)
	reg := map[string]any{"name": "test key", "credential_id": b64u(credID), "client_data_json": b64u(cdj), "authenticator_data": b64u(ad),
		"public_key": b64u(spki), "public_key_alg": -7}
	e.admin.must("POST", "/api/v1/webauthn/register/finish", reg, nil)
	if code := e.admin.do("POST", "/api/v1/webauthn/register/finish", reg, nil); code != 400 {
		t.Fatalf("registration challenge reused: %d", code)
	}

	var tok struct{ Token string }
	e.admin.must("POST", "/api/v1/tokens", map[string]any{"name": "cli", "days": 1}, &tok)
	cli := newClient(t, e.ts.URL)
	cli.http.Transport = bearerTransport(tok.Token)
	sign := func(count uint32) map[string]string {
		cli.must("POST", "/api/v1/webauthn/assert/begin", map[string]any{}, &opts)
		ch, _ := unb64u(opts.PublicKey.Challenge)
		c, a, s := assertion(t, key, rp, origin, "webauthn.get", ch, flagUP|flagUV, count)
		return map[string]string{"credential_id": b64u(credID), "client_data_json": b64u(c), "authenticator_data": b64u(a), "signature": b64u(s)}
	}
	halt := map[string]any{"scope_kind": "cluster", "scope_id": e.cluster, "level": 2, "reason": "key test", "step_up": map[string]any{"webauthn": sign(1)}}
	cli.must("POST", "/api/v1/halts", halt, nil)
	if code := cli.do("POST", "/api/v1/halts", halt, nil); code != 400 { // the challenge was consumed
		t.Fatalf("assertion replayed: %d", code)
	}
	halt["step_up"] = map[string]any{"webauthn": sign(1)} // counter did not increase: a cloned key
	if code := cli.do("POST", "/api/v1/halts", halt, nil); code != 403 {
		t.Fatalf("cloned key accepted: %d", code)
	}
}

// Containment: queued as a runner task, recorded only with a signature from the cluster's key, guards deny the
// contained agent, and restoring takes a second admin.
func TestContainment(t *testing.T) {
	e := killswitchServer(t)
	var target string
	err := e.s.DB.AsSystem(context.Background(), func(tx pgx.Tx) error {
		var org, integ string
		ctx := context.Background()
		if err := tx.QueryRow(ctx, `SELECT org_id::text FROM clusters WHERE id::text=$1`, e.cluster).Scan(&org); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO integrations (org_id, cluster_id, provider, name, created_by) VALUES ($1,$2,'kubernetes','k8s','test') RETURNING id::text`,
			org, e.cluster).Scan(&integ); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO targets (org_id, cluster_id, integration_id, provider, kind, name, ref, attributes)
			VALUES ($1,$2,$3,'kubernetes','k8s-deployment','prod/support-bot','deployment/prod/support-bot','{"namespace":"prod","workload":"support-bot","kind":"deployment"}')
			RETURNING id::text`, org, e.cluster, integ).Scan(&target)
	})
	if err != nil {
		t.Fatal(err)
	}
	if code := e.admin.do("POST", "/api/v1/containments", map[string]any{"target_id": target, "action": "disable_keys", "reason": "x"}, nil); code != 400 {
		t.Fatalf("aws action on a k8s target: %d", code)
	}
	var c Containment
	e.admin.must("POST", "/api/v1/containments", map[string]any{"target_id": target, "action": "scale_to_zero", "reason": "leaking customer data"}, &c)
	var pol map[string]any
	e.admin.must("GET", "/api/v1/guard/policy?agent=prod/support-bot", nil, &pol)
	if pol["mode"] != "deny_all" {
		t.Fatalf("guard policy for a contained agent: %v", pol)
	}
	var lease runnerapi.Lease
	e.runner(t, "/lease", e.runnerToken, runnerapi.LeaseRequest{}, &lease, 200)
	if lease.Task == nil || lease.Task.Kind != "contain" || lease.Task.Contain == nil || lease.Task.Contain.Action != "scale_to_zero" || lease.Task.Contain.Target.Ref != "deployment/prod/support-bot" {
		t.Fatalf("contain task: %+v", lease.Task)
	}
	signed := func(kind string, k *ecdsa.PrivateKey) runnerapi.TaskResult {
		b, _ := json.Marshal(map[string]any{"containment_id": c.ID, "kind": kind, "previous": map[string]any{"replicas": 3}})
		d := sha256.Sum256(b)
		sig, _ := ecdsa.SignASN1(rand.Reader, k, d[:])
		return runnerapi.TaskResult{Contain: &runnerapi.ContainResult{Previous: map[string]any{"replicas": 3}, Payload: string(b), Signature: base64.StdEncoding.EncodeToString(sig)}}
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	e.runner(t, "/tasks/"+lease.Task.ID+"/result", e.runnerToken, signed("contain", other), nil, 400)
	e.runner(t, "/tasks/"+lease.Task.ID+"/result", e.runnerToken, signed("contain", e.key), nil, 200)
	var list []Containment
	e.admin.must("GET", "/api/v1/containments", nil, &list)
	if list[0].Status != "contained" || list[0].Signature == nil || !strings.Contains(string(list[0].PreviousState), `"replicas": 3`) && !strings.Contains(string(list[0].PreviousState), `"replicas":3`) {
		t.Fatalf("containment: %+v %s", list[0], list[0].PreviousState)
	}
	e.admin.must("POST", "/api/v1/containments/"+c.ID+"/restore", map[string]any{}, nil)
	if code := e.admin.do("POST", "/api/v1/containments/"+c.ID+"/approve", map[string]any{}, nil); code != 403 {
		t.Fatalf("self-approved restore: %d", code)
	}
	e.admin2.must("POST", "/api/v1/containments/"+c.ID+"/approve", map[string]any{}, &c)
	e.runner(t, "/lease", e.runnerToken, runnerapi.LeaseRequest{}, &lease, 200)
	if c.Status != "restoring" || lease.Task == nil || lease.Task.Kind != "restore" || lease.Task.Contain.Previous["replicas"] != float64(3) {
		t.Fatalf("restore: %+v %+v", c, lease.Task)
	}

	// a contain that fails part-way keeps the state the runner recorded, so what it did change can be restored
	var c2 Containment
	e.admin.must("POST", "/api/v1/containments", map[string]any{"target_id": target, "action": "scale_to_zero", "reason": "second incident"}, &c2)
	e.runner(t, "/lease", e.runnerToken, runnerapi.LeaseRequest{}, &lease, 200)
	if lease.Task == nil || lease.Task.Kind != "contain" {
		t.Fatalf("second contain task: %+v", lease.Task)
	}
	// only from the runner's signed statement: an unsigned previous state is never kept (restore would hand it back)
	partial := func(id string, k *ecdsa.PrivateKey) runnerapi.TaskResult {
		prev := map[string]any{"replicas": 2}
		res := runnerapi.TaskResult{Error: "scaled 1 of 2 workloads", Contain: &runnerapi.ContainResult{Previous: prev}}
		if k != nil {
			b, _ := json.Marshal(map[string]any{"containment_id": id, "kind": "contain", "previous": prev, "failed": true})
			d := sha256.Sum256(b)
			sig, _ := ecdsa.SignASN1(rand.Reader, k, d[:])
			res.Contain.Payload, res.Contain.Signature = string(b), base64.StdEncoding.EncodeToString(sig)
		}
		return res
	}
	e.runner(t, "/tasks/"+lease.Task.ID+"/result", e.runnerToken, partial(c2.ID, nil), nil, 200)
	e.admin.must("GET", "/api/v1/containments", nil, &list)
	for _, x := range list {
		if x.ID == c2.ID && (x.Status != "failed" || strings.Contains(string(x.PreviousState), "replicas")) {
			t.Fatalf("unsigned partial state was kept: %+v %s", x, x.PreviousState)
		}
	}
	if code := e.admin.do("POST", "/api/v1/containments/"+c2.ID+"/restore", map[string]any{}, nil); code != 409 {
		t.Fatalf("restore of a failed containment without signed state: %d", code)
	}
	var c3 Containment
	e.admin.must("POST", "/api/v1/containments", map[string]any{"target_id": target, "action": "scale_to_zero", "reason": "third incident"}, &c3)
	e.runner(t, "/lease", e.runnerToken, runnerapi.LeaseRequest{}, &lease, 200)
	e.runner(t, "/tasks/"+lease.Task.ID+"/result", e.runnerToken, partial(c3.ID, e.key), nil, 200)
	e.admin.must("GET", "/api/v1/containments", nil, &list)
	for _, x := range list {
		if x.ID == c3.ID && (x.Status != "failed" || !strings.Contains(string(x.PreviousState), "replicas")) {
			t.Fatalf("signed partial containment lost its previous state: %+v %s", x, x.PreviousState)
		}
	}
	e.admin.must("POST", "/api/v1/containments/"+c3.ID+"/restore", map[string]any{}, nil)
}
