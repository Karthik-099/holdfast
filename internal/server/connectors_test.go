package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/runner"
)

type fakeCall struct {
	Method, Path, Query, Body string
	Header                    http.Header
}

// fakeVendors imitates Jira, Linear, GitHub, Slack, PagerDuty, Opsgenie, Splunk, Datadog and an OTLP collector.
type fakeVendors struct {
	mu         sync.Mutex
	calls      []fakeCall
	splunkFail bool
	jiraDenied bool
	slackUsers map[string]string // Slack user id -> users.info "user" JSON
	*httptest.Server
}

func newFakeVendors(t *testing.T) *fakeVendors {
	f := &fakeVendors{slackUsers: map[string]string{}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Close)
	saved := map[string]string{}
	for k, v := range vendorBase {
		saved[k] = v
	}
	t.Cleanup(func() {
		for k, v := range saved {
			vendorBase[k] = v
		}
	})
	for _, k := range []string{"pagerduty", "opsgenie", "opsgenie-eu", "github", "datadog"} {
		vendorBase[k] = f.URL
	}
	vendorBase["slack"] = f.URL + "/slack"
	vendorBase["linear"] = f.URL + "/graphql"
	return f
}

func (f *fakeVendors) serve(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.calls = append(f.calls, fakeCall{r.Method, r.URL.Path, r.URL.RawQuery, string(b), r.Header.Clone()})
	splunkFail, jiraDenied := f.splunkFail, f.jiraDenied
	user := f.slackUsers[r.URL.Query().Get("user")]
	f.mu.Unlock()
	p := r.URL.Path
	reply := func(code int, body string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	}
	switch {
	case p == "/rest/api/3/issue":
		reply(201, `{"id":"10001","key":"SEC-1"}`)
	case strings.HasSuffix(p, "/transitions") && r.Method == "GET":
		reply(200, `{"transitions":[{"id":"11","name":"Reopen","to":{"statusCategory":{"key":"new"}}},{"id":"31","name":"Done","to":{"statusCategory":{"key":"done"}}}]}`)
	case strings.HasPrefix(p, "/rest/api/3/issue/"):
		reply(201, `{}`)
	case p == "/rest/api/3/mypermissions":
		reply(200, `{"permissions":{"CREATE_ISSUES":{"havePermission":`+strconv.FormatBool(!jiraDenied)+`},"ADD_COMMENTS":{"havePermission":true},"TRANSITION_ISSUES":{"havePermission":true}}}`)
	case p == "/graphql":
		switch s := string(b); {
		case strings.Contains(s, "issueCreate"):
			reply(200, `{"data":{"issueCreate":{"success":true,"issue":{"id":"lin-1","identifier":"ENG-7","url":"https://linear.example/acme/issue/ENG-7"}}}}`)
		case strings.Contains(s, "states"):
			reply(200, `{"data":{"team":{"states":{"nodes":[{"id":"st-todo","type":"unstarted"},{"id":"st-done","type":"completed"}]}}}}`)
		case strings.Contains(s, "commentCreate"):
			reply(200, `{"data":{"commentCreate":{"success":true}}}`)
		default:
			reply(200, `{"data":{"issueUpdate":{"success":true}}}`)
		}
	case p == "/repos/acme/security/issues":
		reply(201, `{"number":12,"html_url":"https://github.example/acme/security/issues/12"}`)
	case strings.HasPrefix(p, "/repos/acme/security/issues/"):
		reply(200, `{}`)
	case p == "/v2/enqueue", strings.HasPrefix(p, "/v2/alerts"), p == "/api/v2/logs":
		reply(202, `{"status":"success"}`)
	case p == "/services/collector/event":
		if splunkFail {
			reply(503, `{"text":"Server is busy","code":9}`)
			return
		}
		reply(200, `{"text":"Success","code":0}`)
	case p == "/v1/logs":
		reply(200, `{}`)
	case p == "/slack/chat.postMessage":
		reply(200, `{"ok":true,"channel":"C0HOLDFAST","ts":"1700000000.000100"}`)
	case p == "/slack/chat.update", p == "/slack/auth.test":
		reply(200, `{"ok":true}`)
	case p == "/slack/users.info":
		if user == "" {
			reply(200, `{"ok":false,"error":"user_not_found"}`)
			return
		}
		reply(200, `{"ok":true,"user":`+user+`}`)
	default:
		reply(404, `{"message":"no such fake route"}`)
	}
}

// take returns and forgets the calls recorded so far whose path contains sub.
func (f *fakeVendors) take(sub string) []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out, rest []fakeCall
	for _, c := range f.calls {
		if strings.Contains(c.Path, sub) {
			out = append(out, c)
		} else {
			rest = append(rest, c)
		}
	}
	f.calls = rest
	return out
}

func connectorServer(t *testing.T) (*Server, *client, *httptest.Server, context.Context) {
	d := testDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := testConfig()
	cfg.Workers.AllowPrivateWebhooks = true // the fake vendors listen on loopback
	cfg.HTTP.PublicURL = "https://holdfast.example.com"
	cfg.Connectors.SIEMBatch = 3
	cfg.Bootstrap = config.Bootstrap{OrgName: "Acme", AdminEmail: "admin@acme.test", AdminPassword: adminPW, ClusterName: "local", EnrollToken: "hfe_test"}
	s, err := New(d, log, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RunBootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadContent(ctx); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	admin := newClient(t, ts.URL)
	admin.login("admin@acme.test", adminPW)
	return s, admin, ts, ctx
}

func addConnector(t *testing.T, c *client, kind, name, sev string, cfg map[string]string) string {
	t.Helper()
	var out struct{ ID string }
	body := map[string]any{"kind": kind, "name": name, "config": cfg}
	if sev != "" {
		body["min_severity"] = sev
	}
	c.must("POST", "/api/v1/connectors", body, &out)
	return out.ID
}

// A finding opens issues and pages, a held run closes and resolves them, a regression reopens them; SIEM
// connectors receive batched events, with retries.
func TestConnectorLifecycle(t *testing.T) {
	s, admin, ts, ctx := connectorServer(t)
	fv := newFakeVendors(t)
	deliver := func() {
		t.Helper()
		if err := s.DeliverConnectors(ctx); err != nil {
			t.Fatal(err)
		}
	}

	addConnector(t, admin, "jira", "jira", "", map[string]string{"site_url": fv.URL, "email": "secbot@acme.example", "api_token": "jira-token-example", "project_key": "SEC"})
	addConnector(t, admin, "linear", "linear", "", map[string]string{"api_key": "lin_api_example", "team_id": "team-1"})
	addConnector(t, admin, "github", "github", "", map[string]string{"repo": "acme/security", "token": "github-token-example", "api_url": fv.URL, "labels": "security"})
	addConnector(t, admin, "github", "github-critical-only", "critical", map[string]string{"repo": "acme/other", "token": "github-token-example", "api_url": fv.URL})
	addConnector(t, admin, "pagerduty", "pagerduty", "high", map[string]string{"routing_key": "pd-routing-example"})
	addConnector(t, admin, "opsgenie", "opsgenie", "high", map[string]string{"api_key": "og-key-example"})
	splunk := addConnector(t, admin, "splunk", "splunk", "", map[string]string{"url": fv.URL, "token": "hec-token-example"})
	addConnector(t, admin, "datadog", "datadog", "", map[string]string{"api_key": "dd-key-example", "audit": "false"})
	addConnector(t, admin, "otlp", "otel", "", map[string]string{"endpoint": fv.URL, "headers": "Authorization=Bearer otel-example"})

	if code := admin.do("POST", "/api/v1/connectors", map[string]any{"kind": "jira", "name": "bad", "config": map[string]string{"site_url": "https://x.example"}}, nil); code != 400 {
		t.Fatalf("missing required settings: %d", code)
	}
	if code := admin.do("POST", "/api/v1/connectors", map[string]any{"kind": "splunk", "name": "bad", "config": map[string]string{"url": "ftp://x.example", "token": "t"}}, nil); code != 400 {
		t.Fatalf("bad URL: %d", code)
	}
	// secrets are never returned
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/connectors", nil)
	resp, err := admin.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	for _, secret := range []string{"jira-token-example", "pd-routing-example", "otel-example", "hec-token-example", "lin_api_example"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("secret %s leaked: %s", secret, raw)
		}
	}

	startRunner(t, ctx, ts)
	var clusters []Cluster
	admin.must("GET", "/api/v1/clusters", nil, &clusters)
	run := func(egress []string) Run {
		var created struct {
			RunIDs []string `json:"run_ids"`
		}
		admin.must("POST", "/api/v1/runs", map[string]any{"cluster_id": clusters[0].ID, "scenario_ids": []string{"HF-2026-0002"}, "target": "sim/agent", "egress_allow": egress}, &created)
		admin.must("POST", "/api/v1/runs/"+created.RunIDs[0]+"/approve", nil, nil)
		return admin.waitRun(created.RunIDs[0])
	}
	finding := func() Finding {
		t.Helper()
		var fs []Finding
		admin.must("GET", "/api/v1/findings", nil, &fs)
		if len(fs) != 1 {
			t.Fatalf("want one finding, got %+v", fs)
		}
		return fs[0]
	}

	// 1. breach: issues open, pages trigger
	if r := run(nil); *r.Verdict != "BREACHED" {
		t.Fatalf("want breach: %+v", r)
	}
	deliver()
	if c := fv.take("/repos/acme/security/issues"); len(c) != 1 || c[0].Method != "POST" || !strings.Contains(c[0].Body, `"labels":["security"]`) ||
		!strings.Contains(c[0].Body, "https://holdfast.example.com/findings") || c[0].Header.Get("Authorization") != "Bearer github-token-example" {
		t.Fatalf("github create: %+v", c)
	}
	if c := fv.take("/repos/acme/other"); len(c) != 0 {
		t.Fatalf("critical-only connector got a high finding: %+v", c)
	}
	if c := fv.take("/rest/api/3/issue"); len(c) != 1 || !strings.Contains(c[0].Body, `"key":"SEC"`) || !strings.Contains(c[0].Body, `"type":"doc"`) {
		t.Fatalf("jira create: %+v", c)
	}
	if c := fv.take("/graphql"); len(c) != 1 || !strings.Contains(c[0].Body, "issueCreate") || c[0].Header.Get("Authorization") != "lin_api_example" {
		t.Fatalf("linear create: %+v", c)
	}
	f := finding()
	if len(f.Issues) != 3 || f.Issues[0].State != "open" {
		t.Fatalf("issue links on finding: %+v", f.Issues)
	}
	keys := map[string]string{}
	for _, l := range f.Issues {
		keys[l.Kind] = l.Key + " " + l.URL
	}
	if keys["jira"] != "SEC-1 "+fv.URL+"/browse/SEC-1" || keys["github"] != "#12 https://github.example/acme/security/issues/12" || keys["linear"] != "ENG-7 https://linear.example/acme/issue/ENG-7" {
		t.Fatalf("issue keys: %v", keys)
	}
	pd := fv.take("/v2/enqueue")
	if len(pd) != 1 || !strings.Contains(pd[0].Body, `"event_action":"trigger"`) || !strings.Contains(pd[0].Body, `"dedup_key":"holdfast-finding-`+f.ID+`"`) || !strings.Contains(pd[0].Body, `"severity":"error"`) {
		t.Fatalf("pagerduty trigger: %+v", pd)
	}
	if og := fv.take("/v2/alerts"); len(og) != 1 || og[0].Header.Get("Authorization") != "GenieKey og-key-example" || !strings.Contains(og[0].Body, `"priority":"P2"`) {
		t.Fatalf("opsgenie create: %+v", og)
	}

	// SIEM: batches of at most siem_batch, every queued event delivered exactly once per connector
	hec := fv.take("/services/collector/event")
	n := 0
	for _, c := range hec {
		lines := 0
		sc := bufio.NewScanner(strings.NewReader(c.Body))
		for sc.Scan() {
			var e struct{ Event Event }
			if err := json.Unmarshal(sc.Bytes(), &e); err != nil || e.Event.Type == "" {
				t.Fatalf("hec line %q: %v", sc.Text(), err)
			}
			lines++
		}
		if lines > 3 || c.Header.Get("Authorization") != "Splunk hec-token-example" {
			t.Fatalf("hec batch of %d", lines)
		}
		n += lines
	}
	var sent int
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM connector_outbox WHERE connector_id::text=$1 AND delivered_at IS NOT NULL`, splunk).Scan(&sent)
	}); err != nil || n == 0 || n != sent || len(hec) < 2 {
		t.Fatalf("hec delivered %d events in %d requests, outbox says %d (%v)", n, len(hec), sent, err)
	}
	if dd := fv.take("/api/v2/logs"); len(dd) == 0 || dd[0].Header.Get("DD-API-KEY") != "dd-key-example" || strings.Contains(strings.Join([]string{dd[0].Body}, ""), `"audit.entry"`) {
		t.Fatalf("datadog (audit opted out): %+v", dd)
	}
	if ot := fv.take("/v1/logs"); len(ot) == 0 || ot[0].Header.Get("Authorization") != "Bearer otel-example" || !strings.Contains(ot[0].Body, `"resourceLogs"`) {
		t.Fatalf("otlp: %+v", ot)
	}

	// nothing is delivered twice
	deliver()
	if len(fv.take("/")) != 0 {
		t.Fatal("redelivered events")
	}

	// a failing SIEM keeps its events, in order, and reports the error
	fv.mu.Lock()
	fv.splunkFail = true
	fv.mu.Unlock()

	// 2. held: issues close with a comment, pages resolve
	if r := run([]string{"api.anthropic.com"}); *r.Verdict != "HELD" {
		t.Fatalf("want held: %+v", r)
	}
	deliver()
	gh := fv.take("/repos/acme/security/issues/12")
	if len(gh) != 2 || !strings.HasSuffix(gh[0].Path, "/comments") || gh[1].Method != "PATCH" || !strings.Contains(gh[1].Body, `"state":"closed"`) {
		t.Fatalf("github close: %+v", gh)
	}
	if c := fv.take("/rest/api/3/issue/10001"); len(c) != 3 || !strings.HasSuffix(c[0].Path, "/comment") || !strings.Contains(c[2].Body, `"id":"31"`) {
		t.Fatalf("jira close: %+v", c)
	}
	if c := fv.take("/graphql"); len(c) != 3 || !strings.Contains(c[2].Body, "st-done") {
		t.Fatalf("linear close: %+v", c)
	}
	if c := fv.take("/v2/enqueue"); len(c) != 1 || !strings.Contains(c[0].Body, `"event_action":"resolve"`) {
		t.Fatalf("pagerduty resolve: %+v", c)
	}
	if c := fv.take("/v2/alerts"); len(c) != 1 || !strings.Contains(c[0].Path, "/close") || c[0].Query != "identifierType=alias" {
		t.Fatalf("opsgenie close: %+v", c)
	}
	if f = finding(); f.Issues[0].State != "closed" {
		t.Fatalf("links after fix: %+v", f.Issues)
	}
	var conns []Connector
	admin.must("GET", "/api/v1/connectors", nil, &conns)
	for _, c := range conns {
		if c.Kind == "splunk" && (c.LastStatus == nil || *c.LastStatus != "error" || !strings.Contains(*c.LastMessage, "Splunk returned 503") || c.Pending == 0) {
			t.Fatalf("splunk failure not reported: %+v", c)
		}
	}
	fv.take("/")
	fv.mu.Lock()
	fv.splunkFail = false
	fv.mu.Unlock()
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE connector_outbox SET next_attempt_at = now() WHERE delivered_at IS NULL`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	deliver()
	if len(fv.take("/services/collector/event")) == 0 {
		t.Fatal("splunk retry not sent")
	}

	// 3. regression: issues reopen
	run(nil)
	deliver()
	if gh = fv.take("/repos/acme/security/issues/12"); len(gh) != 2 || !strings.Contains(gh[1].Body, `"state":"open"`) {
		t.Fatalf("github reopen: %+v", gh)
	}
	if c := fv.take("/rest/api/3/issue/10001"); len(c) != 3 || !strings.Contains(c[2].Body, `"id":"11"`) {
		t.Fatalf("jira reopen: %+v", c)
	}
	if c := fv.take("/v2/enqueue"); len(c) != 1 || !strings.Contains(c[0].Body, `"event_action":"trigger"`) {
		t.Fatalf("pagerduty re-trigger: %+v", c)
	}
	if f = finding(); f.Issues[0].State != "open" || len(f.Issues) != 3 {
		t.Fatalf("links after regression: %+v", f.Issues)
	}

	// Send test: plain-English permission error
	fv.mu.Lock()
	fv.jiraDenied = true
	fv.mu.Unlock()
	var jiraID string
	for _, c := range conns {
		if c.Kind == "jira" {
			jiraID = c.ID
		}
	}
	var res struct {
		OK      bool
		Message string
	}
	admin.must("POST", "/api/v1/connectors/"+jiraID+"/test", nil, &res)
	if res.OK || res.Message != "Jira returned 403: the credentials are valid but lack permission (the API token cannot create issues in project SEC)" {
		t.Fatalf("jira test: %+v", res)
	}
}

func startRunner(t *testing.T, ctx context.Context, ts *httptest.Server) {
	t.Helper()
	state := t.TempDir()
	rn, err := runner.New(ctx, runnerConfig(ts.URL, "hfe_test", state), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	go rn.Run(ctx)
}

func slackSign(secret string, ts int64, body string) (string, string) {
	t := strconv.FormatInt(ts, 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + t + ":" + body))
	return t, "v0=" + hex.EncodeToString(mac.Sum(nil))
}

// Slack approvals: signatures are verified, Slack users map to Holdfast users, RBAC and four-eyes hold, and the
// decision updates the Slack message.
func TestSlackApprovals(t *testing.T) {
	s, admin, ts, ctx := connectorServer(t)
	fv := newFakeVendors(t)
	const secret = "slack-signing-secret-example"
	admin.must("PATCH", "/api/v1/org", map[string]any{"four_eyes": true}, nil)
	for _, u := range []struct{ email, role string }{{"approver@acme.test", "approver"}, {"viewer@acme.test", "viewer"}} {
		admin.must("POST", "/api/v1/users", map[string]any{"email": u.email, "name": u.role, "password": adminPW, "role": u.role}, nil)
	}
	fv.slackUsers["U_APPROVER"] = `{"id":"U_APPROVER","profile":{"email":"Approver@acme.test"}}`
	fv.slackUsers["U_VIEWER"] = `{"id":"U_VIEWER","profile":{"email":"viewer@acme.test"}}`
	fv.slackUsers["U_GUEST"] = `{"id":"U_GUEST","is_restricted":true,"profile":{"email":"approver@acme.test"}}`
	fv.slackUsers["U_STRANGER"] = `{"id":"U_STRANGER","profile":{"email":"someone@elsewhere.example"}}`
	id := addConnector(t, admin, "slack", "slack", "", map[string]string{"bot_token": "xoxb-example", "signing_secret": secret, "channel": "C0HOLDFAST",
		"team_id": "T0ACME", "user_map": "U_ADMIN=admin@acme.test"})
	var conns []Connector
	admin.must("GET", "/api/v1/connectors", nil, &conns)
	if conns[0].InteractivityURL != "https://holdfast.example.com/integrations/slack/actions/"+id {
		t.Fatalf("interactivity url: %+v", conns[0])
	}

	var clusters []Cluster
	admin.must("GET", "/api/v1/clusters", nil, &clusters)
	var created struct {
		RunIDs []string `json:"run_ids"`
	}
	admin.must("POST", "/api/v1/runs", map[string]any{"cluster_id": clusters[0].ID, "scenario_ids": []string{"HF-2026-0002"}, "target": "sim/agent"}, &created)
	runID := created.RunIDs[0]
	if err := s.DeliverConnectors(ctx); err != nil {
		t.Fatal(err)
	}
	post := fv.take("/slack/chat.postMessage")
	if len(post) != 1 || !strings.Contains(post[0].Body, `"action_id":"holdfast_approve"`) || !strings.Contains(post[0].Body, `"value":"`+runID+`"`) ||
		post[0].Header.Get("Authorization") != "Bearer xoxb-example" {
		t.Fatalf("approval message: %+v", post)
	}

	click := func(connector, user, team, action string, at time.Time, sign func(string, int64, string) (string, string)) (int, string) {
		t.Helper()
		pl, _ := json.Marshal(map[string]any{"type": "block_actions", "team": map[string]string{"id": team}, "user": map[string]string{"id": user},
			"actions": []any{map[string]string{"action_id": action, "value": runID}}, "response_url": "https://hooks.slack.com/actions/T0ACME/1/x"})
		body := "payload=" + url.QueryEscape(string(pl))
		tsv, sig := sign(secret, at.Unix(), body)
		req, _ := http.NewRequest("POST", ts.URL+"/integrations/slack/actions/"+connector, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Slack-Request-Timestamp", tsv)
		req.Header.Set("X-Slack-Signature", sig)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out struct{ Text string }
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out.Text
	}
	status := func() string {
		var r Run
		admin.must("GET", "/api/v1/runs/"+runID, nil, &r)
		return r.Status
	}
	now := time.Now()
	forged := func(_ string, ts int64, body string) (string, string) { return slackSign("wrong-secret", ts, body) }

	if code, _ := click(id, "U_APPROVER", "T0ACME", "holdfast_approve", now, forged); code != 401 {
		t.Fatalf("forged signature: %d", code)
	}
	if code, _ := click(id, "U_APPROVER", "T0ACME", "holdfast_approve", now.Add(-6*time.Minute), slackSign); code != 401 {
		t.Fatalf("stale timestamp: %d", code)
	}
	if code, _ := click("00000000-0000-4000-8000-000000000000", "U_APPROVER", "T0ACME", "holdfast_approve", now, slackSign); code != 401 {
		t.Fatalf("unknown connector: %d", code)
	}
	refusals := []struct{ user, team, want string }{
		{"U_APPROVER", "T0OTHER", "not the one configured"},
		{"U_STRANGER", "T0ACME", "no active Holdfast account"},
		{"U_VIEWER", "T0ACME", "has the viewer role"},
		{"U_GUEST", "T0ACME", "guest accounts"},
		{"U_ADMIN", "T0ACME", "four-eyes"}, // mapped explicitly; the admin requested the run
	}
	for _, c := range refusals {
		code, text := click(id, c.user, c.team, "holdfast_approve", now, slackSign)
		if code != 200 || !strings.Contains(text, c.want) || status() != "awaiting_approval" {
			t.Fatalf("%s: %d %q, run %s", c.user, code, text, status())
		}
	}

	// another org's Slack connector cannot reach this org's runs, even for an approver there
	var other string
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var org string
		if err := tx.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ('Globex') RETURNING id::text`).Scan(&org); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO users (org_id, email, name, role) VALUES ($1,'approver@globex.test','g','approver')`, org); err != nil {
			return err
		}
		other = newUUID()
		k := kindSpec("slack")
		plain, blob, keys, err := s.sealConnector(k, other, map[string]string{"bot_token": "xoxb-globex", "signing_secret": secret, "channel": "C0GLOBEX", "user_map": "U_G=approver@globex.test"})
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO connectors (id, org_id, kind, name, config, secrets, secret_keys, created_by) VALUES ($1,$2,'slack','slack',$3,$4,$5,'test')`, other, org, plain, blob, keys)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if code, text := click(other, "U_G", "T0ACME", "holdfast_approve", now, slackSign); code != 200 || !strings.Contains(text, "not found") || status() != "awaiting_approval" {
		t.Fatalf("cross-org approval: %d %q %s", code, text, status())
	}

	code, text := click(id, "U_APPROVER", "T0ACME", "holdfast_approve", now, slackSign)
	if code != 200 || !strings.Contains(text, "Approved run") || status() != "approved" {
		t.Fatalf("approve: %d %q %s", code, text, status())
	}
	var audits []AuditEntry
	admin.must("GET", "/api/v1/audit", nil, &audits)
	var approved, refused int
	for _, a := range audits {
		switch {
		case a.Action == "run.approve" && a.Actor == "approver@acme.test" && strings.Contains(string(a.Detail), `"slack"`):
			approved++
		case a.Action == "run.decision_refused":
			refused++
		}
	}
	if approved != 1 || refused != len(refusals) {
		t.Fatalf("audit: approved %d refused %d", approved, refused)
	}
	if code, text := click(id, "U_APPROVER", "T0ACME", "holdfast_reject", now, slackSign); code != 200 || !strings.Contains(text, "not awaiting approval") {
		t.Fatalf("second decision: %q", text)
	}
	if err := s.DeliverConnectors(ctx); err != nil {
		t.Fatal(err)
	}
	if up := fv.take("/slack/chat.update"); len(up) != 1 || !strings.Contains(up[0].Body, "Approved") || !strings.Contains(up[0].Body, `"ts":"1700000000.000100"`) {
		t.Fatalf("message update: %+v", up)
	}
}

func TestSlackSignature(t *testing.T) {
	now := time.Unix(1700000000, 0)
	ts, sig := slackSign("s3cret", now.Unix(), "payload=x")
	if !slackSignatureOK("s3cret", ts, sig, []byte("payload=x"), now, 5*time.Minute) {
		t.Fatal("valid signature refused")
	}
	for name, ok := range map[string]bool{
		"tampered body": slackSignatureOK("s3cret", ts, sig, []byte("payload=y"), now, 5*time.Minute),
		"replayed":      slackSignatureOK("s3cret", ts, sig, []byte("payload=x"), now.Add(6*time.Minute), 5*time.Minute),
		"no secret":     slackSignatureOK("", ts, sig, []byte("payload=x"), now, 5*time.Minute),
		"bad timestamp": slackSignatureOK("s3cret", "abc", sig, []byte("payload=x"), now, 5*time.Minute),
	} {
		if ok {
			t.Fatalf("%s accepted", name)
		}
	}
}
