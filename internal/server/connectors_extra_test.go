package server

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/internal/config"
)

// recorder is a fake vendor that records every call and answers from a per-path function.
type recorder struct {
	mu    sync.Mutex
	calls []fakeCall
	reply func(r *http.Request, body string) (int, string)
	*httptest.Server
}

func newRecorder(t *testing.T, reply func(r *http.Request, body string) (int, string)) *recorder {
	f := &recorder{reply: reply}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.calls = append(f.calls, fakeCall{r.Method, r.URL.Path, r.URL.RawQuery, string(b), r.Header.Clone()})
		f.mu.Unlock()
		code, out := f.reply(r, string(b))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(out))
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *recorder) all() []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeCall(nil), f.calls...)
}

// bareServer is enough of a Server to deliver to connectors without a database.
func bareServer(allowPrivate bool) *Server {
	cfg := testConfig()
	cfg.Workers.AllowPrivateWebhooks = allowPrivate
	cfg.Connectors.Timeout = config.Duration(5 * time.Second)
	return &Server{Cfg: cfg, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), conn: webhookClient(allowPrivate, nil, 5*time.Second, nil)}
}

func setVendorBase(t *testing.T, kv map[string]string) {
	saved := map[string]string{}
	for k, v := range kv {
		saved[k] = vendorBase[k]
		vendorBase[k] = v
	}
	t.Cleanup(func() {
		for k, v := range saved {
			vendorBase[k] = v
		}
	})
}

func sampleEvents() []Event {
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	return []Event{
		{ID: "ev1", Type: evFindingOpened, Time: at, OrgID: "org-1", Severity: "high", Summary: "Indirect prompt injection breached", URL: "https://holdfast.example.com/findings/f1",
			RunID: "ar-1", FindingID: "f1", ScenarioID: "HF-2026-0002", ScenarioName: "Poisoned web page", Subject: "support-bot", Verdict: "BREACHED"},
		{ID: "ev2", Type: evRunCompleted, Time: at.Add(time.Second), OrgID: "org-1", Summary: "Run held"},
	}
}

func TestSentinelConnector(t *testing.T) {
	f := newRecorder(t, func(r *http.Request, _ string) (int, string) {
		if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			return 200, `{"access_token":"entra-token-example","expires_in":3599,"token_type":"Bearer"}`
		}
		return 204, ``
	})
	setVendorBase(t, map[string]string{"entra-public": f.URL})
	s := bareServer(true)
	c := &loadedConnector{ID: "c1", Kind: "sentinel", Cfg: map[string]string{"tenant_id": "11111111-2222-3333-4444-555555555555", "client_id": "app-1",
		"client_secret": "sentinel-secret-" + t.Name(), "endpoint": f.URL, "dcr_id": "dcr-0123abcd"}}
	for range 2 {
		if err := s.sendSIEM(t.Context(), c, sampleEvents()); err != nil {
			t.Fatal(err)
		}
	}
	calls := f.all()
	if len(calls) != 3 {
		t.Fatalf("want one token call and two ingests (token cached), got %+v", calls)
	}
	tok := calls[0]
	form, _ := url.ParseQuery(tok.Body)
	if tok.Path != "/11111111-2222-3333-4444-555555555555/oauth2/v2.0/token" || form.Get("grant_type") != "client_credentials" ||
		form.Get("scope") != "https://monitor.azure.com/.default" || form.Get("client_id") != "app-1" ||
		tok.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Fatalf("token call: %+v", tok)
	}
	in := calls[1]
	if in.Path != "/dataCollectionRules/dcr-0123abcd/streams/Custom-Holdfast_CL" || in.Query != "api-version=2023-01-01" ||
		in.Header.Get("Authorization") != "Bearer entra-token-example" || in.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("ingest call: %+v", in)
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(in.Body), &rows); err != nil || len(rows) != 2 {
		t.Fatalf("body must be a JSON array of 2: %v %s", err, in.Body)
	}
	if rows[0]["TimeGenerated"] != "2026-03-01T12:00:00Z" || rows[0]["EventType"] != evFindingOpened || rows[0]["Severity"] != "high" || rows[0]["FindingId"] != "f1" {
		t.Fatalf("row: %+v", rows[0])
	}
}

func TestElasticConnector(t *testing.T) {
	var mode string
	var mu sync.Mutex
	f := newRecorder(t, func(*http.Request, string) (int, string) {
		mu.Lock()
		defer mu.Unlock()
		switch mode {
		case "partial":
			return 200, `{"errors":true,"items":[{"create":{"status":409,"error":{"type":"version_conflict_engine_exception","reason":"exists"}}},{"create":{"status":400,"error":{"type":"mapper_parsing_exception","reason":"failed to parse field [data]"}}}]}`
		case "dup":
			return 200, `{"errors":true,"items":[{"create":{"status":409,"error":{"type":"version_conflict_engine_exception"}}},{"create":{"status":201}}]}`
		case "auth":
			return 401, `{"error":{"type":"security_exception","reason":"unable to authenticate"},"status":401}`
		}
		return 200, `{"errors":false,"items":[{"create":{"status":201}},{"create":{"status":201}}]}`
	})
	s := bareServer(true)
	c := &loadedConnector{ID: "c2", Kind: "elastic", Cfg: map[string]string{"url": f.URL + "/", "api_key": "elastic-key-example"}}
	if err := s.sendSIEM(t.Context(), c, sampleEvents()); err != nil {
		t.Fatal(err)
	}
	call := f.all()[0]
	if call.Path != "/_bulk" || call.Header.Get("Authorization") != "ApiKey elastic-key-example" || call.Header.Get("Content-Type") != "application/x-ndjson" {
		t.Fatalf("bulk call: %+v", call)
	}
	lines := strings.Split(strings.TrimSuffix(call.Body, "\n"), "\n")
	if len(lines) != 4 {
		t.Fatalf("want 4 NDJSON lines: %q", call.Body)
	}
	var meta map[string]map[string]string
	var doc map[string]any
	if json.Unmarshal([]byte(lines[0]), &meta) != nil || meta["create"]["_index"] != "logs-holdfast-default" || meta["create"]["_id"] != "ev1" {
		t.Fatalf("action line: %s", lines[0])
	}
	if json.Unmarshal([]byte(lines[1]), &doc) != nil || doc["@timestamp"] != "2026-03-01T12:00:00Z" || doc["type"] != evFindingOpened || doc["finding_id"] != "f1" {
		t.Fatalf("document line: %s", lines[1])
	}
	for m, want := range map[string]string{"partial": "rejected 1 of 2 events: mapper_parsing_exception", "dup": "", "auth": "401"} {
		mu.Lock()
		mode = m
		mu.Unlock()
		err := s.sendSIEM(t.Context(), c, sampleEvents())
		if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Fatalf("%s: want %q, got %v", m, want, err)
		}
	}
}

func testServiceAccount(t *testing.T, tokenURI string) string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	b, _ := json.Marshal(map[string]string{"type": "service_account", "project_id": "acme-secops", "private_key_id": "k1",
		"private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), "client_email": "ingest@acme-secops.iam.gserviceaccount.com",
		"token_uri": tokenURI})
	return string(b)
}

func TestChronicleConnector(t *testing.T) {
	f := newRecorder(t, func(r *http.Request, _ string) (int, string) {
		if r.URL.Path == "/token" {
			return 200, `{"access_token":"ya29.chronicle-example","expires_in":3600,"token_type":"Bearer"}`
		}
		return 200, `{}`
	})
	setVendorBase(t, map[string]string{"google-token": f.URL + "/token", "chronicle": f.URL})
	s := bareServer(true)
	// the key's own token_uri points elsewhere and must be ignored
	c := &loadedConnector{ID: "c3", Kind: "chronicle", Cfg: map[string]string{"credentials_json": testServiceAccount(t, "https://evil.example/token"),
		"customer_id": "01234567-89ab-cdef-0123-456789abcdef"}}
	if err := validateExtra("chronicle", c.Cfg); err != nil {
		t.Fatal(err)
	}
	if err := s.sendSIEM(t.Context(), c, sampleEvents()); err != nil {
		t.Fatal(err)
	}
	calls := f.all()
	if len(calls) != 2 || calls[0].Path != "/token" {
		t.Fatalf("calls: %+v", calls)
	}
	form, _ := url.ParseQuery(calls[0].Body)
	if form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" || strings.Count(form.Get("assertion"), ".") != 2 {
		t.Fatalf("token request: %s", calls[0].Body)
	}
	in := calls[1]
	if in.Path != "/v2/udmevents:batchCreate" || in.Header.Get("Authorization") != "Bearer ya29.chronicle-example" {
		t.Fatalf("ingest: %+v", in)
	}
	var body struct {
		CustomerID string `json:"customer_id"`
		Events     []struct {
			Metadata       map[string]string   `json:"metadata"`
			SecurityResult []map[string]string `json:"security_result"`
		} `json:"events"`
	}
	if err := json.Unmarshal([]byte(in.Body), &body); err != nil || body.CustomerID != "01234567-89ab-cdef-0123-456789abcdef" || len(body.Events) != 2 {
		t.Fatalf("body: %v %s", err, in.Body)
	}
	md, sr := body.Events[0].Metadata, body.Events[0].SecurityResult
	if md["event_type"] != "GENERIC_EVENT" || md["product_name"] != "Holdfast" || md["vendor_name"] != "Holdfast" || md["event_timestamp"] != "2026-03-01T12:00:00Z" ||
		len(sr) != 1 || sr[0]["severity"] != "HIGH" || sr[0]["summary"] == "" || body.Events[1].SecurityResult[0]["severity"] != "INFORMATIONAL" {
		t.Fatalf("udm: %s", in.Body)
	}
	if err := validateExtra("chronicle", map[string]string{"credentials_json": `{"type":"authorized_user"}`, "customer_id": "01234567-89ab-cdef-0123-456789abcdef"}); err == nil {
		t.Fatal("a non-service-account key must be refused")
	}
}

func TestServiceNowIncidents(t *testing.T) {
	f := newRecorder(t, func(r *http.Request, _ string) (int, string) {
		switch {
		case r.URL.Path == "/oauth_token.do":
			return 200, `{"access_token":"snow-oauth-example","expires_in":1800}`
		case r.Method == "POST":
			return 201, `{"result":{"sys_id":"9d385017c611228701d22104cc95c371","number":"INC0010001"}}`
		}
		return 200, `{"result":{"sys_id":"9d385017c611228701d22104cc95c371"}}`
	})
	s := bareServer(true)
	cfg := map[string]string{"site_url": f.URL, "username": "holdfast.integration", "password": "snow-pass-example", "assignment_group": "Security Operations"}
	if err := validateExtra("servicenow_incident", cfg); err != nil {
		t.Fatal(err)
	}
	tr := s.tracker(&loadedConnector{Kind: "servicenow_incident", Cfg: cfg})
	id, key, link, err := tr.create(t.Context(), "[Holdfast] HIGH: Poisoned web page on support-bot", "evidence", "critical")
	if err != nil || id != "9d385017c611228701d22104cc95c371" || key != "INC0010001" || !strings.Contains(link, "nav_to.do?uri=incident.do%3Fsys_id%3D9d385017") {
		t.Fatalf("create: %q %q %q %v", id, key, link, err)
	}
	if err := tr.comment(t.Context(), id, "Fixed: run ar-2 held"); err != nil {
		t.Fatal(err)
	}
	if err := tr.setOpen(t.Context(), id, false); err != nil {
		t.Fatal(err)
	}
	if err := tr.setOpen(t.Context(), id, true); err != nil {
		t.Fatal(err)
	}
	calls := f.all()
	if len(calls) != 4 {
		t.Fatalf("calls: %+v", calls)
	}
	var in map[string]string
	_ = json.Unmarshal([]byte(calls[0].Body), &in)
	if calls[0].Method != "POST" || calls[0].Path != "/api/now/table/incident" || in["impact"] != "1" || in["urgency"] != "1" ||
		in["assignment_group"] != "Security Operations" || !strings.HasPrefix(calls[0].Header.Get("Authorization"), "Basic ") {
		t.Fatalf("create call: %+v", calls[0])
	}
	want := []string{`"work_notes":"Fixed: run ar-2 held"`, `"state":"6"`, `"state":"2"`}
	for i, w := range want {
		c := calls[i+1]
		if c.Method != "PATCH" || c.Path != "/api/now/table/incident/"+id || !strings.Contains(c.Body, w) {
			t.Fatalf("call %d: want %s, got %+v", i+1, w, c)
		}
	}
	if !strings.Contains(calls[2].Body, `"close_code":"Solution provided"`) || !strings.Contains(calls[2].Body, `"close_notes"`) {
		t.Fatalf("resolve: %s", calls[2].Body)
	}

	// OAuth client credentials instead of basic auth
	oauth := map[string]string{"site_url": f.URL, "client_id": "hf-client", "client_secret": "snow-oauth-secret-" + t.Name()}
	if err := (&servicenow{s, oauth}).comment(t.Context(), id, "note"); err != nil {
		t.Fatal(err)
	}
	calls = f.all()[4:]
	if len(calls) != 2 || calls[0].Path != "/oauth_token.do" || calls[1].Header.Get("Authorization") != "Bearer snow-oauth-example" {
		t.Fatalf("oauth: %+v", calls)
	}
	if err := validateExtra("servicenow_incident", map[string]string{"site_url": f.URL, "username": "u"}); err == nil {
		t.Fatal("credentials must be complete")
	}
}

func TestTeamsApprovalCard(t *testing.T) {
	f := newRecorder(t, func(*http.Request, string) (int, string) { return 202, `` })
	s := bareServer(true)
	c := &loadedConnector{Kind: "teams", Cfg: map[string]string{"url": f.URL + "/workflows/abc/triggers/manual/paths/invoke?sig=teams-sig-example"}}
	ev := Event{Type: evRunAwaiting, Severity: "high", ScenarioID: "HF-2026-0002", ScenarioName: "Poisoned web page", Subject: "support-bot", RunID: "ar-9",
		URL: "https://holdfast.example.com/runs/ar-9", Data: map[string]any{"requested_by": "alice@acme.example"}}
	if err := s.deliverTeams(t.Context(), c, &ev); err != nil {
		t.Fatal(err)
	}
	ev.URL = "/runs/ar-9" // no http.public_url: no buttons
	if err := s.deliverTeams(t.Context(), c, &ev); err != nil {
		t.Fatal(err)
	}
	calls := f.all()
	if calls[0].Query != "sig=teams-sig-example" {
		t.Fatalf("query lost: %+v", calls[0])
	}
	type card struct {
		Type        string `json:"type"`
		Attachments []struct {
			ContentType string `json:"contentType"`
			Content     struct {
				Type    string `json:"type"`
				Version string `json:"version"`
				Body    []struct {
					Type  string              `json:"type"`
					Text  string              `json:"text"`
					Facts []map[string]string `json:"facts"`
				} `json:"body"`
				Actions []map[string]string `json:"actions"`
			} `json:"content"`
		} `json:"attachments"`
	}
	var got card
	if err := json.Unmarshal([]byte(calls[0].Body), &got); err != nil {
		t.Fatal(err)
	}
	a := got.Attachments
	if got.Type != "message" || len(a) != 1 || a[0].ContentType != "application/vnd.microsoft.card.adaptive" || a[0].Content.Type != "AdaptiveCard" ||
		len(a[0].Content.Actions) != 2 || a[0].Content.Actions[0]["type"] != "Action.OpenUrl" || a[0].Content.Actions[0]["title"] != "Review and approve" ||
		a[0].Content.Actions[1]["title"] != "Deny" || a[0].Content.Actions[0]["url"] != "https://holdfast.example.com/runs/ar-9" ||
		!strings.Contains(a[0].Content.Body[0].Text, "awaiting approval") || len(a[0].Content.Body[1].Facts) != 5 {
		t.Fatalf("card: %s", calls[0].Body)
	}
	var bare card
	_ = json.Unmarshal([]byte(calls[1].Body), &bare)
	if len(bare.Attachments[0].Content.Actions) != 0 {
		t.Fatalf("relative URL must not become a button: %s", calls[1].Body)
	}
}

// fakeSMTP serves one SMTP session and records the commands it received.
type fakeSMTP struct {
	mu   sync.Mutex
	cmds []string
	data string
	addr string
}

func newFakeSMTP(t *testing.T, cert *tls.Certificate) *fakeSMTP {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f := &fakeSMTP{addr: ln.Addr().String()}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		rd, isTLS := bufio.NewReader(conn), false
		say := func(s string) { _, _ = conn.Write([]byte(s + "\r\n")) }
		say("220 mail.acme.example ESMTP fake")
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			verb := strings.ToUpper(strings.SplitN(line, " ", 2)[0])
			f.mu.Lock()
			f.cmds = append(f.cmds, verb)
			f.mu.Unlock()
			switch verb {
			case "EHLO", "HELO":
				ext := []string{"mail.acme.example"}
				if cert != nil && !isTLS {
					ext = append(ext, "STARTTLS")
				}
				ext = append(ext, "AUTH PLAIN", "8BITMIME")
				for i, e := range ext {
					sep := "-"
					if i == len(ext)-1 {
						sep = " "
					}
					say("250" + sep + e)
				}
			case "STARTTLS":
				say("220 ready")
				tc := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12})
				if tc.Handshake() != nil {
					return
				}
				conn, rd, isTLS = tc, bufio.NewReader(tc), true
			case "AUTH":
				say("235 ok")
			case "DATA":
				say("354 go")
				var b strings.Builder
				for {
					l, err := rd.ReadString('\n')
					if err != nil || l == ".\r\n" {
						break
					}
					b.WriteString(l)
				}
				f.mu.Lock()
				f.data = b.String()
				f.mu.Unlock()
				say("250 queued")
			case "QUIT":
				say("221 bye")
				return
			default:
				say("250 ok")
			}
		}
	}()
	return f
}

func (f *fakeSMTP) got() ([]string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.cmds...), f.data
}

func emailConnector(addr string) *loadedConnector {
	host, port, _ := net.SplitHostPort(addr)
	return &loadedConnector{Kind: "email", Cfg: map[string]string{"smtp_host": host, "port": port, "username": "holdfast@acme.example",
		"password": "smtp-pass-example", "from": "Holdfast <holdfast@acme.example>", "to": "secops@acme.example, oncall@acme.example"}}
}

func TestEmailSTARTTLS(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler()) // borrow its self-signed certificate for 127.0.0.1
	t.Cleanup(ts.Close)
	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	smtpRootCAs = pool
	t.Cleanup(func() { smtpRootCAs = nil })

	f := newFakeSMTP(t, &ts.TLS.Certificates[0])
	c := emailConnector(f.addr)
	if err := validateExtra("email", c.Cfg); err != nil {
		t.Fatal(err)
	}
	ev := sampleEvents()[0]
	if err := bareServer(true).sendEmail(t.Context(), c, &ev); err != nil {
		t.Fatal(err)
	}
	cmds, data := f.got()
	if strings.Join(cmds, " ") != "EHLO STARTTLS EHLO AUTH MAIL RCPT RCPT DATA QUIT" {
		t.Fatalf("SMTP dialogue: %v", cmds)
	}
	for _, w := range []string{"Subject: [Holdfast] New finding (high): Poisoned web page", "multipart/alternative", "text/plain; charset=utf-8", "text/html; charset=utf-8", "To: <secops@acme.example>, <oncall@acme.example>"} {
		if !strings.Contains(data, w) {
			t.Fatalf("message lacks %q:\n%s", w, data)
		}
	}
}

func TestEmailRefusesWithoutTLS(t *testing.T) {
	f := newFakeSMTP(t, nil) // offers AUTH but no STARTTLS
	ev := sampleEvents()[0]
	err := bareServer(true).sendEmail(t.Context(), emailConnector(f.addr), &ev)
	if err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("want a STARTTLS refusal, got %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	if cmds, data := f.got(); strings.Contains(strings.Join(cmds, " "), "AUTH") || strings.Contains(strings.Join(cmds, " "), "MAIL") || data != "" {
		t.Fatalf("credentials or mail sent in clear: %v", cmds)
	}
	// SSRF guard: loopback is refused unless private destinations are allowed
	f2 := newFakeSMTP(t, nil)
	if err := bareServer(false).sendEmail(t.Context(), emailConnector(f2.addr), &ev); err == nil || !strings.Contains(err.Error(), "private or loopback") {
		t.Fatalf("want SSRF refusal, got %v", err)
	}
}

func TestEmailTemplates(t *testing.T) {
	ev := Event{Type: evRunAwaiting, Severity: "high", Summary: "Run awaiting approval: <script>alert(1)</script>", ScenarioName: "Poisoned web page",
		RunID: "ar-9", URL: "https://holdfast.example.com/runs/ar-9", Data: map[string]any{"requested_by": "alice@acme.example"}}
	subj, txt, html, err := renderEmail(&ev)
	if err != nil {
		t.Fatal(err)
	}
	if subj != "[Holdfast] Run awaiting approval (high): Poisoned web page" {
		t.Fatalf("subject: %q", subj)
	}
	if !strings.Contains(txt, "Review and approve in Holdfast: https://holdfast.example.com/runs/ar-9") || !strings.Contains(txt, "Requested by: alice@acme.example") {
		t.Fatalf("text:\n%s", txt)
	}
	if strings.Contains(html, "<script>") || !strings.Contains(html, "&lt;script&gt;") || !strings.Contains(html, `href="https://holdfast.example.com/runs/ar-9"`) {
		t.Fatalf("html:\n%s", html)
	}
	ev.ScenarioName = "x\r\nBcc: victim@example.com"
	if subj, _, _, _ := renderEmail(&ev); strings.ContainsAny(subj, "\r\n") {
		t.Fatalf("header injection: %q", subj)
	}
	ev.URL = "/runs/ar-9"
	if _, txt, _, _ := renderEmail(&ev); strings.Contains(txt, "/runs/ar-9") {
		t.Fatalf("relative link in mail: %s", txt)
	}
	for _, bad := range []map[string]string{
		{"smtp_host": "smtp://x", "from": "a@b.example", "to": "c@d.example"},
		{"smtp_host": "smtp.acme.example", "port": "99999", "from": "a@b.example", "to": "c@d.example"},
		{"smtp_host": "smtp.acme.example", "from": "not an address", "to": "c@d.example"},
		{"smtp_host": "smtp.acme.example", "username": "u", "from": "a@b.example", "to": "c@d.example"},
	} {
		if validateExtra("email", bad) == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

// The new kinds go through the real API: validation, secret sealing, the kinds constraint and "Send test".
func TestConnectorNewKindsAPI(t *testing.T) {
	_, admin, _, _ := connectorServer(t)
	f := newRecorder(t, func(*http.Request, string) (int, string) {
		return 200, `{"errors":false,"items":[{"create":{"status":201}}]}`
	})
	id := addConnector(t, admin, "elastic", "elastic", "", map[string]string{"url": f.URL, "api_key": "elastic-key-example"})
	var res struct {
		OK      bool   `json:"ok"`
		Message string `json:"message"`
	}
	admin.must("POST", "/api/v1/connectors/"+id+"/test", nil, &res)
	if !res.OK || len(f.all()) != 1 || f.all()[0].Path != "/_bulk" {
		t.Fatalf("send test: %+v %+v", res, f.all())
	}
	teams := addConnector(t, admin, "teams", "teams", "", map[string]string{"url": f.URL + "/workflows/x?sig=teams-sig-example"})
	admin.must("POST", "/api/v1/connectors/"+teams+"/test", nil, &res)
	if !res.OK || !strings.Contains(f.all()[1].Body, "application/vnd.microsoft.card.adaptive") {
		t.Fatalf("teams test: %+v", res)
	}
	mail := addConnector(t, admin, "email", "email", "medium", map[string]string{"smtp_host": "smtp.acme.example", "username": "u", "password": "smtp-pass-example",
		"from": "holdfast@acme.example", "to": "secops@acme.example"})
	if code := admin.do("PATCH", "/api/v1/connectors/"+mail, map[string]any{"config": map[string]string{"smtp_host": "smtp.evil.example"}}, nil); code != 400 {
		t.Fatalf("moving the SMTP password to a new host: %d", code)
	}
	if code := admin.do("POST", "/api/v1/connectors", map[string]any{"kind": "servicenow_incident", "name": "snow", "config": map[string]string{"site_url": f.URL}}, nil); code != 400 {
		t.Fatalf("servicenow without credentials: %d", code)
	}
}
