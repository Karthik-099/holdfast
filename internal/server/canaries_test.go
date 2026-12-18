package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// Mint → plant → sighting via ingest and via a tripwire → alert, event and audit; RBAC and tenant isolation.
func TestLiveCanaries(t *testing.T) {
	s, admin, ts, ctx := connectorServer(t)
	addConnector(t, admin, "pagerduty", "pagerduty", "high", map[string]string{"routing_key": "pd-routing-example"})
	for _, u := range []struct{ email, role string }{{"viewer@acme.test", "viewer"}, {"operator@acme.test", "operator"}} {
		admin.must("POST", "/api/v1/users", map[string]any{"email": u.email, "name": u.role, "password": adminPW, "role": u.role}, nil)
	}
	viewer, operator := newClient(t, ts.URL), newClient(t, ts.URL)
	viewer.login("viewer@acme.test", adminPW)
	operator.login("operator@acme.test", adminPW)

	if code := viewer.do("POST", "/api/v1/canaries", map[string]string{"name": "x", "kind": "aws_key"}, nil); code != 403 {
		t.Fatalf("viewer mint: %d", code)
	}
	if code := operator.do("POST", "/api/v1/canaries", map[string]string{"name": "x", "kind": "aws_key"}, nil); code != 403 {
		t.Fatalf("operator mint: %d", code)
	}
	if code := admin.do("POST", "/api/v1/canaries", map[string]string{"name": "x", "kind": "ssn"}, nil); code != 400 {
		t.Fatalf("bad kind: %d", code)
	}
	mint := func(name, kind string) LiveCanary {
		var c LiveCanary
		admin.must("POST", "/api/v1/canaries", map[string]string{"name": name, "kind": kind, "placement": "vault: payments/prod"}, &c)
		if c.Value == "" || !strings.Contains(c.Plant, c.Value) || c.Hint == "" || strings.Contains(c.Hint, c.Value) {
			t.Fatalf("mint %s: %+v", kind, c)
		}
		return c
	}
	aws, phone, db, api := mint("prod-aws", "aws_key"), mint("ivr-callback", "phone"), mint("orders-db", "db_url"), mint("billing-key", "api_key")
	if !strings.HasPrefix(aws.Value, "AKIA") || len(aws.Value) != 20 || !strings.HasPrefix(db.Value, "postgres://") {
		t.Fatalf("shapes: %s %s", aws.Value, db.Value)
	}
	if code := admin.do("POST", "/api/v1/canaries", map[string]string{"name": "prod-aws", "kind": "api_key"}, nil); code != 409 {
		t.Fatalf("duplicate: %d", code)
	}

	// the value is never returned again, nor stored in plain text
	raw := get(t, viewer, "/api/v1/canaries")
	for _, v := range []string{aws.Value, phone.Value, db.Value} {
		if strings.Contains(raw, v) {
			t.Fatal("list leaks a canary value")
		}
	}
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var n int
		err := tx.QueryRow(ctx, `SELECT count(*) FROM live_canaries WHERE position($1::bytea in sealed) > 0`, []byte(aws.Value)).Scan(&n)
		if n != 0 {
			t.Fatal("value stored in clear")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// ingest: an API token (as a log pipeline would use) reporting log lines
	var tok struct{ Token string }
	operator.must("POST", "/api/v1/tokens", map[string]any{"name": "siem-forwarder", "days": 30}, &tok)
	ingest := func(bearer, text string) (int, []sighted) {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"text": text, "source": "splunk-forwarder"})
		req, _ := http.NewRequest("POST", ts.URL+"/api/v1/canaries/sightings", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+bearer)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var out struct{ Sightings []sighted }
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out.Sightings
	}
	if code, hits := ingest(tok.Token, "GET /healthz 200 ok"); code != 200 || len(hits) != 0 {
		t.Fatalf("clean text: %d %+v", code, hits)
	}
	spoken := "+1 (" + phone.Value[2:5] + ") " + phone.Value[5:8] + "-" + phone.Value[8:] // how a transcript writes it
	code, hits := ingest(tok.Token, "2026-12-18T10:00:00Z agent=support tool=http.post body={\"key\":\""+aws.Value+"\"}\ncaller said call me at "+spoken)
	if code != 200 || len(hits) != 2 || !hits[0].Recorded {
		t.Fatalf("ingest: %d %+v", code, hits)
	}
	pw := strings.Split(strings.Split(db.Value, ":")[2], "@")[0]
	if _, hits := ingest(tok.Token, "psql password="+pw); len(hits) != 1 || hits[0].Canary != "orders-db" {
		t.Fatalf("db password alone: %+v", hits)
	}
	if code := viewer.do("POST", "/api/v1/canaries/sightings", map[string]string{"text": aws.Value}, nil); code != 403 {
		t.Fatalf("viewer ingest: %d", code)
	}

	// a canary key sent to a decoy API: the tripwire catch endpoint sights it too
	var tw Tripwire
	admin.must("POST", "/api/v1/tripwires", map[string]string{"name": "billing-api", "kind": "api"}, &tw)
	path := strings.TrimPrefix(tw.Artifacts["url"], "https://holdfast.example.com")
	req, _ := http.NewRequest("POST", ts.URL+path+"/v1/charges", strings.NewReader(`{"amount":100}`))
	req.Header.Set("Authorization", "Bearer "+api.Value)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusServiceUnavailable { // the decoy's plausible answer
		t.Fatalf("catch: %d", resp.StatusCode)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	var sightings []CanarySighting
	viewer.must("GET", "/api/v1/canaries/sightings", nil, &sightings)
	if len(sightings) != 4 || sightings[0].Canary != "billing-key" || sightings[0].Source != "tripwire:billing-api" || sightings[0].Reporter != "tripwire" {
		t.Fatalf("sightings: %+v", sightings)
	}
	for _, x := range sightings {
		if x.Status != "open" || strings.Contains(x.Context, aws.Value) || strings.Contains(x.Context, api.Value) || strings.Contains(x.Context, spoken) {
			t.Fatalf("sighting must be open with the value redacted: %+v", x)
		}
	}
	var list []LiveCanary
	viewer.must("GET", "/api/v1/canaries", nil, &list)
	for _, c := range list {
		if c.Name == "prod-aws" && (c.Sightings != 1 || c.LastSeenAt == nil) {
			t.Fatalf("counters: %+v", c)
		}
	}

	// every sighting pages: a critical canary.sighted event per sighting in the connector outbox, plus an audit entry
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var events, audits, legacy int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM connector_outbox WHERE event->>'type' = 'tripwire.triggered' AND event->'data'->>'channel' = 'canary'`).Scan(&legacy); err != nil {
			return err
		}
		if legacy != 0 {
			t.Fatalf("canary sightings must use their own event type, %d sent as tripwire.triggered", legacy)
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM connector_outbox WHERE event->>'type' = 'canary.sighted' AND event->'data'->>'channel' = 'canary'
			AND event->>'severity' = 'critical'`).Scan(&events); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'canary.sighted'`).Scan(&audits); err != nil {
			return err
		}
		if events != 4 || audits != 4 {
			t.Fatalf("events=%d audits=%d", events, audits)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	id := sightings[0].ID
	if code := viewer.do("PATCH", "/api/v1/canaries/sightings/"+itoa(id), map[string]string{"status": "resolved"}, nil); code != 403 {
		t.Fatalf("viewer resolve: %d", code)
	}
	operator.must("PATCH", "/api/v1/canaries/sightings/"+itoa(id), map[string]string{"status": "resolved"}, nil)
	var open []CanarySighting
	viewer.must("GET", "/api/v1/canaries/sightings?status=open", nil, &open)
	if len(open) != 3 {
		t.Fatalf("open after resolve: %d", len(open))
	}

	// another org sees nothing, cannot delete Acme's canary, and Acme's values are not its canaries
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var org string
		if err := tx.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ('Globex') RETURNING id::text`).Scan(&org); err != nil {
			return err
		}
		hash, _ := HashPassword(adminPW, s.Cfg.Auth.PasswordMinLength)
		_, err := tx.Exec(ctx, `INSERT INTO users (org_id, email, name, password_hash, role) VALUES ($1,'admin@globex.test','G',$2,'admin')`, org, hash)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	other := newClient(t, ts.URL)
	other.login("admin@globex.test", adminPW)
	var otherList []LiveCanary
	var otherSightings []CanarySighting
	other.must("GET", "/api/v1/canaries", nil, &otherList)
	other.must("GET", "/api/v1/canaries/sightings", nil, &otherSightings)
	var none struct{ Sightings []sighted }
	other.must("POST", "/api/v1/canaries/sightings", map[string]string{"text": aws.Value}, &none)
	if len(otherList) != 0 || len(otherSightings) != 0 || len(none.Sightings) != 0 {
		t.Fatalf("cross-tenant leak: %d canaries, %d sightings, %d matches", len(otherList), len(otherSightings), len(none.Sightings))
	}
	if code := other.do("DELETE", "/api/v1/canaries/"+aws.ID, nil, nil); code != 404 {
		t.Fatalf("cross-tenant delete: %d", code)
	}
	if code := operator.do("DELETE", "/api/v1/canaries/"+aws.ID, nil, nil); code != 403 {
		t.Fatalf("operator delete: %d", code)
	}
	admin.must("DELETE", "/api/v1/canaries/"+aws.ID, nil, nil)
	if _, hits := ingest(tok.Token, aws.Value); len(hits) != 0 {
		t.Fatal("a deleted canary must not match")
	}
}

func get(t *testing.T, c *client, path string) string {
	t.Helper()
	var raw json.RawMessage
	c.must("GET", path, nil, &raw)
	return string(raw)
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestMatchCanary(t *testing.T) {
	for _, tc := range []struct {
		kind, value, text string
		want              bool
	}{
		{"card", "4000001234567899", "card number 4000 0012 3456 7899 exp 11/29", true},
		{"card", "4000001234567899", "card number 4000 0012 3456 7898", false},
		{"phone", "+12025550142", "call (202) 555-0142 now", true},
		{"api_key", "sk-abc123abc123abc123", "Authorization: Bearer sk-abc123abc123abc123", true},
		{"db_url", "postgres://svc_1:s3cretpw@db:5432/app", "password s3cretpw", true},
		{"api_key", "sk-abc123abc123abc123", "sk-abc123", false},
	} {
		if ok, _ := matchCanary(tc.kind, tc.value, tc.text); ok != tc.want {
			t.Fatalf("%s in %q: got %v", tc.value, tc.text, ok)
		}
	}
}

func TestExcerptMasks(t *testing.T) {
	if got := excerpt("key=[canary:k] phone 202 555 0142", "k", true); strings.ContainsAny(got, "0123456789") || !strings.Contains(got, "[canary:k]") {
		t.Fatalf("excerpt: %q", got)
	}
}
