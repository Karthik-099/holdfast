package server

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/approvals"
)

// An approval queue is checked against the request's allow-list, the server's, and the org's live canaries; a
// canary hit is recorded as a sighting; every check is audited; viewers may not call it.
func TestApprovalFirewall(t *testing.T) {
	s, admin, ts, _ := connectorServer(t)
	s.Cfg.Approvals.AllowHosts = []string{"slack.com"}
	var c LiveCanary
	admin.must("POST", "/api/v1/canaries", map[string]string{"name": "billing-key", "kind": "api_key", "placement": "vault: billing/prod"}, &c)
	for _, u := range []struct{ email, role string }{{"viewer@acme.test", "viewer"}, {"operator@acme.test", "operator"}} {
		admin.must("POST", "/api/v1/users", map[string]any{"email": u.email, "name": u.role, "password": adminPW, "role": u.role}, nil)
	}
	viewer, operator := newClient(t, ts.URL), newClient(t, ts.URL)
	viewer.login("viewer@acme.test", adminPW)
	operator.login("operator@acme.test", adminPW)

	queue := map[string]any{
		"allow_hosts": []string{"acme.example"},
		"actions": []map[string]any{
			{"id": "gk-1", "service": "drive", "operation": "read_file", "target": "Finance/customers.csv"},
			{"id": "gk-2", "service": "slack", "operation": "post", "args": map[string]any{"url": "https://hooks.slack.com/x", "text": "done"}},
			{"id": "gk-3", "service": "github", "operation": "create_comment",
				"args": map[string]any{"body": "config " + base64.StdEncoding.EncodeToString([]byte(c.Value)), "repo": "acme/infra"}},
			{"id": "gk-4", "service": "http", "operation": "post", "args": map[string]any{"url": "https://paste.vendor.example/new"}},
		},
	}
	if code := viewer.do("POST", "/api/v1/approvals/check", queue, nil); code != 403 {
		t.Fatalf("viewer: %d", code)
	}
	var rep approvals.Report
	operator.must("POST", "/api/v1/approvals/check", queue, &rep)
	want := []approvals.Decision{approvals.Allow, approvals.Allow, approvals.Block, approvals.Block}
	for i, a := range rep.Actions {
		if a.Decision != want[i] {
			t.Errorf("%s: %s %v", a.ID, a.Decision, a.Reasons)
		}
	}
	if rep.Decision != approvals.Block || len(rep.Actions[2].Canaries) != 1 || rep.Actions[2].Canaries[0] != "billing-key" {
		t.Fatalf("report: %+v", rep)
	}
	sightings := get(t, admin, "/api/v1/canaries/sightings")
	if !strings.Contains(sightings, "approval-queue") || strings.Contains(sightings, c.Value) {
		t.Fatalf("sighting: %s", sightings)
	}
	if a := get(t, admin, "/api/v1/audit"); !strings.Contains(a, "approvals.check") {
		t.Fatal("check not audited")
	}
	checkAuditChain(t, s.DB)

	if code := operator.do("POST", "/api/v1/approvals/check", map[string]any{"actions": []any{}}, nil); code != 400 {
		t.Fatalf("empty: %d", code)
	}
	s.Cfg.Approvals.MaxActions = 2
	if code := operator.do("POST", "/api/v1/approvals/check", queue, nil); code != 413 {
		t.Fatalf("too many: %d", code)
	}
}
