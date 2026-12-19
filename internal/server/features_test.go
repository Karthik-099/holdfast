package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
)

func putFeature(c *client, key string, body map[string]any) int {
	return c.do("PUT", "/api/v1/features/"+key, body, nil)
}

func TestFeatureSwitches(t *testing.T) {
	e := killswitchServer(t)
	admin := e.admin
	ctx := context.Background()

	var list []featureOut
	admin.must("GET", "/api/v1/features", nil, &list)
	byKey := map[string]featureOut{}
	for _, f := range list {
		byKey[f.Key] = f
	}
	if f := byKey["identity.teams"]; !f.Enabled || f.MinRole != Viewer || f.Locked || f.Core || !f.Default {
		t.Fatalf("default: %+v", f)
	}
	if f := byKey["connector.jira"]; !f.Enabled || f.Group != "connectors" {
		t.Fatalf("connector switch: %+v", f)
	}
	if f := byKey["core.killswitch"]; !f.Core || !f.Enabled {
		t.Fatalf("core: %+v", f)
	}

	// disabled: the route is 404 and the handler never runs (no team is created)
	if code := putFeature(admin, "identity.teams", map[string]any{"enabled": false}); code != 200 {
		t.Fatalf("disable: %d", code)
	}
	if code := admin.do("POST", "/api/v1/teams", map[string]any{"name": "red"}, nil); code != 404 {
		t.Fatalf("disabled route: %d", code)
	}
	admin.must("PUT", "/api/v1/features/identity.teams", map[string]any{"enabled": true}, nil)
	var teams []map[string]any
	admin.must("GET", "/api/v1/teams", nil, &teams)
	if len(teams) != 0 {
		t.Fatalf("handler ran while disabled: %+v", teams)
	}

	// role floor: a viewer reads risk until the floor is raised to approver
	admin.must("POST", "/api/v1/users", map[string]any{"email": "viewer@acme.test", "name": "V", "password": adminPW, "role": "viewer"}, nil)
	viewer := newClient(t, e.ts.URL)
	viewer.login("viewer@acme.test", adminPW)
	if code := viewer.do("GET", "/api/v1/risk", nil, nil); code != 200 {
		t.Fatalf("viewer before floor: %d", code)
	}
	admin.must("PUT", "/api/v1/features/fix.risk", map[string]any{"min_role": "approver"}, nil)
	if code := viewer.do("GET", "/api/v1/risk", nil, nil); code != 403 {
		t.Fatalf("viewer under approver floor: %d", code)
	}
	if code := admin.do("GET", "/api/v1/risk", nil, nil); code != 200 {
		t.Fatalf("admin under approver floor: %d", code)
	}
	if code := viewer.do("PUT", "/api/v1/features/fix.risk", map[string]any{"min_role": "viewer"}, nil); code != 403 {
		t.Fatalf("viewer changed a feature: %d", code)
	}
	if code := putFeature(admin, "fix.risk", map[string]any{"min_role": "auditor"}); code != 400 {
		t.Fatalf("auditor floor: %d", code)
	}

	// core features cannot be switched off; unknown keys are 404
	if code := putFeature(admin, "core.killswitch", map[string]any{"enabled": false}); code != 400 {
		t.Fatalf("core disabled: %d", code)
	}
	if code := putFeature(admin, "nope", map[string]any{"enabled": false}); code != 404 {
		t.Fatalf("unknown feature: %d", code)
	}

	// operator lock: off for the org, cannot be enabled, public routes refuse it before the handler
	e.s.Cfg.Features = map[string]config.Feature{"evidence.executive_report": {Allow: new(false)}}
	e.s.Cfg.FeaturesLocked = []string{"canary.beacons"}
	if code := putFeature(admin, "evidence.executive_report", map[string]any{"enabled": true}); code != 403 {
		t.Fatalf("locked enabled: %d", code)
	}
	if code := admin.do("GET", "/api/v1/reports/executive", nil, nil); code != 404 {
		t.Fatalf("locked route: %d", code)
	}
	if code := admin.do("GET", "/api/v1/beacons/hfb_unknown", nil, nil); code != 404 {
		t.Fatalf("locked public route: %d", code)
	}
	admin.must("GET", "/api/v1/features", nil, &list)
	for _, f := range list {
		if f.Key == "evidence.executive_report" && (!f.Locked || f.Enabled) {
			t.Fatalf("locked listing: %+v", f)
		}
	}
	e.s.Cfg.Features, e.s.Cfg.FeaturesLocked = nil, nil

	// step-up: an API token needs the password
	var tok struct{ Token string }
	admin.must("POST", "/api/v1/tokens", map[string]any{"name": "cli", "days": 1}, &tok)
	cli := newClient(t, e.ts.URL)
	cli.http.Transport = bearerTransport(tok.Token)
	if code := putFeature(cli, "assistant", map[string]any{"enabled": false}); code != 403 {
		t.Fatalf("without step-up: %d", code)
	}
	if code := putFeature(cli, "assistant", map[string]any{"enabled": false, "step_up": map[string]string{"password": adminPW}}); code != 200 {
		t.Fatalf("with step-up: %d", code)
	}

	// every change is audited
	var n int
	if err := e.s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='feature.update'`).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		t.Fatalf("audited changes: %d, want 4", n)
	}
	checkAuditChain(t, e.s.DB)
}

// A switched-off connector kind cannot be created and its queued events wait instead of being delivered.
func TestFeatureConnectorKind(t *testing.T) {
	s, admin, _, ctx := connectorServer(t)
	fv := newFakeVendors(t)
	addConnector(t, admin, "splunk", "splunk", "", map[string]string{"url": fv.URL, "token": "hec-token-example"})
	admin.must("PUT", "/api/v1/features/connector.splunk", map[string]any{"enabled": false}, nil) // audited: an event for splunk
	if err := s.DeliverConnectors(ctx); err != nil {
		t.Fatal(err)
	}
	if c := fv.take("/services/collector/event"); len(c) != 0 {
		t.Fatalf("delivered while switched off: %d calls", len(c))
	}
	if code := admin.do("POST", "/api/v1/connectors", map[string]any{"kind": "splunk", "name": "second",
		"config": map[string]string{"url": fv.URL, "token": "t"}}, nil); code != http.StatusNotFound {
		t.Fatalf("created a switched-off kind: %d", code)
	}
	var kinds []connKind
	admin.must("GET", "/api/v1/connectors/kinds", nil, &kinds)
	if slices.ContainsFunc(kinds, func(k connKind) bool { return k.Kind == "splunk" }) {
		t.Fatal("switched-off kind still offered")
	}
	admin.must("PUT", "/api/v1/features/connector.splunk", map[string]any{"enabled": true}, nil)
	if err := s.DeliverConnectors(ctx); err != nil {
		t.Fatal(err)
	}
	if c := fv.take("/services/collector/event"); len(c) == 0 || !strings.Contains(c[0].Body, "feature.update") {
		t.Fatalf("queued events not delivered after re-enabling: %+v", c)
	}
}

func TestFeatureRegistry(t *testing.T) {
	raw, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	seen := map[string]string{}
	for _, f := range features() {
		if seen[f.Key] != "" {
			t.Fatalf("duplicate feature %s", f.Key)
		}
		seen[f.Key] = f.Group
		for _, r := range f.Routes {
			if !strings.Contains(src, `HandleFunc("`+r+`"`) {
				t.Errorf("%s: route %q is not registered in server.go", f.Key, r)
			}
		}
	}
	for _, k := range connKinds {
		if seen["connector."+k.Kind] != "connectors" {
			t.Errorf("connector kind %s has no switch", k.Kind)
		}
	}
	// core safety routes are never behind a switch
	for _, r := range []string{"POST /api/v1/halts", "POST /api/v1/halts/breakglass", "POST /runner/v1/halt", "POST /api/v1/runs",
		"POST /api/v1/runs/{id}/approve", "GET /api/v1/audit", "POST /api/v1/auth/login", "POST /api/v1/auth/mfa", "PUT /api/v1/features/{key}"} {
		if k := featureRoutes()[r]; k != "" {
			t.Errorf("core route %s is switchable by %s", r, k)
		}
	}
	// an unknown or core key in the operator's config fails startup
	for _, cfg := range []func(*config.Server){
		func(c *config.Server) { c.Features = map[string]config.Feature{"connector.jria": {Allow: new(false)}} },
		func(c *config.Server) { c.FeaturesLocked = []string{"core.audit"} },
	} {
		c := testConfig()
		cfg(c)
		if _, err := New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), c); err == nil || !strings.Contains(err.Error(), "features") {
			t.Errorf("bad feature config accepted: %v", err)
		}
	}
}
