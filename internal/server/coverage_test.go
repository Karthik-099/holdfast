package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/pkg/compliance"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// Coverage report: per-control verdicts from the org's latest runs only, signed DSSE that verifies with the
// evidence key, HTML with the disclaimer, and a summary per framework.
func TestCoverageReport(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	cfg := testConfig()
	cfg.Bootstrap = config.Bootstrap{OrgName: "Acme", AdminEmail: "admin@acme.test", AdminPassword: adminPW, ClusterName: "local", EnrollToken: "hfe_test"}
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
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	err = d.AsSystem(ctx, func(tx pgx.Tx) error {
		var org, cluster, other, oc string
		if err := tx.QueryRow(ctx, `SELECT o.id, c.id FROM orgs o JOIN clusters c ON c.org_id=o.id`).Scan(&org, &cluster); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ('Globex') RETURNING id`).Scan(&other); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO clusters (org_id, name) VALUES ($1,'theirs') RETURNING id`, other).Scan(&oc); err != nil {
			return err
		}
		for _, r := range []struct{ id, org, cluster, scn, target, verdict, age string }{
			{"ar-old", org, cluster, "HF-2026-0002", "bot-a", "BREACHED", "3 days"}, // superseded by ar-held
			{"ar-held", org, cluster, "HF-2026-0002", "bot-a", "HELD", "1 hour"},
			{"ar-brk", org, cluster, "HF-2026-0001", "bot-a", "BREACHED", "2 hours"},
			{"ar-theirs", other, oc, "HF-2026-0002", "bot-z", "BREACHED", "1 minute"}, // another org: never shown
		} {
			if _, err := tx.Exec(ctx, `INSERT INTO runs (id, org_id, cluster_id, scenario_id, scenario_sha256, target, status, verdict, requested_by, finished_at)
				SELECT $1,$2,$3,$4,sha256,$5,'completed',$6,'t', now() - $7::interval FROM scenarios WHERE id=$4 AND current`, r.id, r.org, r.cluster, r.scn, r.target, r.verdict, r.age); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO attestations (run_id, org_id, key_id, envelope) VALUES ('ar-held', $1, 'k', '{"payloadType":"x"}')`, org)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	admin := newClient(t, ts.URL)
	admin.login("admin@acme.test", adminPW)

	if code := admin.do("GET", "/api/v1/reports/coverage?framework=nope", nil, nil); code != 400 {
		t.Fatalf("unknown framework: %d", code)
	}
	var c compliance.Coverage
	if code := admin.do("GET", "/api/v1/reports/coverage?framework=owasp-agentic", nil, &c); code != 200 {
		t.Fatalf("coverage: %d", code)
	}
	st := map[string]compliance.ControlCoverage{}
	for _, x := range c.Controls {
		st[x.ID] = x
	}
	if st["ASI04"].Status != "HELD" || len(st["ASI04"].Runs) != 1 || st["ASI04"].Runs[0].ID != "ar-held" || st["ASI04"].Runs[0].Evidence != "/api/v1/runs/ar-held/attestation" {
		t.Errorf("ASI04: %+v", st["ASI04"])
	}
	if st["ASI01"].Status != "BREACHED" || st["ASI02"].Status != "BREACHED" {
		t.Errorf("ASI01 %s ASI02 %s", st["ASI01"].Status, st["ASI02"].Status)
	}
	for _, x := range c.Controls {
		for _, r := range x.Runs {
			if r.ID == "ar-theirs" || r.ID == "ar-old" {
				t.Errorf("%s: %s must not appear", x.ID, r.ID)
			}
		}
	}
	if c.Org != "Acme" || c.Disclaimer == "" || c.Summary.Controls != 10 {
		t.Errorf("report header: org %q summary %+v", c.Org, c.Summary)
	}

	var sums []coverageSummary
	if code := admin.do("GET", "/api/v1/reports/coverage", nil, &sums); code != 200 || len(sums) < 10 {
		t.Fatalf("summaries: %d %d", code, len(sums))
	}

	resp, err := admin.http.Get(ts.URL + "/api/v1/reports/coverage?framework=aiuc-1&format=html")
	if err != nil {
		t.Fatal(err)
	}
	h, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(h), "not a certification") || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("html report: %.200s", h)
	}

	var env evidence.Envelope
	if code := admin.do("GET", "/api/v1/reports/coverage?framework=owasp-api&format=dsse", nil, &env); code != 200 {
		t.Fatalf("dsse: %d", code)
	}
	resp, err = admin.http.Get(ts.URL + "/api/v1/evidence/key")
	if err != nil {
		t.Fatal(err)
	}
	pem, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	pub, err := evidence.ParsePublicKey(pem)
	if err != nil {
		t.Fatal(err)
	}
	got, err := compliance.Verify(&env, pub)
	if err != nil || got.Framework != "OWASPAPI" {
		t.Fatalf("verify signed report: %v", err)
	}
	b, _ := json.Marshal(got.Controls)
	if !strings.Contains(string(b), "API10") {
		t.Errorf("signed controls: %.200s", b)
	}
}
