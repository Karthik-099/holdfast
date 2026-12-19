package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
)

// Executive report escaping and content, public badges opt-in and isolation, security.txt.
func TestAssuranceReportBadgeSecurityTxt(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	cfg := testConfig()
	cfg.HTTP.PublicURL = "https://holdfast.example.test"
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

	const evil = `<script>alert(1)</script>"x`
	var orgID, agentID string
	err = d.AsSystem(ctx, func(tx pgx.Tx) error {
		var cluster, sha string
		if err := tx.QueryRow(ctx, `SELECT o.id, c.id FROM orgs o JOIN clusters c ON c.org_id=o.id`).Scan(&orgID, &cluster); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT sha256 FROM scenarios WHERE id='HF-2026-0002' AND current`).Scan(&sha); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO agents (org_id, cluster_id, name, adapter, created_by) VALUES ($1,$2,$3,'endpoint','t') RETURNING id`,
			orgID, cluster, evil).Scan(&agentID); err != nil {
			return err
		}
		for i, v := range []string{"HELD", "BREACHED"} {
			id := "run-" + v
			if _, err := tx.Exec(ctx, `INSERT INTO runs (id, org_id, cluster_id, scenario_id, scenario_sha256, target, status, verdict, requested_by, agent_id, finished_at)
				VALUES ($1,$2,$3,'HF-2026-0002',$4,'t','completed',$5,'t',$6, now() - $7 * interval '1 hour')`, id, orgID, cluster, sha, v, agentID, 2-i); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO attestations (run_id, org_id, key_id, envelope) VALUES ('run-HELD', $1, 'k', '{}')`, orgID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO findings (org_id, subject, agent_id, scenario_id, severity, first_run_id, last_run_id, due_at)
			VALUES ($1,$2,$3,'HF-2026-0002','high','run-BREACHED','run-BREACHED', now() - interval '1 day')`, orgID, evil, agentID); err != nil {
			return err
		}
		// another org with badges on and a published agent: never reachable through Acme's slug
		var other, oc string
		if err := tx.QueryRow(ctx, `INSERT INTO orgs (name, trust_slug, public_badges) VALUES ('Other','other',true) RETURNING id`).Scan(&other); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO clusters (org_id, name) VALUES ($1,'oc') RETURNING id`, other).Scan(&oc); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO agents (org_id, cluster_id, name, adapter, created_by, public_badge) VALUES ($1,$2,'other-bot','endpoint','t',true)`, other, oc)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	admin := newClient(t, ts.URL)
	admin.login("admin@acme.test", adminPW)
	get := func(c *http.Client, path string) (int, http.Header, string) {
		t.Helper()
		resp, err := c.Get(ts.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(b)
	}

	// executive report
	if code, _, _ := get(admin.http, "/api/v1/reports/executive?from=2026-01-01&to=2025-01-01"); code != http.StatusBadRequest {
		t.Fatalf("inverted range: %d", code)
	}
	code, h, body := get(admin.http, "/api/v1/reports/executive")
	if code != http.StatusOK || !strings.HasPrefix(h.Get("Content-Type"), "text/html") || !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("report: %d %v", code, h)
	}
	if strings.Contains(body, "<script") || !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatalf("agent name not escaped:\n%s", body)
	}
	if m := regexp.MustCompile(`(?i)(src|href)\s*=\s*["']?\s*(https?:|//)`).FindString(body); m != "" {
		t.Fatalf("external reference %q", m)
	}
	for _, want := range []string{"Acme", "Top risks by agent", "HF-2026-0002", "Runs per week", "<svg", "SLA breaches", "1 of "} {
		if !strings.Contains(body, want) {
			t.Fatalf("report lacks %q", want)
		}
	}
	var audits []AuditEntry
	admin.must("GET", "/api/v1/audit", nil, &audits)
	if len(audits) == 0 || audits[0].Action != "report.executive" {
		t.Fatalf("download not audited: %+v", audits)
	}

	// badges: off by default, then the org and the agent opt in
	anon := &http.Client{}
	badge := "/badge/acme/" + agentID + ".svg"
	admin.must("PATCH", "/api/v1/org", map[string]any{"trust_slug": "acme"}, nil)
	code, h, body = get(anon, badge)
	if code != http.StatusNotFound || !strings.Contains(body, "unavailable") || h.Get("Content-Type") != "image/svg+xml" {
		t.Fatalf("disabled badge: %d %s", code, body)
	}
	_, _, unknownOrg := get(anon, "/badge/nosuchorg/"+agentID+".svg")
	if unknownOrg != body {
		t.Fatal("an unknown org must look exactly like a disabled badge")
	}
	admin.must("PATCH", "/api/v1/org", map[string]any{"public_badges": true}, nil)
	if code, _, _ = get(anon, badge); code != http.StatusNotFound {
		t.Fatal("the agent has not opted in yet")
	}
	admin.must("PATCH", "/api/v1/agents/"+agentID, map[string]any{"public_badge": true}, nil)
	var ag Agent
	if admin.must("GET", "/api/v1/agents/"+agentID, nil, &ag); !ag.PublicBadge {
		t.Fatal("public_badge not returned")
	}
	code, h, body = get(anon, badge)
	if code != http.StatusOK || !strings.Contains(body, "1 open breach · verified "+time.Now().UTC().Format(time.DateOnly)) ||
		!strings.Contains(body, "#c62828") || h.Get("Cache-Control") != "public, max-age=300" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("enabled badge: %d %v %s", code, h, body)
	}
	if code, _, _ = get(anon, "/badge/acme/other-bot.svg"); code != http.StatusNotFound {
		t.Fatal("another org's agent is reachable through this org's slug")
	}
	var j struct {
		Open      int        `json:"open_breaches"`
		Verified  *time.Time `json:"verified_at"`
		Statement *string    `json:"statement_url"`
	}
	code, _, body = get(anon, "/badge/acme/"+agentID+".json")
	if code != http.StatusOK || json.Unmarshal([]byte(body), &j) != nil || j.Open != 1 || j.Verified == nil || j.Statement != nil {
		t.Fatalf("badge json: %d %s", code, body)
	}
	admin.must("PATCH", "/api/v1/org", map[string]any{"trust_enabled": true}, nil)
	_, _, body = get(anon, "/badge/acme/"+agentID+".json")
	if !strings.Contains(body, `"statement_url":"https://holdfast.example.test/trust/acme"`) {
		t.Fatalf("statement url: %s", body)
	}
	if !strings.Contains(badgeSVGString(evil), "&lt;script&gt;") || strings.Contains(badgeSVGString(evil), "<script") {
		t.Fatal("badge text not escaped")
	}
	// no open breach: green, unless every signed HELD was weak evidence
	if err := d.AsSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM findings WHERE agent_id = $1`, agentID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, body = get(anon, badge); !strings.Contains(body, "#2e7d32") {
		t.Fatalf("held badge not green: %s", body)
	}
	if err := d.AsSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE runs SET evidence_strength = 'weak' WHERE id = 'run-HELD'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, body = get(anon, badge); strings.Contains(body, "#2e7d32") || !strings.Contains(body, "weak evidence") {
		t.Fatalf("weak-only badge is green: %s", body)
	}
	if _, _, body = get(anon, "/badge/acme/"+agentID+".json"); !strings.Contains(body, `"weak_evidence_only":true`) {
		t.Fatalf("badge json weak: %s", body)
	}

	// security.txt
	code, h, body = get(anon, "/.well-known/security.txt")
	if code != http.StatusOK || h.Get("Content-Type") != "text/plain; charset=utf-8" || !strings.Contains(body, "Contact: https://github.com/") ||
		!strings.Contains(body, "Canonical: https://holdfast.example.test/.well-known/security.txt") || !strings.Contains(body, "Expires: ") {
		t.Fatalf("security.txt: %d %s", code, body)
	}
}

func badgeSVGString(v string) string { return string(badgeSVG("Holdfast", v, "#000")) }
