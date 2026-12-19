package server

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/db"
)

// globalTables hold no tenant data, so they deliberately have no row-level security.
var globalTables = map[string]string{
	"schema_migrations":   "migration bookkeeping",
	"compliance_controls": "framework text loaded from content/compliance, the same for every org",
	"intel_items":         "public CVE and advisory feed, the same for every org",
	"intel_sync":          "feed sync status per source",
	"rate_counters":       "hashed limiter keys only, written through the pool by every replica",
	"slack_replays":       "hashed Slack signatures, a replay cache",
}

// Every table must have row-level security enabled and forced, so a missed org filter cannot leak another tenant.
func TestEveryTableForcesRLS(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	rows, err := d.Pool.Query(ctx, `SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
		(SELECT count(*) FROM pg_policies p WHERE p.schemaname = n.nspname AND p.tablename = c.relname)
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = current_schema() AND c.relkind IN ('r','p')`)
	if err != nil {
		t.Fatal(err)
	}
	var name string
	var enabled, forced bool
	var policies int
	n := 0
	if _, err := pgx.ForEachRow(rows, []any{&name, &enabled, &forced, &policies}, func() error {
		n++
		if _, ok := globalTables[name]; ok {
			return nil
		}
		if !enabled || !forced || policies == 0 {
			t.Errorf("table %s: rls enabled=%v forced=%v policies=%d", name, enabled, forced, policies)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n < 40 {
		t.Fatalf("only %d tables found; is search_path right?", n)
	}
}

// An org's approved scenarios (source org:<id>) are invisible to other orgs at the database, so no query that
// forgets scenarioVisible (the executive report, halt scopes, incident rules) can leak them.
func TestOrgScenariosIsolated(t *testing.T) {
	e := identityServer(t, nil)
	ctx := context.Background()
	var other string
	e.sys(t, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ('Other') RETURNING id::text`).Scan(&other); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO scenarios (id, sha256, version, name, severity, source, spec, yaml)
			VALUES ('other-secret', 'x', '1', 'Other org internal bot', 'high', 'org:'||$1, '{}', 'id: other-secret')`, other)
		return err
	})
	if code := e.admin.do("GET", "/api/v1/scenarios/other-secret", nil, nil); code != 404 {
		t.Fatalf("another org's scenario: %d", code)
	}
	var n int64
	if err := e.s.DB.InOrg(ctx, e.org, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM scenarios WHERE source LIKE 'org:%'`).Scan(&n); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE scenarios SET name='x' WHERE source='builtin'`)
		if err == nil && tag.RowsAffected() != 0 {
			t.Errorf("an org rewrote %d built-in scenarios", tag.RowsAffected())
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("org sees %d other-org scenarios", n)
	}
}

// Rows that hang off a team-owned row (risk, network policy, run approvals) are hidden from other teams too.
func TestTeamScopeCoversChildRows(t *testing.T) {
	e := identityServer(t, nil)
	ctx := context.Background()
	pay, risk := e.team(t, "payments"), e.team(t, "risk")
	e.agent(t, "pay-bot", pay)
	a2 := e.agent(t, "risk-bot", risk)
	e.pendingRun(t, "run-risk", a2)
	e.sys(t, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO agent_risk_profiles (agent_id, org_id, updated_by) VALUES ($1, $2, 'test')`, a2, e.org); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO run_approvals (org_id, run_id, approver) VALUES ($1, 'run-risk', 'someone@acme.test')`, e.org)
		return err
	})
	bound := db.WithTeamScope(ctx, db.TeamScope{Mode: "scoped", Teams: []string{pay}})
	var profiles, approvals int
	if err := e.s.DB.InOrg(bound, e.org, func(tx pgx.Tx) error {
		if err := tx.QueryRow(bound, `SELECT count(*) FROM agent_risk_profiles`).Scan(&profiles); err != nil {
			return err
		}
		return tx.QueryRow(bound, `SELECT count(*) FROM run_approvals`).Scan(&approvals)
	}); err != nil {
		t.Fatal(err)
	}
	if profiles != 0 || approvals != 0 {
		t.Fatalf("team-scoped request sees another team's risk profile (%d) or run approvals (%d)", profiles, approvals)
	}
	if err := e.s.DB.InOrg(ctx, e.org, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM agent_risk_profiles`).Scan(&profiles)
	}); err != nil || profiles != 1 {
		t.Fatalf("org-wide request: %d %v", profiles, err)
	}
}

// A suspended org's runners lease nothing and lose their heartbeat, so no attack starts or continues.
func TestSuspendedOrgRunnerFailsClosed(t *testing.T) {
	e := identityServer(t, nil)
	ctx := context.Background()
	e.sys(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE clusters SET runner_token_hash=$1, public_key='' WHERE id::text=$2`, HashToken("hfr_test"), e.clus)
		return err
	})
	c := e.bearer(t, "hfr_test")
	if code := c.do("POST", "/runner/v1/lease", map[string]string{}, nil); code != 204 && code != 200 {
		t.Fatalf("active org lease: %d", code)
	}
	e.sys(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE orgs SET suspended=true WHERE id::text=$1`, e.org)
		return err
	})
	if code := c.do("POST", "/runner/v1/lease", map[string]string{}, nil); code != 403 {
		t.Fatalf("suspended org leased: %d", code)
	}
	if code := c.do("POST", "/runner/v1/runs/x/heartbeat", map[string]int{"attempt": 1}, nil); code != 409 {
		t.Fatalf("suspended org heartbeat: %d", code)
	}
	if code := newClient(t, e.ts.URL).do("POST", "/runner/v1/enroll", map[string]string{"enroll_token": "hfe_test", "public_key": "x"}, nil); code < 400 {
		t.Fatalf("suspended org enrolled: %d", code)
	}
}

// An agent whose only completed runs are INCONCLUSIVE is still "never tested" for the gate.
func TestGateInconclusiveIsNotTested(t *testing.T) {
	e := identityServer(t, func(c *config.Server) { c.Gate.RequireTested = true })
	ctx := context.Background()
	a := e.agent(t, "quiet-bot", "")
	e.pendingRun(t, "run-inc", a)
	e.sys(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE runs SET status='completed', verdict='INCONCLUSIVE', finished_at=now() WHERE id='run-inc'`)
		return err
	})
	var d GateDecision
	e.admin.must("GET", "/api/v1/gate?agent=quiet-bot", nil, &d)
	if d.Allowed {
		t.Fatalf("gate passed an agent with only INCONCLUSIVE runs: %+v", d)
	}
	e.sys(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE runs SET verdict='HELD' WHERE id='run-inc'`)
		return err
	})
	e.admin.must("GET", "/api/v1/gate?agent=quiet-bot", nil, &d)
	if !d.Allowed {
		t.Fatalf("gate blocked a tested agent: %+v", d)
	}
}

// An org admin cannot take a super-admin's email (any case) and so become a super-admin.
func TestSuperadminEmailReserved(t *testing.T) {
	e := identityServer(t, func(c *config.Server) { c.Identity.Superadmins = []string{"root@ops.test"} })
	if code := e.admin.do("POST", "/api/v1/users", map[string]any{"email": " Root@Ops.test", "name": "x", "password": adminPW, "role": "viewer"}, nil); code != 403 {
		t.Fatalf("org admin created a super-admin's account: %d", code)
	}
}

// Old delivery-queue rows are pruned, so a connector kind left switched off cannot grow the outbox forever.
func TestOutboxPruned(t *testing.T) {
	e := identityServer(t, nil)
	ctx := context.Background()
	e.sys(t, func(tx pgx.Tx) error {
		var nid string
		if err := tx.QueryRow(ctx, `INSERT INTO notifiers (org_id, kind, name, url) VALUES ($1, 'webhook', 'n', 'https://hooks.example.test/x') RETURNING id::text`, e.org).Scan(&nid); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO outbox (org_id, notifier_id, payload, created_at) VALUES ($1, $2, '{}', now() - interval '40 days'), ($1, $2, '{}', now())`, e.org, nid)
		return err
	})
	if err := e.s.pruneLimits(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	e.sys(t, func(tx pgx.Tx) error { return tx.QueryRow(ctx, `SELECT count(*) FROM outbox`).Scan(&n) })
	if n != 1 {
		t.Fatalf("outbox rows after prune: %d", n)
	}
}

// An operator cannot mint a SCIM token: SCIM renames and disables users and maps groups to roles.
func TestSCIMTokenNeedsAdmin(t *testing.T) {
	e := identityServer(t, nil)
	_, op := e.user(t, "op@acme.test", "operator")
	if code := op.do("POST", "/api/v1/tokens", map[string]any{"name": "s", "days": 1, "scopes": []string{"scim"}}, nil); code != 403 {
		t.Fatalf("operator minted a scim token: %d", code)
	}
	if code := op.do("POST", "/api/v1/tokens", map[string]any{"name": "r", "days": 1, "scopes": []string{"read"}}, nil); code != 201 {
		t.Fatalf("operator read token: %d", code)
	}
	var adm struct{ Token string }
	if code := e.admin.do("POST", "/api/v1/tokens", map[string]any{"name": "s", "days": 1, "scopes": []string{"scim"}}, &adm); code != 201 {
		t.Fatalf("admin scim token: %d", code)
	}
	// a token minted before the owner lost admin stops working
	opID, _ := e.user(t, "op2@acme.test", "operator")
	e.sys(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `UPDATE tokens SET user_id=$1 WHERE token_hash=$2`, opID, HashToken(adm.Token))
		return err
	})
	if code := e.bearer(t, adm.Token).do("GET", "/scim/v2/Users", nil, nil); code != 403 {
		t.Fatalf("scim token of a non-admin: %d", code)
	}
}

// A "read" token cannot fetch a canary's value through the honey-record download.
func TestReadScopeCannotReadCanaryValues(t *testing.T) {
	e := identityServer(t, nil)
	var tok struct{ Token string }
	e.admin.must("POST", "/api/v1/tokens", map[string]any{"name": "dash", "days": 1, "scopes": []string{"read"}}, &tok)
	if code := e.bearer(t, tok.Token).do("GET", "/api/v1/canaries/00000000-0000-0000-0000-000000000001/honey?format=md", nil, nil); code != 403 {
		t.Fatalf("read token reached the honey download: %d", code)
	}
}

// Four-eyes compares people, not strings: a different case of the requester's email is still the requester.
func TestFourEyesIgnoresEmailCase(t *testing.T) {
	e := identityServer(t, nil)
	ctx := context.Background()
	e.sys(t, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE orgs SET four_eyes=true`)
		return err
	})
	_, ap := e.user(t, "Someone@Acme.test", "approver")
	e.pendingRun(t, "run-self", "") // requested_by someone@acme.test
	if code := ap.do("POST", "/api/v1/runs/run-self/approve", nil, nil); code != 403 {
		t.Fatalf("requester approved their own run with a different email case: %d", code)
	}
}
