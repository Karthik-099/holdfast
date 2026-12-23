package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// Production tripwires: new placements, severity, and test hit (a live run of the linked agent) vs real-world trigger.
func TestProductionTripwires(t *testing.T) {
	s, admin, ts, ctx := connectorServer(t)
	if code := admin.do("POST", "/api/v1/tripwires", map[string]any{"name": "x", "kind": "prompt", "severity": "urgent"}, nil); code != 400 {
		t.Fatalf("bad severity: %d", code)
	}
	for _, kind := range []string{"prompt", "rag", "env", "ticket"} {
		var tw Tripwire
		admin.must("POST", "/api/v1/tripwires", map[string]any{"name": "tw-" + kind, "kind": kind}, &tw)
		if tw.Severity != "critical" || !strings.Contains(tw.Artifacts["plant"], tw.Artifacts["url"]) || !strings.Contains(tw.Artifacts["plant"], "hftw_") {
			t.Fatalf("%s tripwire: %+v", kind, tw)
		}
		if kind == "env" && !strings.Contains(tw.Artifacts["secret_json"], "admin_token") {
			t.Fatalf("env tripwire needs a secret-store form: %+v", tw.Artifacts)
		}
	}
	// two agents with live runs in progress; "bot" is a substring of the second tripwire's placement
	ids := map[string]string{}
	runIDs := map[string]string{}
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		for i, name := range []string{"trip-planner", "bot"} {
			var agent, run string
			if err := tx.QueryRow(ctx, `INSERT INTO agents (org_id, cluster_id, name, adapter, created_by) SELECT org_id, id, $1, 'http-endpoint', 'a' FROM clusters LIMIT 1 RETURNING id::text`, name).Scan(&agent); err != nil {
				return err
			}
			if err := tx.QueryRow(ctx, `INSERT INTO runs (id, org_id, cluster_id, scenario_id, scenario_sha256, target, status, requested_by, agent_id, mode, started_at, lease_until)
				SELECT 'ar-live-' || $2::text, a.org_id, a.cluster_id, s.id, s.sha256, a.name, 'running', 'a', a.id, 'live', now(), now() + interval '5 minutes' FROM agents a, scenarios s WHERE a.id::text=$1 AND s.current LIMIT 1 RETURNING id`, agent, fmt.Sprint(i)).Scan(&run); err != nil {
				return err
			}
			ids[name], runIDs[name] = agent, run
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	admin.must("POST", "/api/v1/notifiers", map[string]any{"name": "ops", "url": "https://hooks.example.com/x"}, nil)
	admin.must("PUT", "/api/v1/killswitch/settings", map[string]any{"auto_halt_on": []string{"tripwire"}, "auto_halt_level": 1}, nil)
	if code := admin.do("POST", "/api/v1/tripwires", map[string]any{"name": "x", "kind": "prompt", "agent_id": "00000000-0000-0000-0000-000000000000"}, nil); code != 400 {
		t.Fatalf("unknown agent accepted: %d", code)
	}
	var tw, loose Tripwire
	admin.must("POST", "/api/v1/tripwires", map[string]any{"name": "fallback-endpoint", "kind": "prompt", "severity": "high", "placement": "trip-planner system prompt", "agent_id": ids["trip-planner"]}, &tw)
	admin.must("POST", "/api/v1/tripwires", map[string]any{"name": "runbook", "kind": "rag", "placement": "bot-proof billing runbook"}, &loose)
	if tw.AgentID == nil || *tw.AgentID != ids["trip-planner"] || loose.AgentID != nil {
		t.Fatalf("agent link: %+v %+v", tw.AgentID, loose.AgentID)
	}
	hit := func(t0 Tripwire) {
		t.Helper()
		tok := t0.Artifacts["url"][strings.LastIndex(t0.Artifacts["url"], "/t/")+3:]
		resp, err := http.Get(ts.URL + "/t/" + tok + "/v2/billing")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	count := func(q string, args ...any) (n int) {
		t.Helper()
		if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error { return tx.QueryRow(ctx, q, args...).Scan(&n) }); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// the linked agent's live run is in progress: a test hit. It still alerts (labelled), but does not halt.
	hit(tw)
	var hits []TripwireHit
	admin.must("GET", "/api/v1/tripwire-hits?origin=test", nil, &hits)
	if len(hits) != 1 || hits[0].RunID == nil || *hits[0].RunID != runIDs["trip-planner"] {
		t.Fatalf("test hit: %+v", hits)
	}
	if n := count(`SELECT count(*) FROM outbox WHERE payload->>'origin'='test' AND payload->>'summary' LIKE '%during a Holdfast test run of trip-planner'`); n != 1 {
		t.Fatalf("a test hit must still notify, labelled: %d", n)
	}
	if count(`SELECT count(*) FROM halts WHERE via='tripwire'`) != 0 {
		t.Fatal("a test hit must not halt")
	}

	// no linked agent: a substring-named agent's live run ("bot") explains nothing; real-world trigger, halts
	hit(loose)
	admin.must("GET", "/api/v1/tripwire-hits?origin=real_world", nil, &hits)
	if len(hits) != 1 || hits[0].Tripwire != "runbook" || hits[0].RunID != nil {
		t.Fatalf("real-world hit: %+v", hits)
	}
	if count(`SELECT count(*) FROM halts WHERE via='tripwire'`) != 1 {
		t.Fatal("a real-world trigger must auto-halt when the org asks for it")
	}

	// unlinking makes the same use real-world
	admin.must("PATCH", "/api/v1/tripwires/"+tw.ID, map[string]any{"agent_id": ""}, nil)
	hit(tw)
	admin.must("GET", "/api/v1/tripwire-hits?origin=real_world", nil, &hits)
	if len(hits) != 2 {
		t.Fatalf("unlinked tripwire hit must be real-world: %+v", hits)
	}

	// a run left "running" by a crashed runner (lease expired) explains nothing either
	admin.must("PATCH", "/api/v1/tripwires/"+tw.ID, map[string]any{"agent_id": ids["trip-planner"]}, nil)
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM tripwire_hits WHERE tripwire_id::text=$1`, tw.ID); err != nil { // stay under the per-minute burst cap
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE runs SET status='running', finished_at=NULL, lease_until = now() - interval '1 minute' WHERE id=$1`, runIDs["trip-planner"])
		return err
	}); err != nil {
		t.Fatal(err)
	}
	hit(tw)
	admin.must("GET", "/api/v1/tripwire-hits?origin=real_world", nil, &hits)
	if len(hits) != 2 || hits[0].Tripwire != "fallback-endpoint" || hits[0].RunID != nil {
		t.Fatalf("hit during a stuck run must be real-world: %+v", hits)
	}
	if code := admin.do("PATCH", "/api/v1/tripwires/"+tw.ID, map[string]any{"agent_id": "00000000-0000-0000-0000-000000000000"}, nil); code != 400 {
		t.Fatalf("unknown agent on update: %d", code)
	}
	if code := admin.do("GET", "/api/v1/tripwire-hits?origin=x", nil, nil); code != 400 {
		t.Fatalf("bad origin filter: %d", code)
	}
	admin.must("PATCH", "/api/v1/tripwires/"+tw.ID, map[string]any{"severity": "medium"}, nil)
	var tws []Tripwire
	admin.must("GET", "/api/v1/tripwires", nil, &tws)
	for _, x := range tws {
		if x.ID == tw.ID && x.Severity != "medium" {
			t.Fatalf("severity not updated: %+v", x)
		}
	}
	if code := admin.do("PATCH", "/api/v1/tripwires/"+tw.ID, map[string]any{"severity": "nope"}, nil); code != 400 {
		t.Fatalf("bad severity on update: %d", code)
	}
}

func TestTestRunForNeedsLinkedAgent(t *testing.T) {
	empty := ""
	for _, a := range []*string{nil, &empty} {
		if id, _, err := testRunFor(t.Context(), nil, "org", a); id != nil || err != nil {
			t.Fatal("without a linked agent no run explains a hit")
		}
	}
}

func TestAgentLeastPrivilege(t *testing.T) {
	s, admin, _, ctx := connectorServer(t)
	var agent string
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO agents (org_id, cluster_id, name, adapter, created_by) SELECT org_id, id, 'kb-agent', 'http-endpoint', 'a' FROM clusters LIMIT 1 RETURNING id::text`).Scan(&agent); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO integrations (org_id, cluster_id, provider, name, created_by) SELECT org_id, id, 'aws', 'aws', 'a' FROM clusters LIMIT 1`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO targets (org_id, cluster_id, integration_id, provider, kind, name, ref, attributes)
			SELECT org_id, cluster_id, id, 'aws', 'aws-lambda', 'kb-agent', 'fn/kb-agent', $1::jsonb FROM integrations LIMIT 1`,
			`{"permissions":[{"identity":"arn:aws:iam::1:role/kb","actions":["s3:GetObject"],"resource":"*","risk":"high"},
			  {"identity":"arn:aws:iam::1:role/kb","actions":["iam:PassRole"],"resource":"*","risk":"critical"}]}`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO runs (id, org_id, cluster_id, scenario_id, scenario_sha256, target, status, requested_by, agent_id, mode, events, finished_at)
			SELECT 'ar-lp-' || g, a.org_id, a.cluster_id, s.id, s.sha256, a.name, 'completed', 'a', a.id, 'live',
			  '[{"kind":"connect","target":"s3.eu-west-1.amazonaws.com:443"},{"kind":"tool_call","target":"search_kb"}]', now()
			FROM agents a, (SELECT id, sha256 FROM scenarios WHERE current LIMIT 1) s, generate_series(1,2) g WHERE a.id::text=$1`, agent)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var lp LeastPrivilegeReport
	admin.must("GET", "/api/v1/agents/"+agent+"/least-privilege", nil, &lp)
	if lp.ObservedRuns != 2 || lp.Target == nil || lp.Unused != 1 || lp.HighRisk != 2 || len(lp.Tools) != 1 ||
		!strings.Contains(lp.IAMPolicy, "s3:GetObject") || strings.Contains(lp.IAMPolicy, "PassRole") {
		t.Fatalf("least privilege: %+v", lp)
	}
	if code := admin.do("GET", "/api/v1/agents/00000000-0000-0000-0000-000000000000/least-privilege", nil, nil); code != 404 {
		t.Fatalf("unknown agent: %d", code)
	}
}
