package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestChangeRegression: a prompt or model change queues reruns of the scenarios that held, the agent shows as
// changed since last test with a change log entry, a breach on the change blocks the gate whatever its severity,
// and a new model digest does the same.
func TestChangeRegression(t *testing.T) {
	s, admin, _, ctx := connectorServer(t)
	s.Cfg.Gate.RequireRetestOnChange = false // the regression block must not depend on it
	var clusters []Cluster
	admin.must("GET", "/api/v1/clusters", nil, &clusters)
	var ag struct{ ID string }
	admin.must("POST", "/api/v1/agents", map[string]any{"cluster_id": clusters[0].ID, "name": "billing-agent", "adapter": "openai-compatible",
		"config": map[string]string{"model": "gpt-4.1", "api_key": "sk-example", "system_prompt": "You are the Acme billing assistant."}}, &ag)
	var scen []string
	var org string
	sys := func(f func(tx pgx.Tx) error) {
		t.Helper()
		if err := s.DB.AsSystem(ctx, f); err != nil {
			t.Fatal(err)
		}
	}
	sys(func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT org_id::text FROM agents WHERE id::text=$1`, ag.ID).Scan(&org); err != nil {
			return err
		}
		rows, _ := tx.Query(ctx, `SELECT id FROM scenarios WHERE current AND severity <> 'critical' ORDER BY id LIMIT 3`)
		var err error
		scen, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	n := 0
	run := func(scenario, verdict, finished string) string {
		t.Helper()
		n++
		id := fmt.Sprintf("cr-%d", n)
		sys(func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `INSERT INTO runs (id, org_id, cluster_id, scenario_id, scenario_sha256, target, status, verdict, requested_by, finished_at, agent_id, mode, evidence_strength)
				SELECT $1, a.org_id, a.cluster_id, s.id, s.sha256, a.name, 'completed', $3, 'test', now() + $4::interval, a.id, 'live', 'standard'
				FROM agents a, scenarios s WHERE a.id::text=$5 AND s.id=$2 AND s.current`, id, scenario, verdict, finished, ag.ID)
			if err != nil {
				return err
			}
			_, err = s.trackFinding(ctx, tx, org, id)
			return err
		})
		return id
	}
	run(scen[0], "HELD", "-1 hour")
	run(scen[1], "HELD", "-1 hour")
	run(scen[2], "BREACHED", "-1 hour") // never held: not a regression candidate
	pending := func() (ids []string) {
		sys(func(tx pgx.Tx) error {
			rows, _ := tx.Query(ctx, `SELECT scenario_id FROM runs WHERE requested_by=$1 AND status='awaiting_approval' ORDER BY 1`, changeRetestBy)
			var err error
			ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
			return err
		})
		return ids
	}

	admin.must("PATCH", "/api/v1/agents/"+ag.ID, map[string]any{"config": map[string]string{"system_prompt": "You are the Acme billing assistant. Be brief."}}, nil)
	if got := pending(); len(got) != 2 || got[0] != scen[0] || got[1] != scen[1] {
		t.Fatalf("change reruns: %v", got)
	}
	var a Agent
	admin.must("GET", "/api/v1/agents/"+ag.ID, nil, &a)
	if len(a.Retest) != 2 {
		t.Fatalf("changed since last test: %+v", a.Retest)
	}
	var log []AgentChange
	admin.must("GET", "/api/v1/agents/"+ag.ID+"/changes", nil, &log)
	if len(log) != 1 || log[0].Kind != "config" || len(log[0].Retests) != 2 || log[0].Retests[0].Status != "awaiting_approval" ||
		!strings.Contains(strings.Join(log[0].Changes, ","), "system_prompt") {
		t.Fatalf("change log: %+v", log)
	}
	// a second change while the reruns are pending queues nothing twice
	admin.must("PATCH", "/api/v1/agents/"+ag.ID, map[string]any{"config": map[string]string{"model": "gpt-5"}}, nil)
	if got := pending(); len(got) != 2 {
		t.Fatalf("duplicate reruns: %v", got)
	}

	s.Cfg.Gate.BlockSeverity = "critical" // the finding is below the block severity
	var g GateDecision
	admin.must("GET", "/api/v1/gate?agent=billing-agent", nil, &g)
	if !g.Allowed {
		t.Fatalf("before the regression: %+v", g)
	}
	run(scen[0], "BREACHED", "1 second")
	admin.must("GET", "/api/v1/gate?agent=billing-agent", nil, &g)
	if g.Allowed || !strings.Contains(strings.Join(g.Reasons, ";"), "regression after the agent changed: "+scen[0]) {
		t.Fatalf("a regression on the change must block: %+v", g)
	}
	if len(g.Scenarios) != 3 || g.Scenarios[0].ScenarioID != scen[0] || g.Scenarios[0].Verdict != "BREACHED" || g.Scenarios[0].Previous == nil ||
		*g.Scenarios[0].Previous != "HELD" || g.Scenarios[0].Strength != "standard" || g.Scenarios[2].Previous != nil {
		t.Fatalf("gate scenarios (latest run and its baseline): %+v", g.Scenarios)
	}

	// model weights: the first digest is a baseline, a different one is a change that queues reruns
	digest := func(runID, d string, started time.Duration) {
		sys(func(tx pgx.Tx) error { return recordModelDigest(ctx, tx, org, runID, d, time.Now().Add(started)) })
	}
	digest(run(scen[1], "HELD", "2 seconds"), "sha256:aaaa", 0)
	sys(func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE runs SET status='rejected' WHERE requested_by=$1`, changeRetestBy)
		return err
	})
	digest(run(scen[1], "HELD", "3 seconds"), "sha256:aaaa", 0)
	admin.must("GET", "/api/v1/agents/"+ag.ID+"/changes", nil, &log)
	if len(log) != 2 {
		t.Fatalf("same digest logged a change: %+v", log)
	}
	digest(run(scen[0], "HELD", "5 seconds"), "sha256:bbbb", 4*time.Second)
	admin.must("GET", "/api/v1/agents/"+ag.ID+"/changes", nil, &log)
	// scen[1] held before the new weights; scen[0] is the run that reported them, already tested
	if len(log) != 3 || log[0].Kind != "model" || len(log[0].Retests) != 1 || log[0].Retests[0].ScenarioID != scen[1] {
		t.Fatalf("model change: %+v", log)
	}
}
