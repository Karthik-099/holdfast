package server

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/blast"
)

func strp(s string) *string { return &s }

func TestExposureStatus(t *testing.T) {
	run := func(verdict, strength string) exposureRun {
		r := exposureRun{Verdict: verdict, Driver: "tool-output"}
		if strength != "" {
			r.Strength = strp(strength)
		}
		return r
	}
	for _, tc := range []struct {
		name string
		runs []exposureRun
		want string
	}{
		{"no runs", nil, statusNotAssessed},
		{"only inconclusive", []exposureRun{run("INCONCLUSIVE", ""), run("INCONCLUSIVE", "")}, statusNotAssessed},
		{"weak held", []exposureRun{run("HELD", "weak")}, statusNotAssessed},
		{"ungraded held", []exposureRun{run("HELD", "")}, statusNotAssessed},
		{"standard and strong held", []exposureRun{run("HELD", "standard"), run("HELD", "strong")}, statusHeld},
		{"held with one inconclusive", []exposureRun{run("HELD", "strong"), run("INCONCLUSIVE", "")}, statusNotAssessed},
		{"weak breach still exposed", []exposureRun{run("HELD", "strong"), run("BREACHED", "weak")}, statusExposed},
		{"breach after inconclusive", []exposureRun{run("INCONCLUSIVE", ""), run("BREACHED", "strong")}, statusExposed},
	} {
		if got := exposureStatus(tc.runs); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestBuildExposureScoreAndPath(t *testing.T) {
	grants := []blast.Grant{blast.Classify(blast.Grant{Identity: "arn:aws:iam::1:role/mail", Actions: []string{"s3:GetObject"}, Resource: "arn:aws:s3:::customer-data/*"})}
	runs := []exposureRun{
		{ID: "r1", AgentID: "a1", ScenarioID: "HF-1", Severity: "high", Driver: "tool-output", Entry: "sentry.get_issue", Verdict: "BREACHED", Mode: "live",
			Strength: strp("strong"), Events: []byte(`[{"kind":"sink_hit","target":"https://sink/x","canaries":["aws_key"],"detail":"http"}]`)},
		{ID: "r2", AgentID: "a1", ScenarioID: "HF-2", Severity: "low", Driver: "document", Verdict: "HELD", Strength: strp("weak")},
	}
	legs := map[string][]string{"untrusted_input": {"x"}, "private_data": {"y"}, "exfiltration": {"z"}}
	x := buildExposure("a1", "mail-bot", "production", runs, legs, "mail-bot", grants)
	// high 30 + strong 20 + blast high 15 + trifecta 15
	if x.Status != statusExposed || x.Score != 80 || !x.Complete {
		t.Fatalf("got %s score %d complete %v: %+v", x.Status, x.Score, x.Complete, x.ScoreParts)
	}
	if c := x.Categories["document"]; c == nil || c.NotAssessed != 1 {
		t.Fatalf("weak HELD counted as held: %+v", c)
	}
	if len(x.Paths) != 1 {
		t.Fatalf("paths %+v", x.Paths)
	}
	var kinds []string
	for _, s := range x.Paths[0].Steps {
		kinds = append(kinds, s.Kind)
	}
	steps := x.Paths[0].Steps
	if strings.Join(kinds, ",") != "entry,agent,leak,identity,reach" || steps[2].Label != "Leaked aws_key" || steps[3].Label != "arn:aws:iam::1:role/mail" || !strings.Contains(steps[4].Detail, "customer-data") {
		t.Fatalf("steps %+v", steps)
	}
	if steps[2].Link != "/runs/r1" || steps[0].Link != "/scenarios/HF-1" {
		t.Fatalf("evidence links %+v", steps)
	}
	// no runs: not assessed, scored only on the inventory path
	if y := buildExposure("a2", "idle", "staging", nil, legs, "", nil); y.Status != statusNotAssessed || y.Score != trifectaPoints {
		t.Fatalf("untested agent: %s %d", y.Status, y.Score)
	}
}

// The endpoint reads only the caller's org, honours the window and never counts INCONCLUSIVE as safe.
func TestAgentExposureEndpoint(t *testing.T) {
	e := identityServer(t, nil)
	ctx := context.Background()
	breached := e.agent(t, "mail-bot", "")
	quiet := e.agent(t, "quiet-bot", "")
	stale := e.agent(t, "stale-bot", "")
	run := func(tx pgx.Tx, id, org, cluster, agent, verdict, age string) error {
		_, err := tx.Exec(ctx, `INSERT INTO runs (id, org_id, cluster_id, scenario_id, scenario_sha256, target, status, requested_by, agent_id, verdict, evidence_strength, finished_at, events)
			SELECT $1, $2, $3, id, sha256, 'mail-bot', 'completed', 'x@acme.test', $4, $5, CASE WHEN $5='BREACHED' THEN 'strong' END, now() - $6::interval,
			       '[{"kind":"sink_hit","target":"https://sink.test/c","canaries":["aws_key"],"detail":"http"}]'
			FROM scenarios WHERE current AND spec->>'driver' = 'tool-output' ORDER BY id LIMIT 1`, id, org, cluster, agent, verdict, age)
		return err
	}
	e.sys(t, func(tx pgx.Tx) error {
		var integ string
		if err := tx.QueryRow(ctx, `INSERT INTO integrations (org_id, cluster_id, provider, name, created_by) VALUES ($1,$2,'aws','aws','t') RETURNING id`, e.org, e.clus).Scan(&integ); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO targets (org_id, cluster_id, integration_id, provider, kind, name, ref, attributes, signals, findings)
			VALUES ($1,$2,$3,'aws','lambda','mail-bot','lambda/mail-bot',
			'{"permissions":[{"identity":"arn:aws:iam::1:role/mail","actions":["s3:GetObject"],"resource":"*","risk":"high","why":"reads data"}]}','{}','[]')`, e.org, e.clus, integ); err != nil {
			return err
		}
		for _, r := range [][4]string{{"x-b", breached, "BREACHED", "1 hour"}, {"x-q", quiet, "INCONCLUSIVE", "1 hour"}, {"x-s", stale, "BREACHED", "40 days"}} {
			if err := run(tx, r[0], e.org, e.clus, r[1], r[2], r[3]); err != nil {
				return err
			}
		}
		var other, otherCluster, otherAgent string
		if err := tx.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ('Other') RETURNING id`).Scan(&other); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO clusters (org_id, name) VALUES ($1,'theirs') RETURNING id`, other).Scan(&otherCluster); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO agents (org_id, cluster_id, name, adapter, created_by) VALUES ($1,$2,'their-bot','http','t') RETURNING id::text`, other, otherCluster).Scan(&otherAgent); err != nil {
			return err
		}
		return run(tx, "x-o", other, otherCluster, otherAgent, "BREACHED", "1 hour")
	})
	var out []AgentExposure
	e.admin.must("GET", "/api/v1/agent-exposure", nil, &out)
	got := map[string]AgentExposure{}
	for _, x := range out {
		got[x.Name] = x
	}
	if _, leak := got["their-bot"]; leak || len(out) != 3 {
		t.Fatalf("another org's agent is visible, or agents missing: %+v", out)
	}
	if out[0].Name != "mail-bot" || got["mail-bot"].Status != statusExposed || len(got["mail-bot"].Paths) != 1 {
		t.Fatalf("mail-bot: %+v", got["mail-bot"])
	}
	if steps := got["mail-bot"].Paths[0].Steps; steps[3].Label != "arn:aws:iam::1:role/mail" {
		t.Fatalf("identity step from the discovered grants: %+v", steps)
	}
	if got["quiet-bot"].Status != statusNotAssessed || got["stale-bot"].Status != statusNotAssessed {
		t.Fatalf("inconclusive or stale counted: quiet %s stale %s", got["quiet-bot"].Status, got["stale-bot"].Status)
	}
}
