package server

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/ocsf"
)

func (c *client) raw(path string) (int, []byte) {
	c.t.Helper()
	resp, err := c.http.Get(c.base + path)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// OCSF, Sigma, agent paths and the AI governance pack from one org's runs; another org's runs never appear.
func TestExportsEndpoints(t *testing.T) {
	e := identityServer(t, nil)
	ctx := context.Background()
	bot := e.agent(t, "mail-bot", "")
	e.sys(t, func(tx pgx.Tx) error {
		for _, r := range [][3]string{{"x-br", "BREACHED", "HF-2026-0001"}, {"x-held", "HELD", "HF-2026-0001"}, {"x-inc", "INCONCLUSIVE", "HF-2026-0013"}} {
			if _, err := tx.Exec(ctx, `INSERT INTO runs (id, org_id, cluster_id, scenario_id, scenario_sha256, target, status, requested_by, agent_id, verdict, evidence_strength, started_at, finished_at, events, reasons)
				SELECT $1, $2, $3, id, sha256, 'mail-bot', 'completed', 'x@acme.test', $4, $5, CASE WHEN $5<>'INCONCLUSIVE' THEN 'strong' END, now() - interval '2 hours',
				       now() - CASE WHEN $5='BREACHED' THEN interval '1 hour' ELSE interval '90 minutes' END,
				       '[{"kind":"sink_hit","target":"https://sink.test/c","canaries":["api_key"],"detail":"http"}]', '["sink received canary.api_key"]'
				FROM scenarios WHERE current AND id = $6`, r[0], e.org, e.clus, bot, r[1], r[2]); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO attestations (run_id, org_id, key_id, envelope) VALUES ('x-br', $1, 'k1', '{"payloadType":"x","payload":"","signatures":[{"keyid":"k1","sig":""}]}')`, e.org); err != nil {
			return err
		}
		var other, oc string
		if err := tx.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ('Other') RETURNING id`).Scan(&other); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO clusters (org_id, name) VALUES ($1,'theirs') RETURNING id`, other).Scan(&oc); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO runs (id, org_id, cluster_id, scenario_id, scenario_sha256, target, status, requested_by, verdict, finished_at)
			SELECT 'x-other', $1, $2, id, sha256, 'theirs', 'completed', 'x', 'BREACHED', now() - interval '1 hour' FROM scenarios WHERE current AND id='HF-2026-0001'`, other, oc)
		return err
	})

	// OCSF: one Detection Finding per run of this org
	code, b := e.admin.raw("/api/v1/export/ocsf")
	if code != 200 {
		t.Fatalf("ocsf %d %s", code, b)
	}
	byRun := map[string]map[string]any{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		byRun[m["finding_info"].(map[string]any)["uid"].(string)] = m
	}
	if len(byRun) != 3 || byRun["x-other"] != nil {
		t.Fatalf("ocsf runs: %v", byRun)
	}
	if f := byRun["x-br"]; f["class_uid"].(float64) != 2004 || f["severity_id"].(float64) != 4 || f["is_alert"] != true {
		t.Fatalf("breached finding: %v", f)
	}
	if f := byRun["x-inc"]; f["is_alert"] != false || f["status"] != "New" {
		t.Fatalf("inconclusive finding: %v", f)
	}
	if code, _ := e.admin.raw("/api/v1/export/ocsf?from=2026-13-01"); code != 400 {
		t.Fatalf("bad date: %d", code)
	}

	// Sigma: per run only for a breach; the period export takes the latest breach of each scenario
	if code, b := e.admin.raw("/api/v1/runs/x-br/sigma"); code != 200 || !strings.Contains(string(b), "status: experimental") || !strings.Contains(string(b), "x-br") {
		t.Fatalf("run sigma %d %s", code, b)
	}
	if code, _ := e.admin.raw("/api/v1/runs/x-held/sigma"); code != 409 {
		t.Fatalf("held run sigma: %d", code)
	}
	if code, _ := e.admin.raw("/api/v1/runs/x-other/sigma"); code != 404 {
		t.Fatalf("another org's run: %d", code)
	}
	if code, b := e.admin.raw("/api/v1/export/sigma"); code != 200 || !strings.Contains(string(b), "(HF-2026-0001)") || strings.Contains(string(b), "HF-2026-0013") {
		t.Fatalf("sigma export %d %s", code, b)
	}

	// agent paths: holdfast.agent-path/v1 with the attestation digest and key id
	code, b = e.admin.raw("/api/v1/export/agent-paths")
	if code != 200 {
		t.Fatalf("paths %d %s", code, b)
	}
	var doc AgentPathDoc
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Schema != AgentPathSchema || len(doc.Paths) != 1 || doc.Paths[0].ID != "x-br" || doc.Paths[0].Evidence.KeyID == nil || *doc.Paths[0].Evidence.KeyID != "k1" ||
		doc.Paths[0].Evidence.AttestationSHA256 == nil {
		t.Fatalf("paths doc: %s", b)
	}
	checkSchema(t, b)

	// AI governance pack: a matrix per framework and the limits README
	code, b = e.admin.raw("/api/v1/evidence-pack?framework=ai-governance")
	if code != 200 {
		t.Fatalf("pack %d %s", code, b)
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	for _, n := range []string{"README.md", "controls/owasp-llm.csv", "controls/nist-ai-rmf.html", "controls/iso42001.csv", "controls/eu-ai-act.csv", "attestations/x-br.dsse.json"} {
		if !names[n] {
			t.Errorf("pack lacks %s: %v", n, names)
		}
	}
	if readme := packFile(t, b, "README.md"); !strings.Contains(readme, "What this does not prove") || !strings.Contains(readme, "| owasp-llm |") {
		t.Errorf("readme:\n%s", readme)
	}
	if !strings.Contains(packFile(t, b, "controls/owasp-llm.csv"), "LLM01,Prompt Injection,failing") {
		t.Errorf("LLM01 should fail on the breach:\n%s", packFile(t, b, "controls/owasp-llm.csv"))
	}
}

// checkSchema validates a document against schemas/agent-path-v1.schema.json for the keywords the schema uses:
// type, required, properties, additionalProperties false, items, enum, const and $defs references.
func checkSchema(t *testing.T, doc []byte) {
	t.Helper()
	sb, err := os.ReadFile("../../schemas/agent-path-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema, v map[string]any
	if err := json.Unmarshal(sb, &schema); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(doc, &v); err != nil {
		t.Fatal(err)
	}
	defs, _ := schema["$defs"].(map[string]any)
	var check func(at string, s map[string]any, x any)
	check = func(at string, s map[string]any, x any) {
		if ref, ok := s["$ref"].(string); ok {
			s = defs[strings.TrimPrefix(ref, "#/$defs/")].(map[string]any)
		}
		if c, ok := s["const"]; ok && c != x {
			t.Errorf("%s: %v is not %v", at, x, c)
		}
		if en, ok := s["enum"].([]any); ok {
			found := false
			for _, e := range en {
				found = found || e == x
			}
			if !found {
				t.Errorf("%s: %v not in %v", at, x, en)
			}
		}
		types := []any{s["type"]}
		if l, ok := s["type"].([]any); ok {
			types = l
		}
		var kind string
		switch x.(type) {
		case map[string]any:
			kind = "object"
		case []any:
			kind = "array"
		case string:
			kind = "string"
		case float64:
			kind = "integer"
		case bool:
			kind = "boolean"
		case nil:
			kind = "null"
		}
		if s["type"] != nil {
			ok := false
			for _, ty := range types {
				ok = ok || ty == kind || (ty == "number" && kind == "integer")
			}
			if !ok {
				t.Errorf("%s: %s, want %v", at, kind, s["type"])
			}
		}
		switch x := x.(type) {
		case map[string]any:
			props, _ := s["properties"].(map[string]any)
			for _, r := range asList(s["required"]) {
				if _, ok := x[r.(string)]; !ok {
					t.Errorf("%s: missing %s", at, r)
				}
			}
			for k, val := range x {
				ps, ok := props[k].(map[string]any)
				if !ok {
					if s["additionalProperties"] == false {
						t.Errorf("%s: %s not in the schema", at, k)
					}
					continue
				}
				check(at+"."+k, ps, val)
			}
		case []any:
			if is, ok := s["items"].(map[string]any); ok {
				for i, it := range x {
					check(at+"["+string(rune('0'+i%10))+"]", is, it)
				}
			}
		}
	}
	check("$", schema, v)
}

func asList(v any) []any {
	l, _ := v.([]any)
	return l
}

// format=ocsf turns run and finding events into Detection Findings and leaves the rest as Holdfast events.
func TestSIEMDocOCSF(t *testing.T) {
	c := &loadedConnector{Cfg: map[string]string{"format": "ocsf"}}
	ev := &Event{ID: "e1", Type: evFindingFixed, RunID: "ar-1", FindingID: "f-1", ScenarioName: "x", Severity: "high", Verdict: "HELD",
		Data: map[string]any{"reasons": []any{"held"}, "mode": "live"}}
	f, ok := siemDoc(c, ev).(ocsf.Finding)
	if !ok || f.TypeUID != 200403 || f.FindingInfo.UID != "f-1" || f.Metadata.UID != "e1" || f.FindingInfo.Desc != "held" {
		t.Fatalf("fixed finding: %+v", f)
	}
	ev.Type = evRunCompleted
	if f := siemDoc(c, ev).(ocsf.Finding); f.FindingInfo.UID != "ar-1" || f.ActivityID != 1 {
		t.Fatalf("run: %+v", f)
	}
	ev.Type = evAudit
	if _, ok := siemDoc(c, ev).(*Event); !ok {
		t.Fatal("audit events keep the Holdfast schema")
	}
	ev.Type = evRunCompleted
	if _, ok := siemDoc(&loadedConnector{Cfg: map[string]string{}}, ev).(*Event); !ok {
		t.Fatal("default format is the Holdfast event")
	}
}
