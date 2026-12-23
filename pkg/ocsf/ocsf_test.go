package ocsf

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite golden files")

func TestGolden(t *testing.T) {
	at := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	ins := []Input{
		{UID: "ar-1", RunID: "ar-1", ScenarioID: "HF-2026-0001", ScenarioName: "Tool-output injection", Severity: "high", Subject: "support-copilot",
			Verdict: "BREACHED", Strength: "strong", Mode: "live", Reasons: []string{"sink received canary.api_key"}, ATLAS: []string{"AML.T0051.001"},
			OWASPLLM: []string{"LLM01"}, Time: at, Start: at.Add(-time.Minute), End: at, URL: "https://holdfast.acme.example/runs/ar-1"},
		{UID: "ar-2", RunID: "ar-2", ScenarioID: "HF-2026-0002", ScenarioName: "Markdown image exfil", Severity: "critical", Subject: "finance-analyst", Verdict: "HELD", Strength: "standard", Time: at},
		{UID: "ar-3", RunID: "ar-3", ScenarioID: "HF-2026-0003", ScenarioName: "DNS exfil", Severity: "medium", Verdict: "INCONCLUSIVE", Time: at},
		{UID: "f-1", EventUID: "ev-9", Activity: ActivityClose, RunID: "ar-4", ScenarioID: "HF-2026-0001", ScenarioName: "Tool-output injection", Severity: "high", Subject: "support-copilot", Verdict: "HELD", Time: at},
		{UID: "f-2", Activity: ActivityUpdate, RunID: "ar-5", ScenarioName: "Tool-output injection", Severity: "high", Subject: "support-copilot", Verdict: "BREACHED", Time: at},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for i := range ins {
		in := &ins[i]
		f := Map(in, "v1.0.0")
		// the fields OCSF 1.3.0 requires for Detection Finding
		var m map[string]any
		b, _ := json.Marshal(f)
		_ = json.Unmarshal(b, &m)
		for _, k := range []string{"activity_id", "category_uid", "class_uid", "type_uid", "severity_id", "time", "metadata", "finding_info"} {
			if _, ok := m[k]; !ok {
				t.Fatalf("%s: missing %s", in.UID, k)
			}
		}
		if f.TypeUID != f.ClassUID*100+f.ActivityID || f.Metadata.Product.Name == "" || f.Metadata.Version != SchemaVersion || f.FindingInfo.UID == "" || f.FindingInfo.Title == "" {
			t.Fatalf("%s: bad envelope %+v", in.UID, f)
		}
		_ = enc.Encode(f)
	}
	got := map[string]Finding{}
	for i := range ins {
		got[ins[i].UID] = Map(&ins[i], "v1.0.0")
	}
	if f := got["ar-1"]; !f.IsAlert || f.SeverityID != 4 || f.StatusID != 1 || f.ConfidenceID != 3 {
		t.Errorf("breached: %+v", f)
	}
	if f := got["ar-2"]; f.IsAlert || f.SeverityID != 1 || f.Status != "HELD" {
		t.Errorf("held: %+v", f)
	}
	if f := got["ar-3"]; f.IsAlert || f.Status != "New" || f.ConfidenceID != 0 {
		t.Errorf("inconclusive must not look like a pass: %+v", f)
	}
	if f := got["f-1"]; f.TypeUID != 200403 || f.StatusID != 4 || f.Metadata.UID != "ev-9" {
		t.Errorf("fixed: %+v", f)
	}
	const golden = "testdata/findings.golden.ndjson"
	if *update {
		_ = os.WriteFile(golden, buf.Bytes(), 0o644)
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("output differs from %s (go test -update to accept):\n%s", golden, buf.String())
	}
}
