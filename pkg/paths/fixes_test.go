package paths

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestFixesChokepointsAndWhatIf(t *testing.T) {
	ps := Build(inventory()).Enumerate()
	open := 0
	for _, p := range ps {
		if p.Verdict != NotExploitable {
			open++
		}
	}
	fixes := Fixes(ps, nil)
	kinds := map[string]*FixOption{}
	for i := range fixes {
		f := &fixes[i]
		if kinds[f.Kind] == nil {
			kinds[f.Kind] = f
		}
		for _, c := range f.Code {
			var v any
			var err error
			switch c.Format {
			case "yaml":
				err = yaml.Unmarshal([]byte(c.Content), &v)
			case "json":
				err = json.Unmarshal([]byte(c.Content), &v)
			case "hcl": // a heredoc holding the policy JSON
				body, _, _ := strings.Cut(c.Content[strings.Index(c.Content, "<<-EOF\n")+7:], "\n  EOF")
				err = json.Unmarshal([]byte(body), &v)
			}
			if err != nil || v == nil {
				t.Fatalf("%s %s is not valid %s: %v\n%s", f.Kind, c.Filename, c.Format, err, c.Content)
			}
		}
		if f.Breaks != len(f.PathIDs) || (f.Breaks >= 2 && !f.Chokepoint) {
			t.Fatalf("breaks/chokepoint inconsistent: %+v", f)
		}
		if i > 0 && fixes[i-1].Breaks < f.Breaks {
			t.Fatal("fixes not ranked by paths broken")
		}
	}
	for _, k := range []string{FixK8sAutomount, FixK8sNetpol, FixK8sRBAC, FixAWSDeny} {
		if kinds[k] == nil {
			t.Fatalf("no %s fix in %+v", k, fixes)
		}
	}
	// the mounted token is the first hop after the workload of every k8s path: disabling it breaks them all
	auto := kinds[FixK8sAutomount]
	if auto.Breaks < 2 || !auto.Chokepoint || !strings.Contains(auto.Code[0].Content, "automountServiceAccountToken: false") {
		t.Fatalf("automount fix: %+v", auto)
	}
	rbac := kinds[FixK8sRBAC]
	if !strings.Contains(rbac.Title, "drop") || strings.Contains(rbac.Code[0].Content, "verbs:\n            - get") {
		t.Fatalf("rbac fix: %+v", rbac)
	}
	if deny := kinds[FixAWSDeny]; !strings.Contains(deny.Code[1].Content, `"Effect": "Deny"`) || !strings.Contains(deny.Code[0].Content, `role   = "acme-support-reader"`) {
		t.Fatalf("deny fix: %+v", deny.Code)
	}

	w := Simulate(ps, auto.Edges)
	if w.Before != open || w.After != open-len(auto.PathIDs) || !slices.Equal(w.Closed, auto.PathIDs) {
		t.Fatalf("what-if: %+v (open %d, fix breaks %d)", w, open, auto.Breaks)
	}
	if none := Simulate(ps, nil); none.After != none.Before || len(none.Closed) != 0 || len(none.AgentsChanged) != 0 {
		t.Fatalf("removing nothing changed something: %+v", none)
	}
	// cutting the agent's entry closes every path of the agent
	all := Simulate(ps, []EdgeRef{refOf(&ps[0].Edges[0])})
	if all.After != 0 || len(all.AgentsChanged) != 1 || all.AgentsChanged[0].After != "" {
		t.Fatalf("entry cut: %+v", all)
	}
}

func TestPatchDecision(t *testing.T) {
	p := Path{AgentID: "a1", Verdict: PotentiallyExploitable, Edges: []Edge{
		{From: "entry:x", To: "agent:a1", Status: Proven}, {From: "agent:a1", To: "workload:w", Status: Proven}, {From: "workload:w", To: "s3", Status: Possible}}}
	for _, c := range []struct {
		fix     bool
		verdict string
		agent   string
		want    string
	}{
		{false, PotentiallyExploitable, Proven, PatchMitigate},
		{true, NotExploitable, Proven, PatchWait},
		{true, PotentiallyExploitable, Proven, PatchApplyNow},
		{true, PotentiallyExploitable, Possible, PatchPrepare},
	} {
		p.Verdict, p.Edges[1].Status = c.verdict, c.agent
		if got, _ := PatchDecision(c.fix, &p); got != c.want {
			t.Errorf("fix=%v verdict=%s agent step %s: %s, want %s", c.fix, c.verdict, c.agent, got, c.want)
		}
	}
}

func TestDecodeExternalNodeCap(t *testing.T) {
	bomb := []byte(`{"version":"` + ExternalVersion + `","source":"x","paths":[` + strings.Repeat("{},", MaxImportJSONNodes) + `{}]}`)
	if _, err := DecodeExternal(bomb); err == nil || !strings.Contains(err.Error(), "JSON objects and arrays") {
		t.Fatalf("node bomb must be refused before decoding: %v", err)
	}
	if _, err := DecodeExternal([]byte(`{"version":"x","source":"[{\"","paths":[],"extra":1}`)); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown fields must be refused: %v", err)
	}
}
