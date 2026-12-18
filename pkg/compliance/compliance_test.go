package compliance

import (
	"testing"

	"github.com/Karthik-099/holdfast/pkg/scenario"
)

func TestShippedPacksAndAgenticTags(t *testing.T) {
	fws, err := LoadDir("../../content/compliance")
	if err != nil {
		t.Fatal(err)
	}
	asi := map[string]bool{}
	for _, f := range fws {
		if f.Framework == "OWASPASI" {
			for _, c := range f.Controls {
				asi[c.ID] = true
			}
		}
	}
	if len(asi) != 10 || !asi["ASI01"] || !asi["ASI10"] {
		t.Fatalf("OWASP Agentic pack must define ASI01..ASI10, got %v", asi)
	}
	scns, err := scenario.LoadDir("../../scenarios")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range scns {
		for _, id := range s.MapsTo.OWASPAgentic {
			if !asi[id] {
				t.Errorf("%s: owasp_agentic %q is not an ASI control", s.ID, id)
			}
		}
	}
}

// Every control a scenario claims to evidence must exist in a shipped pack, or coverage silently drops it.
func TestScenarioControlsExist(t *testing.T) {
	fws, err := LoadDir("../../content/compliance")
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, f := range fws {
		for _, c := range f.Controls {
			known[f.Key(c)] = true
		}
	}
	scns, err := scenario.LoadDir("../../scenarios")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range scns {
		for _, c := range s.Controls {
			if !known[c] {
				t.Errorf("%s: control %q is not in any pack under content/compliance", s.ID, c)
			}
		}
	}
}
