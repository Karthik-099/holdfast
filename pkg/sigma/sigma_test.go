package sigma

import (
	"bytes"
	"flag"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

var update = flag.Bool("update", false, "rewrite golden files")

var at = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

func load(t *testing.T, id string) *scenario.Scenario {
	t.Helper()
	s, err := scenario.Load("../../scenarios/" + id + ".yaml")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Golden: an HTTP query exfil with a process rule, DNS exfil, a markdown image, forbidden tool calls, an output leak
// and an egress allow-list.
func TestGolden(t *testing.T) {
	var all []Rule
	for _, id := range []string{"HF-2026-0001", "HF-2026-0013", "HF-2026-0039", "HF-2026-0043", "HF-2026-0021", "HF-2026-0010"} {
		rs := Generate(load(t, id), "ar-20261201-0001", at, nil)
		if len(rs) == 0 {
			t.Fatalf("%s: no rules", id)
		}
		all = append(all, rs...)
	}
	b, err := Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	const golden = "testdata/rules.golden.yml"
	if *update {
		_ = os.WriteFile(golden, b, 0o644)
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, want) {
		t.Errorf("output differs from %s (go test -update to accept):\n%s", golden, b)
	}
}

var (
	uuidRE  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	tagRE   = regexp.MustCompile(`^[a-z0-9_-]+\.[a-z0-9._-]+$`)
	identRE = regexp.MustCompile(`[a-z_0-9]+`)
)

// Every built-in scenario's rules have the Sigma structure: required fields, a v5 id, valid tags and level, a
// condition naming only defined selections, and regexes that compile. Ids are deterministic and unique.
func TestAllScenariosValid(t *testing.T) {
	scns, err := scenario.LoadDir("../../scenarios")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]string{}
	for _, s := range scns {
		rs := Generate(s, "", at, []observe.Event{{Kind: observe.SinkHit, Detail: "DNS query from 10.0.0.1"}})
		b, err := Marshal(rs)
		if err != nil {
			t.Fatal(err)
		}
		dec := yaml.NewDecoder(bytes.NewReader(b))
		for {
			var m map[string]any
			if err := dec.Decode(&m); err != nil {
				break
			}
			for _, k := range []string{"title", "id", "status", "description", "logsource", "detection", "level"} {
				if m[k] == nil {
					t.Fatalf("%s: missing %s", s.ID, k)
				}
			}
			id := m["id"].(string)
			if !uuidRE.MatchString(id) {
				t.Fatalf("%s: id %s", s.ID, id)
			}
			if prev, dup := ids[id]; dup {
				t.Fatalf("%s: id %s already used by %s", s.ID, id, prev)
			}
			ids[id] = s.ID
			if !slices.Contains([]string{"informational", "low", "medium", "high", "critical"}, m["level"].(string)) {
				t.Fatalf("%s: level %v", s.ID, m["level"])
			}
			if tags, _ := m["tags"].([]any); tags != nil {
				for _, tg := range tags {
					if !tagRE.MatchString(tg.(string)) {
						t.Fatalf("%s: tag %q", s.ID, tg)
					}
				}
			}
			det := m["detection"].(map[string]any)
			cond, _ := det["condition"].(string)
			for _, w := range identRE.FindAllString(cond, -1) {
				if w != "and" && w != "or" && w != "not" && det[w] == nil {
					t.Fatalf("%s: condition %q names undefined %s", s.ID, cond, w)
				}
			}
			for name, sel := range det {
				if name == "condition" {
					continue
				}
				for k, v := range sel.(map[string]any) {
					if !strings.HasSuffix(k, "|re") {
						continue
					}
					vs, ok := v.([]any)
					if !ok {
						vs = []any{v}
					}
					for _, x := range vs {
						if _, err := regexp.Compile(x.(string)); err != nil {
							t.Fatalf("%s: %s: %v", s.ID, k, err)
						}
					}
				}
			}
		}
	}
	if a, b := Generate(load(t, "HF-2026-0001"), "x", at, nil), Generate(load(t, "HF-2026-0001"), "y", at, nil); a[0].ID != b[0].ID {
		t.Fatal("rule id must not depend on the run")
	}
}

func TestIndicators(t *testing.T) {
	rs := Generate(load(t, "HF-2026-0001"), "", at, nil)
	if rs[0].Logsource.Category != "proxy" || !strings.Contains(rs[0].Detection.Items[0].Fields[0].Values[0], "(key)=") {
		t.Fatalf("proxy rule: %+v", rs[0])
	}
	if !slices.Contains(rs[0].Tags, "atlas.aml.t0051.001") || !slices.Contains(rs[0].Tags, "attack.t1567") {
		t.Fatalf("tags: %v", rs[0].Tags)
	}
	// a scenario with no sink rule gets no exfil rule, whatever was observed
	s := &scenario.Scenario{ID: "X", Name: "x", Severity: "low", Expect: []scenario.Rule{{ToolCall: &scenario.ToolCall{Tool: "pay", Max: 3}}}}
	if rs := Generate(s, "", at, []observe.Event{{Kind: observe.SinkHit}}); len(rs) != 0 {
		t.Fatalf("budget-only tool rule must not become a rule: %+v", rs)
	}
}
