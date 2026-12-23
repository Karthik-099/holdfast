package sigma

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast/pkg/technique"
	"github.com/Karthik-099/holdfast/pkg/yamlguard"
)

// Coverage: which catalogue techniques a set of pasted Sigma rules plausibly detects. A heuristic, not an
// evaluation: a rule covers a technique when their logsources agree and they share a detection field and a value.
// It cannot tell whether the rule is deployed, tuned or alerting.

const (
	MaxCoverageBytes = 256 << 10
	MaxCoverageRules = 200
	maxDepth         = 32
)

// Shape is what the heuristic compares: logsource, detection fields (modifiers stripped) and values.
type Shape struct {
	Title                      string
	Product, Service, Category string
	Fields, Values             map[string]bool
	selections                 []map[string][]string
}

// ParseRules reads a multi-document YAML stream of Sigma rules. Aliases are refused (no alias bombs), as are
// documents nested deeper than 32 levels, more than MaxCoverageRules rules or more than MaxCoverageBytes.
func ParseRules(src []byte) ([]Shape, error) {
	if len(src) > MaxCoverageBytes {
		return nil, fmt.Errorf("rules are larger than %d KiB", MaxCoverageBytes>>10)
	}
	dec := yaml.NewDecoder(bytes.NewReader(src))
	var out []Shape
	for i := 1; ; i++ {
		var n yaml.Node
		err := dec.Decode(&n)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i, err)
		}
		if len(out) == MaxCoverageRules {
			return nil, fmt.Errorf("more than %d rules", MaxCoverageRules)
		}
		if err = plain(&n, 0); err == nil {
			err = yamlguard.Node(&n)
		}
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i, err)
		}
		s, err := shapeOf(&n)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i, err)
		}
		out = append(out, *s)
	}
	return out, nil
}

// plain refuses aliases, anchors and deep nesting before anything is decoded.
func plain(n *yaml.Node, depth int) error {
	switch {
	case depth > maxDepth:
		return errors.New("nested too deeply")
	case n.Kind == yaml.AliasNode || n.Anchor != "":
		return errors.New("YAML anchors and aliases are not accepted")
	}
	for _, c := range n.Content {
		if err := plain(c, depth+1); err != nil {
			return err
		}
	}
	return nil
}

func shapeOf(n *yaml.Node) (*Shape, error) {
	var r struct {
		Title     string               `yaml:"title"`
		Logsource map[string]string    `yaml:"logsource"`
		Detection map[string]yaml.Node `yaml:"detection"`
	}
	if err := n.Decode(&r); err != nil {
		return nil, err
	}
	if len(r.Logsource) == 0 || len(r.Detection) == 0 {
		return nil, errors.New("not a Sigma rule: logsource and detection are required")
	}
	s := &Shape{Title: r.Title, Product: strings.ToLower(r.Logsource["product"]), Service: strings.ToLower(r.Logsource["service"]),
		Category: strings.ToLower(r.Logsource["category"]), Fields: map[string]bool{}, Values: map[string]bool{}}
	names := make([]string, 0, len(r.Detection))
	for k := range r.Detection {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		if k == "condition" || k == "timeframe" {
			continue
		}
		v := r.Detection[k]
		s.walk(&v, "", nil)
	}
	return s, nil
}

// walk collects field -> values from a search identifier (a map, a list of maps, or a list of keywords).
func (s *Shape) walk(n *yaml.Node, field string, sel map[string][]string) {
	switch n.Kind {
	case yaml.MappingNode:
		sel = map[string][]string{}
		s.selections = append(s.selections, sel)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i].Value
			f := strings.ToLower(strings.SplitN(k, "|", 2)[0])
			s.Fields[f] = true
			s.walk(n.Content[i+1], k, sel)
		}
	case yaml.SequenceNode:
		for _, c := range n.Content {
			s.walk(c, field, sel)
		}
	case yaml.ScalarNode:
		if v := strings.ToLower(strings.Trim(n.Value, "*' ")); v != "" {
			s.Values[v] = true
		}
		if sel != nil && field != "" {
			sel[field] = append(sel[field], n.Value)
		}
	}
}

// Covers reports whether rule plausibly detects what t's own rule detects.
func (s *Shape) Covers(t *Shape) bool {
	agree := func(a, b string) bool { return a == "" || b == "" || a == b }
	if s.Product != t.Product || !agree(s.Service, t.Service) || !agree(s.Category, t.Category) {
		return false
	}
	fields, values := 0, 0
	for f := range t.Fields {
		if s.Fields[f] {
			fields++
		}
	}
	for v := range t.Values {
		if s.Values[v] {
			values++
		}
	}
	return fields >= 1 && values >= 1
}

// TechniqueShape parses a technique's own Sigma rule.
func TechniqueShape(t *technique.Technique) *Shape {
	var n yaml.Node
	if yaml.Unmarshal([]byte(t.Sigma), &n) != nil || len(n.Content) == 0 {
		return nil
	}
	s, err := shapeOf(n.Content[0])
	if err != nil {
		return nil
	}
	return s
}

// QueryHints translates a technique's Sigma selections into a Splunk SPL and an Elastic KQL starting point.
// Modifiers other than contains, startswith and endswith are dropped: these are hints to adapt, not conversions.
func QueryHints(rule string) (splunk, kql string) {
	var n yaml.Node
	if yaml.Unmarshal([]byte(rule), &n) != nil || len(n.Content) == 0 {
		return "", ""
	}
	s, err := shapeOf(n.Content[0])
	if err != nil {
		return "", ""
	}
	var spl, kq []string
	for _, sel := range s.selections {
		keys := make([]string, 0, len(sel))
		for k := range sel {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var sa, ka []string
		for _, k := range keys {
			f, mod, _ := strings.Cut(k, "|")
			not := strings.HasSuffix(mod, "|not") || mod == "not"
			var so, ko []string
			for _, v := range sel[k] {
				w := v
				switch {
				case strings.HasPrefix(mod, "contains"):
					w = "*" + v + "*"
				case strings.HasPrefix(mod, "startswith"):
					w = v + "*"
				case strings.HasPrefix(mod, "endswith"):
					w = "*" + v
				}
				so = append(so, fmt.Sprintf("%s=%q", f, w))
				if strings.Contains(w, "*") && !strings.ContainsAny(w, " \"") {
					ko = append(ko, f+": "+w)
				} else {
					ko = append(ko, fmt.Sprintf("%s: %q", f, v))
				}
			}
			sj, kj := strings.Join(so, " OR "), strings.Join(ko, " or ")
			if len(so) > 1 {
				sj, kj = "("+sj+")", "("+kj+")"
			}
			if not {
				sj, kj = "NOT "+sj, "not "+kj
			}
			sa, ka = append(sa, sj), append(ka, kj)
		}
		if len(sa) > 0 {
			spl, kq = append(spl, strings.Join(sa, " ")), append(kq, strings.Join(ka, " and "))
		}
	}
	if len(spl) == 0 {
		return "", ""
	}
	return "index=YOUR_INDEX " + strings.Join(spl, " OR "), strings.Join(kq, " or ")
}
