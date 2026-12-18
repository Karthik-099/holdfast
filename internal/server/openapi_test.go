package server

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestOpenAPIMatchesRoutes keeps api/openapi.yaml in step with the route table: every registered route is
// documented, and the spec documents no route that does not exist.
func TestOpenAPIMatchesRoutes(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	param := regexp.MustCompile(`\{[^}]+\}`)
	norm := func(m, p string) string { return strings.ToUpper(m) + " " + param.ReplaceAllString(p, "{}") }

	routes := map[string]bool{}
	for _, m := range regexp.MustCompile(`HandleFunc\("([A-Z]+) (/[^"]*)"`).FindAllStringSubmatch(string(src), -1) {
		routes[norm(m[1], m[2])] = true
	}
	documented := map[string]bool{}
	for p, ops := range spec.Paths {
		if strings.HasPrefix(p, "/t/") { // the tripwire catch routes accept every method and are registered without one
			continue
		}
		for m := range ops {
			switch m {
			case "get", "post", "put", "patch", "delete":
				documented[norm(m, p)] = true
			}
		}
	}
	if len(routes) < 50 {
		t.Fatalf("found only %d routes in server.go: has the registration style changed?", len(routes))
	}
	for r := range routes {
		if !documented[r] {
			t.Errorf("route %s is not in api/openapi.yaml", r)
		}
	}
	for r := range documented {
		if !routes[r] {
			t.Errorf("api/openapi.yaml documents %s, which server.go does not register", r)
		}
	}
}
