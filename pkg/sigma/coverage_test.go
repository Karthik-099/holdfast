package sigma

import (
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/technique"
)

func TestCoverage(t *testing.T) {
	k8s := `title: Secrets read by a service account
logsource: {product: kubernetes, service: audit}
detection:
  sel:
    objectRef.resource: secrets
    verb: [get, list]
  condition: sel
---
title: Unrelated
logsource: {product: windows, category: process_creation}
detection:
  sel: {Image|endswith: '\cmd.exe'}
  condition: sel
`
	rules, err := ParseRules([]byte(k8s))
	if err != nil || len(rules) != 2 {
		t.Fatalf("parse: %v %d", err, len(rules))
	}
	tech := TechniqueShape(technique.Builtin().Get("hf.k8s.credential_access.001"))
	if tech == nil || !rules[0].Covers(tech) || rules[1].Covers(tech) {
		t.Fatalf("coverage heuristic wrong: %+v", tech)
	}

	bomb := "a: &a [x, x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: [*b, *b, *b, *b, *b, *b, *b, *b, *b]\n"
	if _, err := ParseRules([]byte(bomb)); err == nil || !strings.Contains(err.Error(), "aliases") {
		t.Fatalf("alias bomb must be refused: %v", err)
	}
	if _, err := ParseRules(make([]byte, MaxCoverageBytes+1)); err == nil {
		t.Fatal("oversize input must be refused")
	}
	deep := strings.Repeat("[", 40) + strings.Repeat("]", 40)
	if _, err := ParseRules([]byte(deep)); err == nil {
		t.Fatal("deep nesting must be refused")
	}
	if _, err := ParseRules([]byte(strings.Repeat("title: x\nlogsource: {product: p}\ndetection: {s: {a: b}, condition: s}\n---\n", MaxCoverageRules+1))); err == nil {
		t.Fatal("too many rules must be refused")
	}

	spl, kql := QueryHints(technique.Builtin().Get("hf.k8s.credential_access.001").Sigma)
	if !strings.Contains(spl, `user.username="system:serviceaccount:*"`) || !strings.Contains(kql, `(verb: "get" or verb: "list")`) {
		t.Fatalf("hints: %s | %s", spl, kql)
	}
}

func TestParseRulesRefusesDuplicateKeys(t *testing.T) {
	rule := "title: x\nlogsource: {product: p}\ndetection:\n" + strings.Repeat("  s: {a: [b]}\n", MaxCoverageBytes/16)
	if _, err := ParseRules([]byte(rule)); err == nil || !strings.Contains(err.Error(), "keys") {
		t.Fatalf("got %v", err)
	}
	if _, err := ParseRules([]byte("title: x\nlogsource: {product: p}\ndetection: {s: {a: b}, s: {c: d}, condition: s}\n")); err == nil || !strings.Contains(err.Error(), "already defined") {
		t.Fatalf("got %v", err)
	}
}
