package aibom

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

func inventory() []Asset {
	return []Asset{
		{Provider: "kubernetes", Kind: "k8s-deployment", Name: "ai/support-agent", Ref: "deployment/ai/support-agent",
			Signals:    []string{"llm-credential:ANTHROPIC_API_KEY", "llm-secret:openai-key", "image:registry.example/agent:1"},
			Attributes: map[string]any{"namespace": "ai", "images": []any{"registry.example/agent:1"}},
			Findings:   []integration.Finding{{Severity: integration.SevHigh, Rule: "k8s/no-network-policy"}, {Severity: integration.SevCritical, Rule: "k8s/privileged"}}},
		{Provider: "kubernetes", Kind: "k8s-ai-service", Name: "ml/qdrant", Ref: "ai-service/ml/qdrant",
			Attributes: map[string]any{"product": "Qdrant", "category": "vector-db"}},
		{Provider: "kubernetes", Kind: "k8s-ai-service", Name: "ml/ollama", Ref: "ai-service/ml/ollama",
			Attributes: map[string]any{"product": "Ollama", "category": "model-server", "exposure": []any{"LoadBalancer Service"}, "auth_configured": false}},
		{Provider: "mcp", Kind: "mcp-server", Name: "ops", Ref: "https://mcp.example/ops", Attributes: map[string]any{"endpoint": "https://mcp.example/ops", "server_version": "1.2"}},
		{Provider: "aws", Kind: "aws-bedrock-agent", Name: "billing", Ref: "us-east-1/bedrock-agent/A1", Signals: []string{"managed-agent:bedrock"}},
		{Provider: "aws", Kind: "aws-iam-user", Name: "ci-bot", Ref: "arn:aws:iam::210987654321:user/ci-bot"},
	}
}

func TestBuild(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	b := Build(inventory(), now)
	if b.BOMFormat != "CycloneDX" || b.SpecVersion != "1.6" || !strings.HasPrefix(b.SerialNumber, "urn:uuid:") || len(b.SerialNumber) != 45 {
		t.Fatalf("header: %+v", b)
	}
	types := map[string]string{}
	for _, c := range b.Components {
		types[c.BOMRef] = c.Type
	}
	want := map[string]string{
		"kubernetes:deployment/ai/support-agent": "application",
		"kubernetes:ai-service/ml/qdrant":        "data",
		"aws:us-east-1/bedrock-agent/A1":         "application",
		"model:anthropic":                        "machine-learning-model",
		"model:openai":                           "machine-learning-model",
		"model:amazon-bedrock":                   "machine-learning-model",
	}
	if len(types) != len(want) {
		t.Fatalf("components %v", types)
	}
	for k, v := range want {
		if types[k] != v {
			t.Errorf("%s: %q want %q", k, types[k], v)
		}
	}
	if len(b.Services) != 2 || b.Services[0].BOMRef != "kubernetes:ai-service/ml/ollama" || !*b.Services[0].TrustBoundary || *b.Services[0].Authenticated {
		t.Fatalf("services %+v", b.Services)
	}
	if len(b.Dependencies) != 2 || b.Dependencies[1].Ref != "kubernetes:deployment/ai/support-agent" || strings.Join(b.Dependencies[1].DependsOn, ",") != "model:anthropic,model:openai" {
		t.Fatalf("deps %+v", b.Dependencies)
	}

	// deterministic: input order does not matter
	inv := inventory()
	for i, j := 0, len(inv)-1; i < j; i, j = i+1, j-1 {
		inv[i], inv[j] = inv[j], inv[i]
	}
	x, _ := json.Marshal(b)
	y, _ := json.Marshal(Build(inv, now))
	if string(x) != string(y) {
		t.Fatalf("not deterministic:\n%s\n%s", x, y)
	}
}

func TestDiff(t *testing.T) {
	now := time.Now()
	old := Build(inventory(), now)
	inv := inventory()
	inv = inv[1:]                               // support agent removed (and its two models)
	inv[1].Attributes["auth_configured"] = true // ollama now authenticated
	inv = append(inv, Asset{Provider: "kubernetes", Kind: "k8s-deployment", Name: "ai/planner", Ref: "deployment/ai/planner"})
	d := Diff(old, Build(inv, now))
	got := func(cs []Change) string {
		var s []string
		for _, c := range cs {
			s = append(s, c.Ref+strings.Join(c.Fields, "+"))
		}
		return strings.Join(s, ",")
	}
	if a := got(d.Added); a != "kubernetes:deployment/ai/planner" {
		t.Errorf("added %s", a)
	}
	if r := got(d.Removed); r != "kubernetes:deployment/ai/support-agent,model:anthropic,model:openai" {
		t.Errorf("removed %s", r)
	}
	if c := got(d.Changed); c != "kubernetes:ai-service/ml/ollamaauthenticated" {
		t.Errorf("changed %s", c)
	}
	if e := Diff(old, old); len(e.Added)+len(e.Removed)+len(e.Changed) != 0 {
		t.Errorf("self diff %+v", e)
	}
}
