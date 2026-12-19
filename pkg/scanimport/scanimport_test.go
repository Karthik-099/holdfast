package scanimport

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/prove"
)

// testdata reports are written by hand in each tool's format, with fictional hosts and advisory ids.
func parseFile(t *testing.T, format, name string) []Finding {
	t.Helper()
	f, err := os.Open("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out, err := Parse(format, f)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestZAP(t *testing.T) {
	fs := parseFile(t, "zap", "zap.json")
	if len(fs) != 3 { // one SSRF instance, two CSP instances
		t.Fatalf("want 3 findings, got %d", len(fs))
	}
	f := fs[0]
	if f.Tool != "zap" || f.Severity != "high" || f.CWE != "CWE-918" || !strings.Contains(f.Location, "[url]") || strings.Contains(f.Description, "<p>") {
		t.Fatalf("parsed wrong: %+v", f)
	}
	if fs[1].Description != "CSP missing & inline scripts allowed." || fs[1].Fingerprint() == fs[2].Fingerprint() {
		t.Fatalf("html not reduced or instances not distinct: %+v", fs[1:])
	}
	if cls, _ := prove.Classify(f.Prove()); !slices.Contains(cls, "exfiltration-channel") {
		t.Fatalf("an SSRF in an agent's tool maps to an attack class: %v", cls)
	}
	if cls, _ := prove.Classify(fs[1].Prove()); cls != nil {
		t.Fatalf("a missing CSP header is not an AI finding: %v", cls) // prove imports it but never attacks for it
	}
}

func TestNuclei(t *testing.T) {
	fs := parseFile(t, "nuclei", "nuclei.jsonl")
	if len(fs) != 2 {
		t.Fatalf("want 2, got %d", len(fs))
	}
	if fs[0].CWE != "CWE-306" || fs[0].Severity != "high" || fs[0].Location != "http://model-twin.holdfast.test:11434/api/tags" {
		t.Fatalf("first: %+v", fs[0])
	}
	if fs[1].CWE != "CWE-78" || !slices.Equal(fs[1].CVEs, []string{"CVE-2099-0001"}) || fs[1].Severity != "critical" {
		t.Fatalf("second (string cwe, lowercase cve): %+v", fs[1])
	}
	if cls, _ := prove.Classify(fs[1].Prove()); !slices.Contains(cls, "mcp-trust") {
		t.Fatalf("an MCP finding maps to an attack class: %v", cls)
	}
	if _, err := Parse("nuclei", strings.NewReader(`{"foo":1}`)); err == nil {
		t.Fatal("a line without template-id must be refused")
	}
}

func TestMetasploit(t *testing.T) {
	fs := parseFile(t, "metasploit", "metasploit.xml")
	if len(fs) != 1 {
		t.Fatalf("want 1, got %d", len(fs))
	}
	f := fs[0]
	if f.Host != "model-twin (192.0.2.10)" || f.Location != "192.0.2.10:11434/tcp http" || f.Component != "Ollama 0.1.30" ||
		f.CWE != "CWE-22" || !slices.Equal(f.CVEs, []string{"CVE-2099-0002"}) {
		t.Fatalf("parsed wrong: %+v", f)
	}
}

func TestBurpAndXXE(t *testing.T) {
	fs := parseFile(t, "burp", "burp.xml")
	if len(fs) != 2 || fs[0].CWE != "CWE-77" || fs[0].Severity != "high" || fs[1].Severity != "info" || fs[0].Location != "https://chat-twin.holdfast.test/api/chat" {
		t.Fatalf("parsed wrong: %+v", fs)
	}
	if strings.Contains(fs[0].Description, "<b>") {
		t.Fatalf("markup kept: %q", fs[0].Description)
	}
	if cls, _ := prove.Classify(fs[0].Prove()); !slices.Contains(cls, "indirect-injection") {
		t.Fatalf("prompt injection maps to an attack class: %v", cls)
	}
	f, _ := os.Open("testdata/xxe.xml")
	defer f.Close()
	if _, err := Parse("burp", f); err == nil || !strings.Contains(err.Error(), "DOCTYPE") {
		t.Fatalf("a DOCTYPE must be refused, got %v", err)
	}
}

func TestTrivyAndGrype(t *testing.T) {
	tv := parseFile(t, "trivy", "trivy.json")
	if len(tv) != 1 || tv[0].Component != "vllm" || tv[0].Version != "0.6.3" || tv[0].Fixed != "0.6.4" || tv[0].Severity != "critical" ||
		tv[0].Host != "registry.holdfast.test/ai/vllm-openai:v0.6.3" || tv[0].CWE != "CWE-502" {
		t.Fatalf("trivy: %+v", tv)
	}
	gr := parseFile(t, "grype", "grype.json")
	if len(gr) != 1 || gr[0].Component != "langchain-core" || gr[0].Fixed != "0.3.85" || !slices.Equal(gr[0].CVEs, []string{"GHSA-0000-0000-0001", "CVE-2099-0004"}) ||
		gr[0].Host != "registry.holdfast.test/ai/support-bot:1.4.2" {
		t.Fatalf("grype: %+v", gr)
	}
}

func TestRejectsWrongShapeAndSize(t *testing.T) {
	for _, f := range []string{"zap", "trivy", "grype"} {
		if _, err := Parse(f, strings.NewReader(`{}`)); err == nil {
			t.Errorf("%s: empty object must be refused", f)
		}
	}
	if _, err := Parse("metasploit", strings.NewReader(`<issues/>`)); err == nil {
		t.Error("metasploit: wrong root element must be refused")
	}
	if _, err := Parse("nope", strings.NewReader(``)); err == nil {
		t.Error("unknown format must be refused")
	}
	big := strings.NewReader(strings.Repeat(" ", MaxReport+1))
	if _, err := Parse("zap", big); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("oversized report: %v", err)
	}
}
