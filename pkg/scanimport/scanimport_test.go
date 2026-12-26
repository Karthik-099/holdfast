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

func TestPostureFormats(t *testing.T) {
	pr := parseFile(t, "prowler", "prowler.ocsf.json")
	if len(pr) != 1 || pr[0].RuleID != "s3_bucket_public_access" || pr[0].Severity != "high" || pr[0].Host != "aws:000000000000" ||
		pr[0].Location != "arn:aws:s3:::acme-agent-memory" || pr[0].Component != "AwsS3Bucket" || strings.Contains(pr[0].Description, "<b>") {
		t.Fatalf("prowler (PASS dropped): %+v", pr)
	}
	ks := parseFile(t, "kubescape", "kubescape.json")
	if len(ks) != 2 || ks[0].RuleID != "C-0057" || ks[0].Severity != "high" || ks[0].Host != "twin-cluster" || ks[0].Component != "Deployment" ||
		ks[1].Severity != "low" || ks[1].Component != "Pod" {
		t.Fatalf("kubescape: %+v", ks)
	}
	ck := parseFile(t, "checkov", "checkov.json")
	if len(ck) != 1 || ck[0].RuleID != "CKV_AWS_20" || ck[0].Severity != "medium" || ck[0].Host != "acme/agent-infra" || ck[0].Location != "/s3.tf:4" ||
		ck[0].Component != "aws_s3_bucket.agent_memory" {
		t.Fatalf("checkov: %+v", ck)
	}
	as := parseFile(t, "asff", "asff.json")
	if len(as) != 2 || as[0].RuleID != "Lambda.1" || as[0].Severity != "critical" || as[0].Host != "000000000000" || as[0].Component != "AwsLambdaFunction" ||
		as[1].Component != "langchain" || as[1].Fixed != "0.2.5" || !slices.Equal(as[1].CVEs, []string{"CVE-2099-0005"}) {
		t.Fatalf("asff (resolved dropped): %+v", as)
	}
	sn := parseFile(t, "snyk", "snyk.json")
	if len(sn) != 1 || sn[0].CWE != "CWE-94" || sn[0].Host != "support-bot" || sn[0].Version != "0.0.300" || sn[0].Fixed != "0.0.312" {
		t.Fatalf("snyk (paths deduped): %+v", sn)
	}
	wz := parseFile(t, "wiz", "wiz.json")
	if len(wz) != 2 || wz[0].RuleID != "wc-id-1234" || wz[0].Location != "arn:aws:iam::000000000000:role/support-bot" || wz[0].Severity != "high" ||
		wz[1].Title != "CVE-2099-0007 in vllm" || wz[1].Component != "vllm" || wz[1].Host != "000000000000" {
		t.Fatalf("wiz: %+v", wz)
	}
	ms := parseFile(t, "modelscan", "modelscan.json")
	if len(ms) != 2 || ms[0].RuleID != "pickle-dangerous-import" || ms[0].Severity != "critical" || ms[0].CWE != "CWE-502" ||
		ms[0].Location != "models/support-classifier.pkl" || ms[0].Host != "acme-support-models" || !strings.Contains(ms[0].Description, "Fix: Do not load") || ms[1].Severity != "info" {
		t.Fatalf("modelscan: %+v", ms)
	}
	for _, f := range []string{"prowler", "kubescape", "checkov", "asff", "snyk", "wiz", "modelscan"} {
		if _, err := Parse(f, strings.NewReader(`{}`)); err == nil {
			t.Errorf("%s: empty object must be refused", f)
		}
	}
	if _, err := Parse("prowler", strings.NewReader(`[{"status_code":"FAIL"}]`)); err == nil {
		t.Error("prowler: non-OCSF items must be refused")
	}
}

func TestParseRefusesNodeFlood(t *testing.T) {
	flood := "[" + strings.Repeat("{},", MaxNodes) + "{}]" // 1.5 MB that would decode into a struct per element
	for _, f := range []string{"sarif", "wiz", "prowler", "checkov"} {
		if _, err := Parse(f, strings.NewReader(flood)); err == nil || !strings.Contains(err.Error(), "objects and arrays") {
			t.Fatalf("%s: %v", f, err)
		}
	}
	if _, err := Parse("burp", strings.NewReader("<issues>"+strings.Repeat("<issue/>", MaxNodes)+"</issues>")); err == nil {
		t.Fatal("burp element flood accepted")
	}
	if n := nodes([]byte(`{"a":"{[\"{"}`), false); n != 1 {
		t.Fatalf("braces inside strings counted: %d", n)
	}
}
