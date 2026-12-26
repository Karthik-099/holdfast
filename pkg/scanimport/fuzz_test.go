package scanimport

import (
	"bytes"
	"os"
	"regexp"
	"slices"
	"testing"
)

var cweForm = regexp.MustCompile(`^CWE-[1-9]\d{0,4}$`)

// FuzzParse: scanner reports are uploaded by users and produced by tools that read attacker-controlled targets.
func FuzzParse(f *testing.F) {
	for i, name := range []string{"zap.json", "nuclei.jsonl", "metasploit.xml", "burp.xml", "trivy.json", "grype.json", "../../prove/testdata/review.sarif", "prowler.ocsf.json", "kubescape.json", "checkov.json", "asff.json", "snyk.json", "wiz.json", "modelscan.json"} {
		b, err := os.ReadFile("testdata/" + name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(uint8(i), b)
	}
	if b, err := os.ReadFile("testdata/xxe.xml"); err == nil {
		f.Add(uint8(2), b)
		f.Add(uint8(3), b)
	}
	f.Add(uint8(6), []byte(`{"runs":[{"results":[{"ruleId":"<b>x</b>","message":{"text":""}}]}]}`))
	f.Add(uint8(0), []byte{})
	f.Fuzz(func(t *testing.T, format uint8, b []byte) {
		fm := Formats[int(format)%len(Formats)]
		out, err := Parse(fm, bytes.NewReader(b))
		if err != nil {
			return
		}
		if len(out) > MaxFindings {
			t.Fatalf("%d findings past the cap", len(out))
		}
		for _, x := range out {
			capped := map[string]int{"title": len(x.Title) - 300, "description": len(x.Description) - 4000, "rule": len(x.RuleID) - 500,
				"host": len(x.Host) - 500, "location": len(x.Location) - 500, "component": len(x.Component) - 500, "version": len(x.Version) - 500, "fixed": len(x.Fixed) - 500}
			for field, over := range capped {
				if over > len("…") {
					t.Fatalf("%s: %s is %d bytes past its cap", fm, field, over)
				}
			}
			if x.Tool != fm || !slices.Contains([]string{"critical", "high", "medium", "low", "info"}, x.Severity) {
				t.Fatalf("tool %q severity %q", x.Tool, x.Severity)
			}
			if x.CWE != "" && !cweForm.MatchString(x.CWE) {
				t.Fatalf("CWE %q", x.CWE)
			}
			for _, c := range x.CVEs {
				if len(c) >= 40 {
					t.Fatalf("CVE %q", c)
				}
			}
			_ = x.Prove()
		}
	})
}
