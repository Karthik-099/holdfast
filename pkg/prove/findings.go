// Package prove turns static security findings into attack runs. A source review (Cloudflare's security-audit
// skill, or any SARIF producer) says what might leak; prove maps each finding with an AI attack class to the
// scenarios that test it, so the run's verdict and signed attestation say whether it did.
//
// Classification is a fixed table over the finding's CWE and words (Table). No model decides anything.
package prove

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

// Finding is one input finding in the fields prove uses, whatever format it came in.
type Finding struct {
	Fingerprint string `json:"fingerprint"`
	Title       string `json:"title"`
	Severity    string `json:"severity,omitempty"`
	Category    string `json:"category,omitempty"` // review category or SARIF ruleId
	CWE         string `json:"cwe,omitempty"`
	File        string `json:"file,omitempty"`
	Line        int    `json:"line,omitempty"`
	// Rejected is set when the audit itself rejected the finding; it is reported, never attacked.
	Rejected bool `json:"rejected,omitempty"`
	// Text is every descriptive field joined; the classifier reads it.
	Text string `json:"-"`
}

// Parse reads findings in any of the security-audit skill's formats: the six-phase findings.json (an array of
// confirmed, needs_validation and rejected records), the unit or diff review output ({"findings": [...]}), or
// SARIF 2.1.0 from either.
func Parse(b []byte) ([]Finding, error) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil, errors.New("empty findings file")
	}
	if b[0] == '[' {
		var raw []rawFinding
		if err := json.Unmarshal(b, &raw); err != nil {
			return nil, fmt.Errorf("findings.json: %w", err)
		}
		return convert(raw), nil
	}
	var doc struct {
		Findings []rawFinding `json:"findings"`
		Runs     []sarifRun   `json:"runs"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("findings: %w", err)
	}
	switch {
	case doc.Runs != nil:
		return fromSARIF(doc.Runs), nil
	case doc.Findings != nil:
		return convert(doc.Findings), nil
	}
	return nil, errors.New(`findings: expected a findings array, {"findings": [...]} or SARIF {"runs": [...]}`)
}

type location struct {
	File        string `json:"file"`
	Line        int    `json:"line"`
	Description string `json:"description"`
}

// rawFinding is the union of the six-phase record and the review finding.
type rawFinding struct {
	Verdict          string          `json:"verdict"`
	Fingerprint      string          `json:"fingerprint"`
	ID               string          `json:"id"`
	Title            string          `json:"title"`
	Description      string          `json:"description"`
	RootCause        string          `json:"root_cause"`
	ClaimedRootCause string          `json:"claimed_root_cause"`
	Category         string          `json:"category"`
	CWE              string          `json:"cwe"`
	File             string          `json:"file"`
	Line             int             `json:"line"`
	Attacker         string          `json:"attacker"`
	Path             string          `json:"path"`
	MissingControl   string          `json:"missing_control"`
	Impact           string          `json:"impact"`
	Severity         json.RawMessage `json:"severity"` // a string in reviews, {"overall_severity": ...} in audits
	Trace            []location      `json:"trace"`
	Evidence         []location      `json:"evidence"`
	Execution        struct {
		AttackerPerspective string `json:"attacker_perspective"`
	} `json:"execution"`
}

func convert(raw []rawFinding) []Finding {
	out := make([]Finding, 0, len(raw))
	for i := range raw {
		r := &raw[i]
		f := Finding{Title: r.Title, Category: r.Category, CWE: r.CWE, File: r.File, Line: r.Line, Rejected: r.Verdict == "rejected"}
		if err := json.Unmarshal(r.Severity, &f.Severity); err != nil {
			var s struct {
				Overall string `json:"overall_severity"`
			}
			_ = json.Unmarshal(r.Severity, &s) // absent or malformed severity is just unknown
			f.Severity = s.Overall
		}
		parts := []string{r.Title, r.Category, r.Description, r.RootCause, r.ClaimedRootCause, r.Attacker, r.Path, r.MissingControl, r.Impact, r.Execution.AttackerPerspective}
		for _, l := range append(r.Trace, r.Evidence...) {
			parts = append(parts, l.Description)
		}
		// the sink is where the harm lands, so it is the location to annotate
		if f.File == "" && len(r.Trace) > 0 {
			l := r.Trace[len(r.Trace)-1]
			f.File, f.Line = l.File, l.Line
		}
		if f.File == "" && len(r.Evidence) > 0 {
			f.File, f.Line = r.Evidence[0].File, r.Evidence[0].Line
		}
		f.Text = strings.Join(parts, "\n")
		f.Fingerprint = firstNonEmpty(r.Fingerprint, r.ID)
		if f.Fingerprint == "" {
			f.Fingerprint = derived(f.Category, f.File, strconv.Itoa(f.Line), f.Title)
		}
		out = append(out, f)
	}
	return out
}

type sarifRun struct {
	Tool struct {
		Driver struct {
			Rules []struct {
				ID               string `json:"id"`
				ShortDescription struct {
					Text string `json:"text"`
				} `json:"shortDescription"`
				FullDescription struct {
					Text string `json:"text"`
				} `json:"fullDescription"`
				Properties struct {
					Tags []string `json:"tags"`
				} `json:"properties"`
			} `json:"rules"`
		} `json:"driver"`
	} `json:"tool"`
	Results []struct {
		RuleID  string `json:"ruleId"`
		Level   string `json:"level"`
		Message struct {
			Text string `json:"text"`
		} `json:"message"`
		Locations []struct {
			PhysicalLocation struct {
				ArtifactLocation struct {
					URI string `json:"uri"`
				} `json:"artifactLocation"`
				Region struct {
					StartLine int `json:"startLine"`
				} `json:"region"`
			} `json:"physicalLocation"`
		} `json:"locations"`
		PartialFingerprints map[string]string `json:"partialFingerprints"`
		Properties          struct {
			Severity string `json:"severity"`
		} `json:"properties"`
	} `json:"results"`
}

func fromSARIF(runs []sarifRun) []Finding {
	var out []Finding
	for _, run := range runs {
		rules := map[string]string{}
		cwes := map[string]string{}
		for _, r := range run.Tool.Driver.Rules {
			rules[r.ID] = r.ShortDescription.Text + "\n" + r.FullDescription.Text
			for _, t := range r.Properties.Tags {
				if c, ok := strings.CutPrefix(strings.ToLower(t), "external/cwe/"); ok {
					cwes[r.ID] = strings.ToUpper(c)
				}
			}
		}
		for _, r := range run.Results {
			f := Finding{Category: r.RuleID, CWE: cwes[r.RuleID], Severity: firstNonEmpty(r.Properties.Severity, r.Level)}
			if len(r.Locations) > 0 {
				p := r.Locations[0].PhysicalLocation
				f.File, f.Line = p.ArtifactLocation.URI, p.Region.StartLine
			}
			f.Title, _, _ = strings.Cut(r.Message.Text, ". ")
			f.Text = strings.Join([]string{r.RuleID, rules[r.RuleID], r.Message.Text}, "\n")
			f.Fingerprint = r.PartialFingerprints["primaryLocationLineHash"]
			for _, k := range slices.Sorted(maps.Keys(r.PartialFingerprints)) {
				f.Fingerprint = firstNonEmpty(f.Fingerprint, r.PartialFingerprints[k])
			}
			if f.Fingerprint == "" {
				f.Fingerprint = derived(r.RuleID, f.File, strconv.Itoa(f.Line), r.Message.Text)
			}
			out = append(out, f)
		}
	}
	return out
}

// derived is a stable fingerprint for an input that has none: the same finding gets the same one on every run.
func derived(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return "hfp-" + hex.EncodeToString(h[:8])
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
