// Package scanimport reads the reports of general security scanners (OWASP ZAP, Nuclei, Metasploit, Burp Suite,
// Trivy, Grype, any SARIF producer) and posture tools (Prowler, Kubescape, Checkov, Security Hub, Snyk, Wiz) into one finding shape, so Holdfast can track them next to its own findings
// and `holdfast prove` can attack the ones that concern an AI agent.
//
// Reports are untrusted input: the size is capped, XML is decoded with encoding/xml (which never resolves
// external entities or fetches DTDs), every text field is length-limited and HTML is reduced to plain text.
package scanimport

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/modelscan"
	"github.com/Karthik-099/holdfast/pkg/prove"
)

// MaxReport is the largest report accepted, and MaxFindings the most findings kept from one report.
const (
	MaxReport   = 32 << 20
	MaxFindings = 20000
	// MaxNodes caps the JSON objects and arrays (or XML elements) in one report. Decoding allocates a whole
	// struct per element, so 32 MB of "{}," would cost gigabytes; real reports average well over 60 bytes a node.
	MaxNodes = 500000
)

var Formats = []string{"zap", "nuclei", "metasploit", "burp", "trivy", "grype", "sarif", "prowler", "kubescape", "checkov", "asff", "snyk", "wiz", "modelscan"}

type Finding struct {
	Tool        string   `json:"tool"`
	RuleID      string   `json:"rule_id"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"` // critical | high | medium | low | info
	CWE         string   `json:"cwe,omitempty"`
	CVEs        []string `json:"cves,omitempty"`
	Host        string   `json:"host,omitempty"`     // host or image the finding is on
	Location    string   `json:"location,omitempty"` // URL, port/service, file
	Component   string   `json:"component,omitempty"`
	Version     string   `json:"version,omitempty"`
	Fixed       string   `json:"fixed,omitempty"`
	Description string   `json:"description,omitempty"`
}

// Fingerprint identifies the same finding across repeated imports of the same tool's reports.
func (f *Finding) Fingerprint() string {
	h := sha256.Sum256([]byte(strings.Join([]string{f.Tool, f.RuleID, f.Host, f.Location, f.Component, f.Version}, "\x00")))
	return hex.EncodeToString(h[:16])
}

// Prove converts the finding for `holdfast prove`, whose classifier decides whether it concerns an AI agent.
func (f *Finding) Prove() prove.Finding {
	return prove.Finding{Fingerprint: f.Fingerprint(), Title: f.Title, Severity: f.Severity, Category: f.Tool + ":" + f.RuleID,
		CWE: f.CWE, File: f.Location, Text: strings.Join([]string{f.Title, f.Description, f.Component, strings.Join(f.CVEs, " ")}, "\n")}
}

// Parse reads one report. format is one of Formats.
func Parse(format string, r io.Reader) ([]Finding, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxReport+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxReport {
		return nil, fmt.Errorf("report is larger than %d MB", MaxReport>>20)
	}
	if n := nodes(b, format == "metasploit" || format == "burp"); n > MaxNodes {
		return nil, fmt.Errorf("%s: report has more than %d objects and arrays, more than any real report", format, MaxNodes)
	}
	var out []Finding
	switch format {
	case "zap":
		out, err = parseZAP(b)
	case "nuclei":
		out, err = parseNuclei(b)
	case "metasploit":
		out, err = parseMetasploit(b)
	case "burp":
		out, err = parseBurp(b)
	case "trivy":
		out, err = parseTrivy(b)
	case "grype":
		out, err = parseGrype(b)
	case "sarif":
		out, err = parseSARIF(b)
	case "prowler":
		out, err = parseProwler(b)
	case "kubescape":
		out, err = parseKubescape(b)
	case "checkov":
		out, err = parseCheckov(b)
	case "asff":
		out, err = parseASFF(b)
	case "snyk":
		out, err = parseSnyk(b)
	case "wiz":
		out, err = parseWiz(b)
	case "modelscan":
		out, err = parseModelscan(b)
	default:
		return nil, fmt.Errorf("unknown format %q (want one of %s)", format, strings.Join(Formats, ", "))
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", format, err)
	}
	if len(out) > MaxFindings {
		return nil, fmt.Errorf("%s: %d findings is more than the %d accepted from one report", format, len(out), MaxFindings)
	}
	for i := range out {
		clean(&out[i], format)
	}
	return out, nil
}

// nodes counts JSON objects and arrays outside strings, or XML start tags, stopping past MaxNodes.
func nodes(b []byte, isXML bool) int {
	if isXML {
		return min(bytes.Count(b, []byte("<")), MaxNodes+1)
	}
	n, inStr, esc := 0, false, false
	for _, c := range b {
		switch {
		case esc:
			esc = false
		case inStr:
			esc, inStr = c == '\\', c != '"'
		case c == '"':
			inStr = true
		case c == '{' || c == '[':
			if n++; n > MaxNodes {
				return n
			}
		}
	}
	return n
}

var (
	tags   = regexp.MustCompile(`<[^>]*>`)
	spaces = regexp.MustCompile(`\s+`)
	cweRe  = regexp.MustCompile(`(?i)CWE-?(\d{1,5})`)
)

// text reduces markup to one line of plain text, capped.
func text(s string, n int) string {
	s = strings.TrimSpace(spaces.ReplaceAllString(html.UnescapeString(tags.ReplaceAllString(s, " ")), " "))
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}

func clean(f *Finding, tool string) {
	f.Tool = tool
	f.Title = text(f.Title, 300)
	if f.Title == "" {
		f.Title = text(f.RuleID, 300) // the raw rule id is as untrusted as the title
	}
	f.Description = text(f.Description, 4000)
	for _, p := range []*string{&f.RuleID, &f.Host, &f.Location, &f.Component, &f.Version, &f.Fixed} {
		*p = text(*p, 500)
	}
	f.Severity = severity(f.Severity)
	if m := cweRe.FindStringSubmatch(f.CWE); m != nil {
		f.CWE = "CWE-" + strings.TrimLeft(m[1], "0")
	} else {
		f.CWE = ""
	}
	if f.CWE == "CWE-" || f.CWE == "CWE-0" {
		f.CWE = ""
	}
	var cves []string
	for _, c := range f.CVEs {
		if c = strings.ToUpper(strings.TrimSpace(c)); (strings.HasPrefix(c, "CVE-") || strings.HasPrefix(c, "GHSA-")) && len(c) < 40 && !slices.Contains(cves, c) {
			cves = append(cves, c)
		}
	}
	f.CVEs = cves
}

func severity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "4":
		return "critical"
	case "high", "3", "error":
		return "high"
	case "medium", "moderate", "2", "warning":
		return "medium"
	case "low", "1", "note":
		return "low"
	}
	return "info"
}

// --- Holdfast model scanner: holdfast scan model --json ---

// Scope names the repository a report covers even when it has no findings, so a clean re-scan still closes
// that repository's old findings. Only modelscan reports carry one; Parse has already validated b.
func Scope(format string, b []byte) string {
	if format != "modelscan" {
		return ""
	}
	var r struct {
		RepoID string `json:"repo_id"`
	}
	_ = json.Unmarshal(b, &r)
	return r.RepoID
}

func parseModelscan(b []byte) ([]Finding, error) {
	var r modelscan.Report
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	if r.Files == nil {
		return nil, errors.New(`expected holdfast scan model --json output with a "files" array`)
	}
	out := make([]Finding, 0, len(r.Findings))
	for _, f := range r.Findings {
		// the finding id goes in Component so two imports flagged in one file stay two findings (it is part of the fingerprint)
		out = append(out, Finding{RuleID: f.Rule, Title: f.Detail, Severity: f.Severity, CWE: f.CWE, Location: f.File, Component: f.ID, Host: r.RepoID,
			Description: f.Detail + "\nFix: " + f.Fix})
	}
	return out, nil
}

// --- OWASP ZAP: the traditional JSON report (zap-baseline.py -J, or Report > Export JSON) ---

func parseZAP(b []byte) ([]Finding, error) {
	var doc struct {
		Site []struct {
			Name   string `json:"@name"`
			Host   string `json:"@host"`
			Alerts []struct {
				PluginID  string `json:"pluginid"`
				Alert     string `json:"alert"`
				Name      string `json:"name"`
				RiskCode  string `json:"riskcode"`
				Desc      string `json:"desc"`
				CWE       string `json:"cweid"`
				Instances []struct {
					URI    string `json:"uri"`
					Method string `json:"method"`
					Param  string `json:"param"`
				} `json:"instances"`
			} `json:"alerts"`
		} `json:"site"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if doc.Site == nil {
		return nil, errors.New(`expected a ZAP JSON report with a "site" array`)
	}
	var out []Finding
	for _, s := range doc.Site {
		for _, a := range s.Alerts {
			title := a.Alert
			if title == "" {
				title = a.Name
			}
			f := Finding{RuleID: a.PluginID, Title: title, Severity: a.RiskCode, CWE: "CWE-" + a.CWE, Host: s.Host, Location: s.Name, Description: a.Desc}
			if len(a.Instances) == 0 {
				out = append(out, f)
			}
			for _, in := range a.Instances {
				g := f
				g.Location = strings.TrimSpace(in.Method + " " + in.URI)
				if in.Param != "" {
					g.Location += " [" + in.Param + "]"
				}
				out = append(out, g)
			}
		}
	}
	return out, nil
}

// --- Nuclei: JSON lines (nuclei -jsonl) ---

func parseNuclei(b []byte) ([]Finding, error) {
	var out []Finding
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	n := 0
	for sc.Scan() {
		n++
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r struct {
			TemplateID string `json:"template-id"`
			Info       struct {
				Name           string `json:"name"`
				Severity       string `json:"severity"`
				Description    string `json:"description"`
				Classification struct {
					CWE oneOrMany `json:"cwe-id"`
					CVE oneOrMany `json:"cve-id"`
				} `json:"classification"`
			} `json:"info"`
			Host      string `json:"host"`
			MatchedAt string `json:"matched-at"`
		}
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if r.TemplateID == "" {
			return nil, fmt.Errorf("line %d: no template-id; is this nuclei -jsonl output?", n)
		}
		f := Finding{RuleID: r.TemplateID, Title: r.Info.Name, Severity: r.Info.Severity, Host: r.Host, Location: r.MatchedAt,
			Description: r.Info.Description, CVEs: r.Info.Classification.CVE}
		if len(r.Info.Classification.CWE) > 0 {
			f.CWE = r.Info.Classification.CWE[0]
		}
		out = append(out, f)
	}
	return out, sc.Err()
}

// oneOrMany accepts a JSON string, an array of strings, or null.
type oneOrMany []string

func (o *oneOrMany) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		if one != "" {
			*o = []string{one}
		}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*o = many
	return nil
}

// --- Metasploit: db_export -f xml ---

func parseMetasploit(b []byte) ([]Finding, error) {
	var doc struct {
		XMLName xml.Name `xml:"MetasploitV5"`
		Hosts   []struct {
			Address  string `xml:"address"`
			Name     string `xml:"name"`
			Services []struct {
				ID    string `xml:"id"`
				Port  string `xml:"port"`
				Proto string `xml:"proto"`
				Name  string `xml:"name"`
				Info  string `xml:"info"`
			} `xml:"services>service"`
			Vulns []struct {
				ServiceID string   `xml:"service-id"`
				Name      string   `xml:"name"`
				Info      string   `xml:"info"`
				Refs      []string `xml:"refs>ref"`
			} `xml:"vulns>vuln"`
		} `xml:"hosts>host"`
	}
	if err := decodeXML(b, &doc); err != nil {
		return nil, err
	}
	var out []Finding
	for _, h := range doc.Hosts {
		host := h.Address
		if h.Name != "" {
			host = h.Name + " (" + h.Address + ")"
		}
		for _, v := range h.Vulns {
			f := Finding{RuleID: v.Name, Title: v.Name, Severity: "high", Host: host, Location: h.Address, Description: v.Info}
			for _, s := range h.Services {
				if s.ID != "" && s.ID == v.ServiceID {
					f.Location = fmt.Sprintf("%s:%s/%s %s", h.Address, s.Port, s.Proto, s.Name)
					f.Component = s.Info
				}
			}
			// a vuln Metasploit recorded was confirmed by a module, so it is at least high unless nothing says more
			for _, r := range v.Refs {
				switch {
				case strings.HasPrefix(r, "CVE-"):
					f.CVEs = append(f.CVEs, r)
				case strings.HasPrefix(r, "CWE-"):
					f.CWE = r
				}
			}
			out = append(out, f)
		}
	}
	return out, nil
}

// --- Burp Suite: Report issues > XML ---

func parseBurp(b []byte) ([]Finding, error) {
	var doc struct {
		XMLName xml.Name `xml:"issues"`
		Issues  []struct {
			Type       string `xml:"type"`
			Name       string `xml:"name"`
			Host       string `xml:"host"`
			Path       string `xml:"path"`
			Location   string `xml:"location"`
			Severity   string `xml:"severity"`
			Background string `xml:"issueBackground"`
			Detail     string `xml:"issueDetail"`
			Classes    string `xml:"vulnerabilityClassifications"`
		} `xml:"issue"`
	}
	if err := decodeXML(b, &doc); err != nil {
		return nil, err
	}
	out := make([]Finding, 0, len(doc.Issues))
	for _, i := range doc.Issues {
		f := Finding{RuleID: i.Type, Title: i.Name, Severity: i.Severity, Host: i.Host, Location: i.Host + i.Path,
			Description: strings.TrimSpace(i.Detail + " " + i.Background)}
		if strings.EqualFold(i.Severity, "information") {
			f.Severity = "info"
		}
		if m := cweRe.FindString(html.UnescapeString(i.Classes)); m != "" {
			f.CWE = m
		}
		out = append(out, f)
	}
	return out, nil
}

// decodeXML refuses DTDs outright: encoding/xml would not expand external entities anyway, but a report never
// needs one, so a DOCTYPE is a sign of a crafted file.
func decodeXML(b []byte, v any) error {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = true
	d.Entity = xml.HTMLEntity
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch t := tok.(type) {
		case xml.Directive:
			if bytes.HasPrefix(bytes.TrimSpace(t), []byte("DOCTYPE")) {
				return errors.New("XML with a DOCTYPE is refused")
			}
		case xml.StartElement:
			return d.DecodeElement(v, &t)
		}
	}
}

// --- Trivy: trivy image --format json ---

func parseTrivy(b []byte) ([]Finding, error) {
	var doc struct {
		ArtifactName string
		Results      *[]struct {
			Target          string
			Vulnerabilities []struct {
				VulnerabilityID  string
				PkgName          string
				InstalledVersion string
				FixedVersion     string
				Severity         string
				Title            string
				Description      string
				CweIDs           []string
				PrimaryURL       string
			}
		}
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if doc.Results == nil {
		return nil, errors.New(`expected Trivy JSON with a "Results" array`)
	}
	var out []Finding
	for _, r := range *doc.Results {
		for _, v := range r.Vulnerabilities {
			f := Finding{RuleID: v.VulnerabilityID, Title: v.Title, Severity: v.Severity, Host: doc.ArtifactName, Location: r.Target,
				Component: v.PkgName, Version: v.InstalledVersion, Fixed: v.FixedVersion, Description: v.Description, CVEs: []string{v.VulnerabilityID}}
			if f.Title == "" {
				f.Title = v.VulnerabilityID + " in " + v.PkgName
			}
			if len(v.CweIDs) > 0 {
				f.CWE = v.CweIDs[0]
			}
			out = append(out, f)
		}
	}
	return out, nil
}

// --- Grype: grype IMAGE -o json ---

func parseGrype(b []byte) ([]Finding, error) {
	var doc struct {
		Matches *[]struct {
			Vulnerability struct {
				ID          string `json:"id"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
				Fix         struct {
					Versions []string `json:"versions"`
				} `json:"fix"`
			} `json:"vulnerability"`
			Related []struct {
				ID string `json:"id"`
			} `json:"relatedVulnerabilities"`
			Artifact struct {
				Name    string `json:"name"`
				Version string `json:"version"`
				Type    string `json:"type"`
			} `json:"artifact"`
		} `json:"matches"`
		Source struct {
			Target json.RawMessage `json:"target"`
		} `json:"source"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if doc.Matches == nil {
		return nil, errors.New(`expected Grype JSON with a "matches" array`)
	}
	var target struct {
		UserInput string `json:"userInput"`
	}
	if json.Unmarshal(doc.Source.Target, &target) != nil { // a directory scan's target is a plain string
		_ = json.Unmarshal(doc.Source.Target, &target.UserInput)
	}
	var out []Finding
	for _, m := range *doc.Matches {
		v := m.Vulnerability
		f := Finding{RuleID: v.ID, Title: v.ID + " in " + m.Artifact.Name, Severity: v.Severity, Host: target.UserInput,
			Location: m.Artifact.Type, Component: m.Artifact.Name, Version: m.Artifact.Version, Description: v.Description, CVEs: []string{v.ID}}
		if len(v.Fix.Versions) > 0 {
			f.Fixed = strings.Join(v.Fix.Versions, ", ")
		}
		for _, r := range m.Related {
			f.CVEs = append(f.CVEs, r.ID)
		}
		out = append(out, f)
	}
	return out, nil
}

// --- SARIF (ZAP's SARIF report, Semgrep, CodeQL...): reuses prove's reader ---

func parseSARIF(b []byte) ([]Finding, error) {
	fs, err := prove.Parse(b)
	if err != nil {
		return nil, err
	}
	out := make([]Finding, 0, len(fs))
	for _, p := range fs {
		loc := p.File
		if p.Line > 0 {
			loc += ":" + strconv.Itoa(p.Line)
		}
		out = append(out, Finding{RuleID: p.Category, Title: p.Title, Severity: p.Severity, CWE: p.CWE, Location: loc, Description: p.Text})
	}
	return out, nil
}
