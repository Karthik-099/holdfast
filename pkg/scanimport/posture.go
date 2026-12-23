package scanimport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Cloud, Kubernetes, IaC and dependency posture reports: Prowler, Kubescape, Checkov, AWS Security Hub (ASFF), Snyk
// and Wiz. Only failing results become findings; passed, suppressed or resolved ones are left out, so a later
// import that no longer lists a finding marks it fixed. Host is the scope that was scanned (cloud account, cluster,
// repository or project) and Location the resource, so a finding can be tied to an attack-path step later.

// jsonList decodes either a JSON array or a single object into a slice.
func jsonList[T any](b []byte) ([]T, error) {
	if b = bytes.TrimSpace(b); len(b) > 0 && b[0] == '[' {
		var out []T
		err := json.Unmarshal(b, &out)
		return out, err
	}
	var one T
	if err := json.Unmarshal(b, &one); err != nil {
		return nil, err
	}
	return []T{one}, nil
}

// --- Prowler: prowler <provider> --output-formats json-ocsf (an array of OCSF Detection Findings) ---

func parseProwler(b []byte) ([]Finding, error) {
	var doc []struct {
		StatusCode string `json:"status_code"`
		Status     string `json:"status_detail"`
		Severity   string `json:"severity"`
		Metadata   struct {
			EventCode string `json:"event_code"`
		} `json:"metadata"`
		Info *struct {
			Title string `json:"title"`
			Desc  string `json:"desc"`
		} `json:"finding_info"`
		Resources []struct {
			UID  string `json:"uid"`
			Name string `json:"name"`
			Type string `json:"type"`
		} `json:"resources"`
		Cloud struct {
			Provider string `json:"provider"`
			Region   string `json:"region"`
			Account  struct {
				UID string `json:"uid"`
			} `json:"account"`
		} `json:"cloud"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	var out []Finding
	for i, d := range doc {
		if d.Info == nil {
			return nil, fmt.Errorf("item %d has no finding_info; is this --output-formats json-ocsf?", i)
		}
		if !strings.EqualFold(d.StatusCode, "FAIL") {
			continue
		}
		f := Finding{RuleID: d.Metadata.EventCode, Title: d.Info.Title, Severity: d.Severity, Host: strings.Trim(d.Cloud.Provider+":"+d.Cloud.Account.UID, ":"),
			Description: strings.TrimSpace(d.Status + " " + d.Info.Desc)}
		if len(d.Resources) > 0 {
			f.Location, f.Component = d.Resources[0].UID, d.Resources[0].Type
			if f.Location == "" {
				f.Location = d.Resources[0].Name
			}
		}
		out = append(out, f)
	}
	return out, nil
}

// --- Kubescape: kubescape scan --format json ---

func parseKubescape(b []byte) ([]Finding, error) {
	var doc struct {
		ClusterName    string `json:"clusterName"`
		SummaryDetails struct {
			Controls map[string]struct {
				ScoreFactor float64 `json:"scoreFactor"`
			} `json:"controls"`
		} `json:"summaryDetails"`
		Results *[]struct {
			ResourceID string `json:"resourceID"`
			Controls   []struct {
				ControlID string `json:"controlID"`
				Name      string `json:"name"`
				Status    struct {
					Status string `json:"status"`
				} `json:"status"`
			} `json:"controls"`
		} `json:"results"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if doc.Results == nil {
		return nil, errors.New(`expected Kubescape JSON with a "results" array`)
	}
	host := doc.ClusterName
	if host == "" {
		host = "kubernetes"
	}
	var out []Finding
	for _, r := range *doc.Results {
		kind := ""
		if parts := strings.Split(strings.Trim(r.ResourceID, "/"), "/"); len(parts) >= 2 {
			kind = parts[len(parts)-2] // .../namespace/Kind/name
		}
		for _, c := range r.Controls {
			if c.Status.Status != "failed" {
				continue
			}
			// kubescape's own bands: scoreFactor 9+ critical, 7+ high, 4+ medium, else low
			sev, sf := "low", doc.SummaryDetails.Controls[c.ControlID].ScoreFactor
			switch {
			case sf >= 9:
				sev = "critical"
			case sf >= 7:
				sev = "high"
			case sf >= 4:
				sev = "medium"
			}
			out = append(out, Finding{RuleID: c.ControlID, Title: c.Name, Severity: sev, Host: host, Location: r.ResourceID, Component: kind})
		}
	}
	return out, nil
}

// --- Checkov: checkov -o json (one framework is an object, several an array) ---

func parseCheckov(b []byte) ([]Finding, error) {
	type report struct {
		CheckType string `json:"check_type"`
		RepoID    string `json:"repo_id"`
		Results   *struct {
			Failed []struct {
				CheckID   string `json:"check_id"`
				CheckName string `json:"check_name"`
				Severity  string `json:"severity"`
				File      string `json:"file_path"`
				Lines     []int  `json:"file_line_range"`
				Resource  string `json:"resource"`
				Guideline string `json:"guideline"`
			} `json:"failed_checks"`
		} `json:"results"`
	}
	docs, err := jsonList[report](b)
	if err != nil {
		return nil, err
	}
	var out []Finding
	for _, d := range docs {
		if d.Results == nil {
			if d.CheckType == "" {
				return nil, errors.New(`expected Checkov JSON with "check_type" and "results"`)
			}
			continue // a framework with nothing to scan has an empty summary only
		}
		host := d.RepoID // checkov --repo-id; without it, reports of different repositories share one scope
		if host == "" {
			host = d.CheckType
		}
		for _, c := range d.Results.Failed {
			sev := c.Severity
			if sev == "" {
				sev = "medium" // open-source checkov leaves severity null; a failed policy is a real misconfiguration
			}
			loc := c.File
			if len(c.Lines) > 0 {
				loc += ":" + strconv.Itoa(c.Lines[0])
			}
			out = append(out, Finding{RuleID: c.CheckID, Title: c.CheckName, Severity: sev, Host: host, Location: loc, Component: c.Resource, Description: c.Guideline})
		}
	}
	return out, nil
}

// --- AWS Security Hub: aws securityhub get-findings (ASFF) ---

func parseASFF(b []byte) ([]Finding, error) {
	type asff struct {
		ID          string `json:"Id"`
		GeneratorID string `json:"GeneratorId"`
		AccountID   string `json:"AwsAccountId"`
		Title       string `json:"Title"`
		Description string `json:"Description"`
		RecordState string `json:"RecordState"`
		Severity    struct {
			Label string `json:"Label"`
		} `json:"Severity"`
		Workflow struct {
			Status string `json:"Status"`
		} `json:"Workflow"`
		Compliance struct {
			Status            string `json:"Status"`
			SecurityControlID string `json:"SecurityControlId"`
		} `json:"Compliance"`
		Resources []struct {
			Type string `json:"Type"`
			ID   string `json:"Id"`
		} `json:"Resources"`
		Vulnerabilities []struct {
			ID             string `json:"Id"`
			VulnerablePkgs []struct {
				Name    string `json:"Name"`
				Version string `json:"Version"`
				Fixed   string `json:"FixedInVersion"`
			} `json:"VulnerablePackages"`
		} `json:"Vulnerabilities"`
	}
	var doc struct {
		Findings *[]asff `json:"Findings"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	if doc.Findings == nil {
		return nil, errors.New(`expected ASFF JSON with a "Findings" array (aws securityhub get-findings)`)
	}
	var out []Finding
	for _, a := range *doc.Findings {
		if a.RecordState == "ARCHIVED" || a.Compliance.Status == "PASSED" || a.Workflow.Status == "RESOLVED" || a.Workflow.Status == "SUPPRESSED" {
			continue
		}
		f := Finding{RuleID: a.GeneratorID, Title: a.Title, Severity: a.Severity.Label, Host: a.AccountID, Description: a.Description}
		if a.Compliance.SecurityControlID != "" {
			f.RuleID = a.Compliance.SecurityControlID
		}
		if len(a.Resources) > 0 {
			f.Location, f.Component = a.Resources[0].ID, a.Resources[0].Type
		}
		for _, v := range a.Vulnerabilities {
			f.CVEs = append(f.CVEs, v.ID)
			if len(v.VulnerablePkgs) > 0 && f.Version == "" {
				p := v.VulnerablePkgs[0]
				f.Component, f.Version, f.Fixed = p.Name, p.Version, p.Fixed
			}
		}
		if f.RuleID == "" {
			f.RuleID = a.ID
		}
		out = append(out, f)
	}
	return out, nil
}

// --- Snyk: snyk test --json (one project is an object, --all-projects an array) ---

func parseSnyk(b []byte) ([]Finding, error) {
	type project struct {
		ProjectName string `json:"projectName"`
		TargetFile  string `json:"displayTargetFile"`
		Vulns       *[]struct {
			ID          string   `json:"id"`
			Title       string   `json:"title"`
			Severity    string   `json:"severity"`
			Package     string   `json:"packageName"`
			Version     string   `json:"version"`
			FixedIn     []string `json:"fixedIn"`
			Description string   `json:"description"`
			Identifiers struct {
				CVE []string `json:"CVE"`
				CWE []string `json:"CWE"`
			} `json:"identifiers"`
		} `json:"vulnerabilities"`
	}
	docs, err := jsonList[project](b)
	if err != nil {
		return nil, err
	}
	var out []Finding
	seen := map[string]bool{}
	for _, d := range docs {
		if d.Vulns == nil {
			return nil, errors.New(`expected snyk test --json output with a "vulnerabilities" array`)
		}
		for _, v := range *d.Vulns {
			f := Finding{RuleID: v.ID, Title: v.Title, Severity: v.Severity, Host: d.ProjectName, Location: d.TargetFile, Component: v.Package,
				Version: v.Version, Fixed: strings.Join(v.FixedIn, ", "), Description: v.Description, CVEs: v.Identifiers.CVE}
			if len(v.Identifiers.CWE) > 0 {
				f.CWE = v.Identifiers.CWE[0]
			}
			if k := f.Fingerprint(); !seen[k] { // snyk repeats a vulnerability once per dependency path
				seen[k] = true
				out = append(out, f)
			}
		}
	}
	return out, nil
}

// --- Wiz: the nodes of an issues or vulnerabilityFindings GraphQL query, as exported from the API ---
//
// Accepted shapes: the full GraphQL response {"data":{"issues":{"nodes":[...]}}} (or "vulnerabilityFindings"),
// {"nodes":[...]}, or a bare array of nodes. An issue node carries sourceRule{id,name}, severity, status,
// description and entitySnapshot{externalId,name,type,subscriptionExternalId}; a vulnerability node carries name
// (the CVE), detailedName (package), version, fixedVersion, severity, status and
// vulnerableAsset{id,name,type,subscriptionExternalId}.

type wizNode struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Severity    string `json:"severity"`
	Status      string `json:"status"`
	Description string `json:"description"`
	SourceRule  *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"sourceRule"`
	Entity *struct {
		ExternalID   string `json:"externalId"`
		Name         string `json:"name"`
		Type         string `json:"type"`
		Subscription string `json:"subscriptionExternalId"`
	} `json:"entitySnapshot"`
	Package string `json:"detailedName"`
	Version string `json:"version"`
	Fixed   string `json:"fixedVersion"`
	CVEDesc string `json:"CVEDescription"`
	Asset   *struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		Type         string `json:"type"`
		Subscription string `json:"subscriptionExternalId"`
	} `json:"vulnerableAsset"`
}

func parseWiz(b []byte) ([]Finding, error) {
	type conn struct {
		Nodes *[]wizNode `json:"nodes"`
	}
	var nodes []wizNode
	if t := bytes.TrimSpace(b); len(t) > 0 && t[0] == '[' {
		if err := json.Unmarshal(t, &nodes); err != nil {
			return nil, err
		}
	} else {
		var doc struct {
			conn
			Data struct {
				Issues conn `json:"issues"`
				Vulns  conn `json:"vulnerabilityFindings"`
			} `json:"data"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			return nil, err
		}
		for _, c := range []conn{doc.conn, doc.Data.Issues, doc.Data.Vulns} {
			if c.Nodes != nil {
				nodes = append(nodes, *c.Nodes...)
			}
		}
		if doc.Nodes == nil && doc.Data.Issues.Nodes == nil && doc.Data.Vulns.Nodes == nil {
			return nil, errors.New(`expected a Wiz export: {"data":{"issues":{"nodes":[...]}}}, {"nodes":[...]} or an array of issue or vulnerability nodes`)
		}
	}
	var out []Finding
	for _, n := range nodes {
		if st := strings.ToUpper(n.Status); st == "RESOLVED" || st == "REJECTED" {
			continue
		}
		f := Finding{RuleID: n.ID, Title: n.Name, Severity: n.Severity, Description: n.Description}
		switch {
		case n.SourceRule != nil:
			f.RuleID, f.Title = n.SourceRule.ID, n.SourceRule.Name
			if n.Entity != nil {
				f.Host, f.Location, f.Component = n.Entity.Subscription, n.Entity.ExternalID, n.Entity.Type
				if f.Location == "" {
					f.Location = n.Entity.Name
				}
			}
		case n.Asset != nil:
			f.RuleID, f.Title, f.Description = n.Name, n.Name+" in "+n.Package, n.CVEDesc
			f.Host, f.Location, f.Component, f.Version, f.Fixed = n.Asset.Subscription, n.Asset.Name, n.Package, n.Version, n.Fixed
			f.CVEs = []string{n.Name}
		default:
			return nil, fmt.Errorf("node %q is neither an issue (sourceRule) nor a vulnerability (vulnerableAsset)", n.ID)
		}
		out = append(out, f)
	}
	return out, nil
}
