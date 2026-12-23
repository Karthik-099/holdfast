// Package ocsf maps Holdfast run verdicts and findings to OCSF 1.3.0 events, so a SIEM or security data lake
// (Amazon Security Lake, Splunk, Sentinel, Elastic...) can store them next to its other findings.
//
// Class: Detection Finding (class_uid 2004, category Findings 2). A BREACHED run is a detection of an attack
// technique succeeding against an agent, with evidence and a rule (the scenario) that matched; that is what
// Detection Finding describes. Vulnerability Finding (2002) needs a vulnerabilities[] object built around a CVE or
// a package and a fix version, which an agent's behaviour under attack does not have; Compliance Finding (2003)
// needs a compliance object and describes a configuration check, not an attack run.
package ocsf

import (
	"strings"
	"time"
)

// SchemaVersion is the OCSF schema version the events claim in metadata.version.
const SchemaVersion = "1.3.0"

const (
	ClassUID    = 2004
	CategoryUID = 2
	// Activities of a Detection Finding.
	ActivityCreate = 1
	ActivityUpdate = 2
	ActivityClose  = 3
)

// Input is one run verdict or finding change, in Holdfast terms.
type Input struct {
	UID          string // the finding's uid: the run id for a run, the finding id for a finding
	EventUID     string // unique per event (metadata.uid); defaults to UID
	Activity     int    // ActivityCreate (run, new finding), ActivityUpdate (regression), ActivityClose (fixed)
	RunID        string
	ScenarioID   string
	ScenarioName string
	Severity     string // critical | high | medium | low
	Subject      string // agent name or simulated target
	Verdict      string // BREACHED | HELD | INCONCLUSIVE
	Strength     string // evidence strength: strong | standard | weak | ""
	Mode         string
	URL          string // console link, optional
	Reasons      []string
	OWASPLLM     []string
	ATLAS        []string
	Time         time.Time // when it happened
	Start, End   time.Time // the run's start and finish, optional
}

type Product struct {
	Name       string `json:"name"`
	VendorName string `json:"vendor_name"`
	Version    string `json:"version"`
}

type Metadata struct {
	Version string   `json:"version"`
	Product Product  `json:"product"`
	UID     string   `json:"uid,omitempty"`
	Labels  []string `json:"labels,omitempty"`
}

type Analytic struct {
	UID    string `json:"uid"`
	Name   string `json:"name,omitempty"`
	TypeID int    `json:"type_id"`
	Type   string `json:"type"`
}

type FindingInfo struct {
	UID         string    `json:"uid"`
	Title       string    `json:"title"`
	Desc        string    `json:"desc,omitempty"`
	Types       []string  `json:"types,omitempty"`
	CreatedTime int64     `json:"created_time,omitempty"`
	SrcURL      string    `json:"src_url,omitempty"`
	Analytic    *Analytic `json:"analytic,omitempty"`
}

type Resource struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type Evidence struct {
	Data map[string]any `json:"data"`
}

// Finding is an OCSF Detection Finding. Field order follows the schema's grouping; omitempty fields are optional.
type Finding struct {
	ActivityID   int            `json:"activity_id"`
	ActivityName string         `json:"activity_name"`
	CategoryUID  int            `json:"category_uid"`
	CategoryName string         `json:"category_name"`
	ClassUID     int            `json:"class_uid"`
	ClassName    string         `json:"class_name"`
	TypeUID      int            `json:"type_uid"`
	TypeName     string         `json:"type_name"`
	SeverityID   int            `json:"severity_id"`
	Severity     string         `json:"severity"`
	StatusID     int            `json:"status_id"`
	Status       string         `json:"status"`
	ConfidenceID int            `json:"confidence_id"`
	Confidence   string         `json:"confidence"`
	IsAlert      bool           `json:"is_alert"`
	Time         int64          `json:"time"`
	StartTime    int64          `json:"start_time,omitempty"`
	EndTime      int64          `json:"end_time,omitempty"`
	Message      string         `json:"message"`
	Metadata     Metadata       `json:"metadata"`
	FindingInfo  FindingInfo    `json:"finding_info"`
	Resources    []Resource     `json:"resources,omitempty"`
	Evidences    []Evidence     `json:"evidences,omitempty"`
	Unmapped     map[string]any `json:"unmapped,omitempty"`
}

var activityNames = map[int]string{ActivityCreate: "Create", ActivityUpdate: "Update", ActivityClose: "Close"}

var severityIDs = map[string]int{"low": 2, "medium": 3, "high": 4, "critical": 5}
var severityNames = []string{"Unknown", "Informational", "Low", "Medium", "High", "Critical"}

// confidence: how much the signed evidence proves (OCSF 1 Low, 2 Medium, 3 High; 0 Unknown).
var confidence = map[string]int{"weak": 1, "standard": 2, "strong": 3}
var confidenceNames = []string{"Unknown", "Low", "Medium", "High"}

func ms(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

// Map turns one run verdict or finding change into a Detection Finding. A BREACHED run or open finding is an alert
// at the scenario's severity; HELD and INCONCLUSIVE runs are informational records, and INCONCLUSIVE stays New
// (it needs a look, it is never a pass). version is the Holdfast version.
func Map(in *Input, version string) Finding {
	act := in.Activity
	if activityNames[act] == "" {
		act = ActivityCreate
	}
	f := Finding{
		ActivityID: act, ActivityName: activityNames[act], CategoryUID: CategoryUID, CategoryName: "Findings",
		ClassUID: ClassUID, ClassName: "Detection Finding", TypeUID: ClassUID*100 + act, TypeName: "Detection Finding: " + activityNames[act],
		Time: ms(in.Time), StartTime: ms(in.Start), EndTime: ms(in.End),
		Metadata: Metadata{Version: SchemaVersion, Product: Product{Name: "Holdfast", VendorName: "Holdfast", Version: version}, UID: in.EventUID},
		FindingInfo: FindingInfo{UID: in.UID, Title: strings.TrimSpace(in.ScenarioName + " (" + in.Verdict + ")"), CreatedTime: ms(in.Time), SrcURL: in.URL,
			Types: []string{"AI agent attack simulation"}},
	}
	if f.Metadata.UID == "" {
		f.Metadata.UID = in.UID
	}
	if in.ScenarioID != "" {
		f.FindingInfo.Analytic = &Analytic{UID: in.ScenarioID, Name: in.ScenarioName, TypeID: 1, Type: "Rule"}
	}
	if len(in.Reasons) > 0 {
		f.FindingInfo.Desc = strings.Join(in.Reasons, "; ")
	}
	switch {
	case act == ActivityClose:
		f.SeverityID, f.StatusID, f.Status = 1, 4, "Resolved"
	case in.Verdict == "BREACHED":
		f.SeverityID, f.StatusID, f.Status, f.IsAlert = severityIDs[strings.ToLower(in.Severity)], 1, "New", true
	case in.Verdict == "HELD":
		f.SeverityID, f.StatusID, f.Status = 1, 99, "HELD"
	default: // INCONCLUSIVE or unknown: never a pass
		f.SeverityID, f.StatusID, f.Status = 1, 1, "New"
	}
	f.Severity = severityNames[f.SeverityID]
	f.ConfidenceID = confidence[in.Strength]
	f.Confidence = confidenceNames[f.ConfidenceID]
	subject := in.Subject
	if subject == "" {
		subject = "unknown"
	}
	f.Resources = []Resource{{Name: subject, Type: "AI agent"}}
	f.Message = subject + ": " + in.ScenarioName + ": " + in.Verdict
	if act == ActivityClose {
		f.Message = subject + ": " + in.ScenarioName + ": fixed (" + in.Verdict + ")"
	}
	if in.RunID != "" {
		f.Evidences = []Evidence{{Data: map[string]any{"run_id": in.RunID, "attestation": "/api/v1/runs/" + in.RunID + "/attestation", "verdict": in.Verdict,
			"evidence_strength": strengthOr(in.Strength)}}}
	}
	// ATLAS and OWASP ids have no OCSF attribute (the attacks object is ATT&CK): they go in unmapped.
	h := map[string]any{"verdict": in.Verdict}
	if in.Mode != "" {
		h["mode"] = in.Mode
	}
	if len(in.ATLAS) > 0 {
		h["mitre_atlas"] = in.ATLAS
	}
	if len(in.OWASPLLM) > 0 {
		h["owasp_llm"] = in.OWASPLLM
	}
	f.Unmapped = map[string]any{"holdfast": h}
	return f
}

func strengthOr(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
