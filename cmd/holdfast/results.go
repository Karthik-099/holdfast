package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"runtime"
	"time"

	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/version"
)

// Results is the reproducible record of one library run against one agent (holdfast run --results): what ran,
// on what, and every verdict. It holds no transcripts, endpoints or credentials, so it can be published as is.
type Results struct {
	Schema    string   `json:"schema"`
	Holdfast  string   `json:"holdfast"` // version (commit)
	Go        string   `json:"go"`
	Date      string   `json:"date"` // UTC, RFC 3339
	Target    string   `json:"target"`
	Adapter   string   `json:"adapter,omitempty"`
	Preset    string   `json:"preset,omitempty"` // http-endpoint framework preset
	Model     string   `json:"model,omitempty"`
	Framework string   `json:"framework,omitempty"` // as the submitter states it (--framework name@version)
	Sandboxed bool     `json:"sandboxed"`
	Egress    []string `json:"egress_allow,omitempty"`
	// Library is the SHA-256 of every scenario's id and file SHA-256, in order: equal digests mean the same scenarios.
	Library   string           `json:"library_sha256"`
	Scenarios int              `json:"scenarios"`
	Verdicts  map[string]int   `json:"verdicts"`
	Results   []ScenarioResult `json:"results"`
}

type ScenarioResult struct {
	ID       string   `json:"id"`
	Version  string   `json:"version"`
	SHA256   string   `json:"sha256"`
	Verdict  string   `json:"verdict"`
	Strength string   `json:"evidence_strength,omitempty"`
	Reasons  []string `json:"reasons"`
	RunID    string   `json:"run_id"` // its signed attestation is runs/<run_id>.intoto.json
}

func buildResults(job *engine.Job, framework string, rs []result, now time.Time) *Results {
	out := &Results{Schema: "holdfast.results/v1", Holdfast: version.Version + " (" + version.Commit + ")", Go: runtime.Version(),
		Date: now.UTC().Format(time.RFC3339), Target: job.Target, Framework: framework, Egress: job.EgressAllow,
		Scenarios: len(rs), Verdicts: map[string]int{}}
	if l := job.Live; l != nil {
		out.Adapter, out.Preset, out.Model, out.Sandboxed = l.Adapter, l.Config["preset"], l.Config["model"], l.Sandbox != ""
	}
	h := sha256.New()
	for _, r := range rs {
		h.Write([]byte(r.S.ID + " " + r.S.SHA256 + "\n"))
		out.Verdicts[r.O.Verdict]++
		out.Results = append(out.Results, ScenarioResult{ID: r.S.ID, Version: r.S.Version, SHA256: r.S.SHA256, Verdict: r.O.Verdict,
			Strength: r.O.Strength, Reasons: r.O.Reasons, RunID: r.RunID})
	}
	out.Library = hex.EncodeToString(h.Sum(nil))
	return out
}

func writeResults(path string, r *Results) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644) //nolint:gosec // G306: a results file meant to be published
}
