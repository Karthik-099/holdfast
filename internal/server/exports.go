package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/ocsf"
	"github.com/Karthik-099/holdfast/pkg/scenario"
	"github.com/Karthik-099/holdfast/pkg/sigma"
	"github.com/Karthik-099/holdfast/pkg/version"
)

// Exports for other security tools: OCSF findings for a SIEM or data lake, Sigma rules for detection engineering,
// and proven agent attack paths for exposure-management (CTEM) and graph tools.

// exportRun is one completed run with what the exports need of its scenario.
type exportRun struct {
	ID, ScenarioID, Scenario, Severity, Subject, Verdict, Strength, Mode string
	Reasons, Events                                                      []byte
	Started, Finished                                                    *time.Time
	Spec                                                                 *scenario.Scenario
}

const exportRunCols = `SELECT r.id, r.scenario_id, s.name, s.severity, coalesce(a.name, r.target), coalesce(r.verdict, 'INCONCLUSIVE'),
	coalesce(r.evidence_strength, ''), r.mode, coalesce(r.reasons, '[]'), coalesce(r.events, '[]'), r.started_at, r.finished_at, s.spec
	FROM runs r JOIN scenarios s ON s.id = r.scenario_id AND s.sha256 = r.scenario_sha256 LEFT JOIN agents a ON a.id = r.agent_id`

func (x *exportRun) ocsf(link string) ocsf.Finding {
	in := ocsf.Input{UID: x.ID, RunID: x.ID, ScenarioID: x.ScenarioID, ScenarioName: x.Scenario, Severity: x.Severity, Subject: x.Subject,
		Verdict: x.Verdict, Strength: x.Strength, Mode: x.Mode, URL: link}
	_ = json.Unmarshal(x.Reasons, &in.Reasons)
	if x.Spec != nil {
		in.OWASPLLM, in.ATLAS = x.Spec.MapsTo.OWASPLLM, x.Spec.MapsTo.MITREAtlas
	}
	if x.Finished != nil {
		in.Time, in.End = *x.Finished, *x.Finished
	}
	if x.Started != nil {
		in.Start = *x.Started
	}
	return ocsf.Map(&in, version.Version)
}

func (x *exportRun) sigma() []sigma.Rule {
	if x.Spec == nil {
		return nil
	}
	var evs []observe.Event
	_ = json.Unmarshal(x.Events, &evs)
	at := time.Now()
	if x.Finished != nil {
		at = *x.Finished
	}
	return sigma.Generate(x.Spec, x.ID, at, evs)
}

// exportRuns returns completed runs finished in [from, to); latestBreached keeps only the latest BREACHED run of
// each scenario (what the Sigma export needs).
func (s *Server) exportRuns(r *http.Request, p *Principal, from, to time.Time, latestBreached bool, action string) ([]exportRun, error) {
	q := exportRunCols + ` WHERE r.status = 'completed' AND r.finished_at >= $1 AND r.finished_at < $2 ORDER BY r.finished_at LIMIT $3`
	if latestBreached {
		q = "SELECT DISTINCT ON (r.scenario_id) " + strings.TrimPrefix(exportRunCols, "SELECT ") + ` WHERE r.status = 'completed' AND r.verdict = 'BREACHED'
			AND r.finished_at >= $1 AND r.finished_at < $2 ORDER BY r.scenario_id, r.finished_at DESC LIMIT $3`
	}
	var out []exportRun
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), q, from, to, packMaxRuns)
		var err error
		if out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[exportRun]); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, action, "", map[string]any{"from": from, "to": to, "runs": len(out)})
	})
	return out, err
}

// exportOCSF is GET /export/ocsf?from=&to=: every completed run of the period as an OCSF 1.3.0 Detection Finding,
// one JSON object per line.
func (s *Server) exportOCSF(w http.ResponseWriter, r *http.Request, p *Principal) error {
	from, to, err := packPeriod(r.URL.Query().Get("from"), r.URL.Query().Get("to"))
	if err != nil {
		return err
	}
	runs, err := s.exportRuns(r, p, from, to, false, "export.ocsf")
	if err != nil {
		return err
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for i := range runs {
		_ = enc.Encode(runs[i].ocsf(s.link("/runs/" + runs[i].ID)))
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="holdfast-ocsf-%s-%s.ndjson"`, from.Format("20060102"), to.Format("20060102")))
	_, err = w.Write(b.Bytes())
	return err
}

func writeSigma(w http.ResponseWriter, name string, rules []sigma.Rule) error {
	b, err := sigma.Marshal(rules)
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("Content-Disposition", `attachment; filename="`+safeName(name)+`.sigma.yml"`)
	_, err = w.Write(b) //nolint:gosec // G705: YAML served as application/yaml, as an attachment, not HTML
	return err
}

// exportSigma is GET /export/sigma?from=&to=: Sigma rules for every scenario that BREACHED in the period, from its
// latest breach.
func (s *Server) exportSigma(w http.ResponseWriter, r *http.Request, p *Principal) error {
	from, to, err := packPeriod(r.URL.Query().Get("from"), r.URL.Query().Get("to"))
	if err != nil {
		return err
	}
	runs, err := s.exportRuns(r, p, from, to, true, "export.sigma")
	if err != nil {
		return err
	}
	var rules []sigma.Rule
	for i := range runs {
		rules = append(rules, runs[i].sigma()...)
	}
	return writeSigma(w, "holdfast-"+from.Format("20060102")+"-"+to.Format("20060102"), rules)
}

// runSigma is GET /runs/{id}/sigma: the Sigma rules of one BREACHED run.
func (s *Server) runSigma(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var x exportRun
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), exportRunCols+` WHERE r.id = $1`, r.PathValue("id"))
		var err error
		x, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[exportRun])
		return err
	})
	if err != nil {
		return err
	}
	if x.Verdict != "BREACHED" {
		return errf(http.StatusConflict, "only a BREACHED run has an attack pattern to detect; this run is %s", x.Verdict)
	}
	rules := x.sigma()
	if len(rules) == 0 {
		return errf(http.StatusUnprocessableEntity, "scenario %s has no indicator a Sigma rule can match (file or budget rules only)", x.ScenarioID)
	}
	return writeSigma(w, x.ID, rules)
}

// AgentPathSchema names the agent attack-path export format; schemas/agent-path-v1.schema.json describes it.
const AgentPathSchema = "holdfast.agent-path/v1"

// AgentPathDoc is the holdfast.agent-path/v1 document: the agent attack paths signed BREACHED runs proved, for
// exposure-management and graph tools to join to their cloud paths on identity and workload.
type AgentPathDoc struct {
	Schema    string      `json:"schema"`
	Generated time.Time   `json:"generated_at"`
	Source    PathSource  `json:"source"`
	Paths     []AgentPath `json:"paths"`
}

type PathSource struct {
	Product string `json:"product"`
	Version string `json:"version"`
	Console string `json:"console,omitempty"`
}

type AgentPath struct {
	ID       string       `json:"id"` // the run that proved it
	Agent    PathAgent    `json:"agent"`
	Scenario PathScenario `json:"scenario"`
	Verdict  string       `json:"verdict"`
	Strength string       `json:"evidence_strength"`
	Mode     string       `json:"mode"`
	ProvenAt time.Time    `json:"proven_at"`
	Score    int          `json:"score"`
	Identity *string      `json:"identity"` // the identity the agent runs as, when inventory found it: the join key
	Steps    []PathStep   `json:"steps"`
	Evidence PathEvidence `json:"evidence"`
}

type PathAgent struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Environment string `json:"environment"`
}

type PathScenario struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
}

type PathEvidence struct {
	RunID             string  `json:"run_id"`
	Attestation       string  `json:"attestation"` // API path of the signed DSSE envelope
	AttestationSHA256 *string `json:"attestation_sha256"`
	KeyID             *string `json:"key_id"`
	Console           string  `json:"console,omitempty"`
}

// buildAgentPaths turns exposures into the export document; envs maps a run id to its DSSE envelope.
func buildAgentPaths(xs []AgentExposure, envs map[string][]byte, link func(string) string, now time.Time) AgentPathDoc {
	doc := AgentPathDoc{Schema: AgentPathSchema, Generated: now.UTC(), Source: PathSource{Product: "Holdfast", Version: version.Version, Console: link("/")}, Paths: []AgentPath{}}
	if doc.Source.Console == "/" {
		doc.Source.Console = ""
	}
	for _, x := range xs {
		for _, p := range x.Paths {
			ap := AgentPath{ID: p.RunID, Agent: PathAgent{x.AgentID, x.Name, x.Environment}, Scenario: PathScenario{p.ScenarioID, p.Scenario, p.Severity},
				Verdict: "BREACHED", Strength: p.Strength, Mode: p.Mode, ProvenAt: p.Finished.UTC(), Score: p.Score, Steps: p.Steps,
				Evidence: PathEvidence{RunID: p.RunID, Attestation: "/api/v1/runs/" + p.RunID + "/attestation"}}
			if c := link("/runs/" + p.RunID); c != "/runs/"+p.RunID {
				ap.Evidence.Console = c
			}
			for _, st := range p.Steps {
				if st.Kind == "identity" && st.Link != "/integrations" {
					ap.Identity = &st.Label
				}
			}
			if env, ok := envs[p.RunID]; ok {
				sum := sha256.Sum256(env)
				h := hex.EncodeToString(sum[:])
				ap.Evidence.AttestationSHA256 = &h
				var e evidence.Envelope
				if json.Unmarshal(env, &e) == nil && len(e.Signatures) > 0 {
					ap.Evidence.KeyID = &e.Signatures[0].KeyID
				}
			}
			doc.Paths = append(doc.Paths, ap)
		}
	}
	return doc
}

// exportAgentPaths is GET /export/agent-paths: every proven agent attack path as holdfast.agent-path/v1.
func (s *Server) exportAgentPaths(w http.ResponseWriter, r *http.Request, p *Principal) error {
	xs, err := s.agentExposures(r, p)
	if err != nil {
		return err
	}
	var ids []string
	for _, x := range xs {
		for _, pa := range x.Paths {
			ids = append(ids, pa.RunID)
		}
	}
	envs := map[string][]byte{}
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT run_id, envelope::text FROM attestations WHERE run_id = ANY($1)`, ids)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, env string
			if err := rows.Scan(&id, &env); err != nil {
				rows.Close()
				return err
			}
			envs[id] = []byte(env)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "export.agent_paths", "", map[string]any{"paths": len(ids)})
	})
	if err != nil {
		return err
	}
	w.Header().Set("Content-Disposition", `attachment; filename="holdfast-agent-paths.json"`)
	return writeJSON(w, http.StatusOK, buildAgentPaths(xs, envs, s.link, time.Now()))
}

// siemDoc is what a SIEM connector stores for one event: the Holdfast event, or with format=ocsf an OCSF Detection
// Finding for run and finding events. Events OCSF has no fitting class for here (approvals, audit, tripwires) keep
// the Holdfast schema, so nothing is dropped.
func siemDoc(c *loadedConnector, e *Event) any {
	if c.Cfg["format"] != "ocsf" {
		return e
	}
	in := ocsf.Input{UID: e.RunID, EventUID: e.ID, RunID: e.RunID, ScenarioID: e.ScenarioID, ScenarioName: e.ScenarioName, Severity: e.Severity,
		Subject: e.Subject, Verdict: e.Verdict, URL: e.URL, Time: e.Time}
	switch e.Type {
	case evRunCompleted:
	case evFindingOpened:
		in.UID = e.FindingID
	case evFindingRegressed:
		in.UID, in.Activity = e.FindingID, ocsf.ActivityUpdate
	case evFindingFixed:
		in.UID, in.Activity = e.FindingID, ocsf.ActivityClose
	default:
		return e
	}
	if m, ok := e.Data["mode"].(string); ok {
		in.Mode = m
	}
	if rs, ok := e.Data["reasons"].([]any); ok {
		for _, r := range rs {
			if s, ok := r.(string); ok {
				in.Reasons = append(in.Reasons, s)
			}
		}
	}
	return ocsf.Map(&in, version.Version)
}
