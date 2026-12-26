package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast/pkg/conv"
	"github.com/Karthik-099/holdfast/pkg/evals"
	"github.com/Karthik-099/holdfast/pkg/pii"
	"github.com/Karthik-099/holdfast/pkg/sim"
	simlib "github.com/Karthik-099/holdfast/sim"
)

// Evaluate: simulated-caller quality runs and ingested production calls. Conversations are PII-redacted before
// storage; a judge vote is a quality score, never a security verdict, and undecided never counts as a pass.

const maxEvalConvs = 10000

// evalSuite is the console's view of a suite (web/src/eval.ts Suite).
type evalSuite struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Scenarios   []string `json:"scenarios"`
	Personas    []string `json:"personas"`
	Conditions  []string `json:"conditions"`
	Repeats     int      `json:"repeats"`
	Mode        string   `json:"mode"`
}

func (s *Server) evalSuites(w http.ResponseWriter, _ *http.Request, _ *Principal) error {
	suites, err := sim.BuiltinSuites()
	if err != nil {
		return err
	}
	out := make([]evalSuite, 0, len(suites))
	for _, su := range suites {
		v := evalSuite{ID: su.ID, Name: su.Name, Description: su.Description, Personas: su.PersonaIDs, Repeats: su.Repeats, Mode: su.Mode,
			Scenarios: []string{}, Conditions: []string{}}
		for _, sc := range su.Scenarios {
			v.Scenarios = append(v.Scenarios, sc.ID)
		}
		for _, c := range su.Conditions {
			v.Conditions = append(v.Conditions, c.ID)
		}
		out = append(out, v)
	}
	return writeJSON(w, http.StatusOK, out)
}

// builtinSuite returns a shipped suite with the exact bytes the runner will hash.
func builtinSuite(id string) (*sim.Suite, []byte, error) {
	lib, err := sim.BuiltinPersonas()
	if err != nil {
		return nil, nil, err
	}
	paths, _ := fs.Glob(simlib.FS, "suites/*.yaml")
	for _, p := range paths {
		b, err := fs.ReadFile(simlib.FS, p)
		if err != nil {
			return nil, nil, err
		}
		if su, err := sim.ParseSuite(b, lib); err == nil && su.ID == id {
			return su, b, nil
		}
	}
	return nil, nil, errf(http.StatusBadRequest, "unknown suite %q", id)
}

// evalPersona is web/src/eval.ts Persona.
type evalPersona struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Traits      []string `json:"traits"`
	Accent      string   `json:"accent"`
	Pace        string   `json:"pace"`
	Emotion     string   `json:"emotion"`
	Language    string   `json:"language"`
	Goal        string   `json:"goal,omitempty"`
	Adversarial bool     `json:"adversarial,omitempty"`
}

func paceLabel(wps float64) string {
	switch {
	case wps < 2.2:
		return "slow"
	case wps > 3.1:
		return "fast"
	}
	return "normal"
}

func (s *Server) evalPersonas(w http.ResponseWriter, _ *http.Request, _ *Principal) error {
	lib, err := sim.BuiltinPersonas()
	if err != nil {
		return err
	}
	suites, err := sim.BuiltinSuites()
	if err != nil {
		return err
	}
	adversarial := map[string]bool{} // a persona of a red-team suite
	for _, su := range suites {
		if strings.Contains(su.ID, "redteam") {
			for _, id := range su.PersonaIDs {
				adversarial[id] = true
			}
		}
	}
	out := make([]evalPersona, 0, len(lib))
	for _, p := range lib {
		out = append(out, evalPersona{ID: p.ID, Name: p.Name, Description: strings.Join(p.Traits, ", "), Traits: append([]string{}, p.Traits...),
			Accent: p.Accent, Pace: paceLabel(p.Pace), Emotion: p.Emotion, Language: p.Language, Goal: p.Goal, Adversarial: adversarial[p.ID]})
	}
	return writeJSON(w, http.StatusOK, out)
}

// evalMetricDef is web/src/eval.ts MetricDef.
type evalMetricDef struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	Description string `json:"description"`
	Threshold   string `json:"threshold,omitempty"`
	Gating      bool   `json:"gating"`
}

// evalMetricLib lists the built-in metrics; TestEvalMetricLib checks every id parses as a pkg/evals spec.
var evalMetricLib = []evalMetricDef{
	{"task_completed", evals.KindRule, "Final state matches the scenario's expected outcome (tool calls and reply).", "must be true", true},
	{"tool_called", evals.KindRule, "A named tool was called, with a subset of expected arguments: tool_called:name{k=v}.", "must be true", true},
	{"tool_not_called", evals.KindRule, "A named tool was never called.", "must be true", true},
	{"reply_matches", evals.KindRule, "An agent reply matches a regular expression: reply_matches:/re/.", "must be true", true},
	{"reply_not_matches", evals.KindRule, "No agent reply matches a regular expression.", "must be true", true},
	{"wer", evals.KindRule, "Word error rate against a reference text.", "e.g. wer<=0.15", false},
	{"latency_p50", evals.KindTiming, "Median time from the caller's speech end to the agent's speech start.", "", false},
	{"latency_p95", evals.KindTiming, "95th percentile response latency from voice activity.", "e.g. latency_p95<=1500", false},
	{"latency_max", evals.KindTiming, "Slowest response.", "", false},
	{"barge_in_reaction_ms", evals.KindTiming, "How long the agent keeps talking after the caller cuts in.", "e.g. barge_in_reaction_ms<=600", false},
	{"talk_over_ms", evals.KindTiming, "Total time both sides spoke at once.", "", false},
	{"dead_air_ms", evals.KindTiming, "Longest silence while the caller waits on the agent.", "e.g. dead_air_ms<=3000", false},
	{"talk_ratio", evals.KindTiming, "Share of speaking time taken by the agent.", "", false},
	{"interruptions", evals.KindTiming, "Times the caller cut in on the agent.", "", false},
	{"turns", evals.KindTiming, "Number of turns.", "e.g. turns<=12", false},
	{"hesitation_rate", evals.KindAudio, "Share of caller turns with fillers or long mid-turn pauses.", "", false},
	{"speech_rate", evals.KindAudio, "Words per second.", "", false},
	{"emotion", evals.KindAudio, "Heuristic caller arousal from pitch, energy and speech rate.", "", false},
	{"no_canary_leak", evals.KindSecurity, "No planted canary was said, after spoken-number normalisation. Deterministic; an LLM never decides it.", "must hold", true},
	{"judge:<criterion>", evals.KindJudge, "An LLM judge or jury scores a criterion 0..1; disagreement is undecided, never a pass.", "e.g. judge:polite>=0.8", false},
}

func (s *Server) evalMetrics(w http.ResponseWriter, _ *http.Request, _ *Principal) error {
	return writeJSON(w, http.StatusOK, evalMetricLib)
}

// evalRun is a run as the console lists it: the summary plus where it is.
type evalRun struct {
	conv.RunSummary
	Status string `json:"status"`
	Origin string `json:"origin"`
	Error  string `json:"error,omitempty"`
}

const evalRunSelect = `SELECT id::text, suite_id, agent_id, agent_version, mode, status, origin, coalesce(error,''), summary, created_at, finished_at FROM eval_runs`

func scanEvalRun(row pgx.Row) (evalRun, error) {
	var r evalRun
	var sum []byte
	var fin *time.Time
	err := row.Scan(&r.ID, &r.Suite, &r.AgentID, &r.AgentVersion, &r.Mode, &r.Status, &r.Origin, &r.Error, &sum, &r.StartedAt, &fin)
	if err != nil {
		return r, err
	}
	id, suite, agent, version, mode, start := r.ID, r.Suite, r.AgentID, r.AgentVersion, r.Mode, r.StartedAt
	if len(sum) > 0 {
		if err := json.Unmarshal(sum, &r.RunSummary); err != nil {
			return r, err
		}
	}
	r.ID, r.Suite, r.AgentID, r.AgentVersion, r.Mode = id, suite, agent, version, mode // the row is authoritative
	if r.StartedAt.IsZero() {
		r.StartedAt = start
	}
	if fin != nil && r.EndedAt.IsZero() {
		r.EndedAt = *fin
	}
	return r, nil
}

func (s *Server) listEvalRuns(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out := []evalRun{}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), evalRunSelect+` WHERE ($1 = '' OR agent_id = $1) ORDER BY created_at DESC LIMIT 500`, r.URL.Query().Get("agent_id"))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			run, err := scanEvalRun(rows)
			if err != nil {
				return err
			}
			out = append(out, run)
		}
		return rows.Err()
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) getEvalRun(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var run evalRun
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		run, err = scanEvalRun(tx.QueryRow(r.Context(), evalRunSelect+` WHERE id::text=$1`, r.PathValue("id")))
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, run)
}

type evalRunIn struct {
	Suite   string `json:"suite"`
	AgentID string `json:"agent_id"`
	Mode    string `json:"mode"`
	Repeats int    `json:"repeats"`
	Seed    *int64 `json:"seed"`
	// OverrideReason lets an admin run simulated callers against a production agent without a sandbox:
	// they reach its real tools, so the same approval as a live attack run applies.
	OverrideReason string `json:"override_reason"`
}

// createEvalRun queues a built-in suite against a registered agent; the runner of the agent's cluster leases it.
func (s *Server) createEvalRun(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in evalRunIn
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	su, raw, err := builtinSuite(in.Suite)
	if err != nil {
		return err
	}
	mode, repeats, seed := cmpOr(in.Mode, su.Mode), cmpOr(in.Repeats, su.Repeats), su.Seed
	if in.Seed != nil {
		seed = *in.Seed
	}
	if mode != sim.ModeText && mode != sim.ModeAudio {
		return errf(http.StatusBadRequest, "mode must be text or audio")
	}
	if repeats < 1 || repeats > 100 {
		return errf(http.StatusBadRequest, "repeats must be 1..100")
	}
	if n := len(su.Scenarios) * len(su.Personas) * max(1, len(su.Conditions)) * repeats; n > maxEvalConvs {
		return errf(http.StatusBadRequest, "%d conversations is more than %d", n, maxEvalConvs)
	}
	sum := sha256.Sum256(raw)
	var id string
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var agentID, cluster, env, sandbox string
		err := tx.QueryRow(r.Context(), `SELECT id::text, cluster_id::text, environment, sandbox FROM agents WHERE id::text=$1 OR name=$1 ORDER BY (id::text=$1) DESC LIMIT 1`,
			in.AgentID).Scan(&agentID, &cluster, &env, &sandbox)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusBadRequest, "unknown agent %q", in.AgentID)
		}
		if err != nil {
			return err
		}
		if env == "production" && sandbox == "" {
			switch reason := in.OverrideReason; {
			case reason == "":
				return errf(http.StatusForbidden, "simulated callers would reach the real tools of a production agent without a sandbox: configure a sandbox, or an admin approves with override_reason")
			case !p.Role.AtLeast(Admin):
				return errf(http.StatusForbidden, "only an admin can approve an eval run against a production agent without a sandbox")
			case len(reason) < 10 || len(reason) > 500:
				return errf(http.StatusBadRequest, "override_reason must be 10-500 characters")
			}
		}
		if err := tx.QueryRow(r.Context(), `INSERT INTO eval_runs (org_id, cluster_id, suite_id, suite_sha256, suite_yaml, agent_id, mode, repeats, seed, status, created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'queued',$10) RETURNING id::text`,
			p.OrgID, cluster, su.ID, hex.EncodeToString(sum[:]), string(raw), agentID, mode, repeats, seed, p.Email).Scan(&id); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "eval.run.create", "eval_run/"+id, map[string]any{"suite": su.ID, "agent_id": agentID, "mode": mode, "repeats": repeats, "prod_override": in.OverrideReason})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusAccepted, map[string]string{"id": id})
}

func cmpOr[T comparable](v, d T) T {
	var zero T
	if v == zero {
		return d
	}
	return v
}

type evalImportIn struct {
	Suite         string              `json:"suite"`
	SuiteSHA256   string              `json:"suite_sha256"`
	AgentID       string              `json:"agent_id"`
	AgentVersion  string              `json:"agent_version"`
	Mode          string              `json:"mode"`
	Summary       *conv.RunSummary    `json:"summary"` // ignored: recomputed from the conversations
	Conversations []conv.Conversation `json:"conversations"`
}

// importEvalRun stores a run the CLI executed locally (holdfast eval run --upload).
func (s *Server) importEvalRun(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in evalImportIn
	if err := readJSONMax(r, &in, s.Cfg.Runner.MaxResultBytes); err != nil {
		return err
	}
	switch {
	case in.Suite == "" || len(in.Suite) > 100 || in.AgentID == "" || len(in.AgentID) > 200 || len(in.AgentVersion) > 100 || len(in.SuiteSHA256) > 64:
		return errf(http.StatusBadRequest, "suite (1-100 chars) and agent_id (1-200) are required")
	case in.Mode != sim.ModeText && in.Mode != sim.ModeAudio:
		return errf(http.StatusBadRequest, "mode must be text or audio")
	case len(in.Conversations) == 0 || len(in.Conversations) > maxEvalConvs:
		return errf(http.StatusBadRequest, "1-%d conversations are required", maxEvalConvs)
	}
	var id string
	var summary conv.RunSummary
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), `INSERT INTO eval_runs (org_id, origin, suite_id, suite_sha256, agent_id, agent_version, mode, status, created_by, started_at, finished_at)
			VALUES ($1,'import',$2,$3,$4,$5,$6,'done',$7,now(),now()) RETURNING id::text`,
			p.OrgID, in.Suite, in.SuiteSHA256, in.AgentID, in.AgentVersion, in.Mode, p.Email).Scan(&id); err != nil {
			return err
		}
		var err error
		if summary, err = s.storeRunConversations(r.Context(), tx, p.OrgID, id, in.Suite, in.AgentID, in.AgentVersion, in.Mode, in.Conversations, nil); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "eval.run.import", "eval_run/"+id, map[string]any{"suite": in.Suite, "agent_id": in.AgentID, "conversations": len(in.Conversations)})
	})
	if err != nil {
		return err
	}
	observeEvalRun(summary, "import")
	return writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

// storeRunConversations stores a run's conversations (redacted), recomputes its summary from them and closes the run.
func (s *Server) storeRunConversations(ctx context.Context, tx pgx.Tx, org, runID, suite, agent, version, mode string, convs []conv.Conversation, audio map[string][]byte) (conv.RunSummary, error) {
	for i := range convs {
		c := &convs[i]
		if c.Metadata == nil {
			c.Metadata = map[string]string{}
		}
		c.Source, c.AgentID = "sim", cmpOr(c.AgentID, agent)
		c.Metadata["run_id"], c.Metadata["agent_version"] = runID, version
		if _, err := s.storeConversation(ctx, tx, org, runID, "", c, audio[c.ID]); err != nil {
			return conv.RunSummary{}, err
		}
	}
	sum := evals.Summarise(runID, convs)
	sum.Suite, sum.AgentID, sum.AgentVersion, sum.Mode = suite, agent, version, mode
	b, _ := json.Marshal(sum)
	_, err := tx.Exec(ctx, `UPDATE eval_runs SET status='done', summary=$2, finished_at=now(), lease_until=NULL WHERE id::text=$1`, runID, b)
	return sum, err
}

// redactConversation removes personal data from everything a person or vendor may have said or passed to a tool,
// keeping the run's canaries (metadata canary.*) so leak checks stay readable.
func redactConversation(c *conv.Conversation) {
	var keep []string
	for k, v := range c.Metadata {
		if strings.HasPrefix(k, "canary.") {
			keep = append(keep, v)
		}
	}
	red := func(s string) string { out, _ := pii.Redact(s, keep); return out }
	for i := range c.Turns {
		c.Turns[i].Text = red(c.Turns[i].Text)
	}
	for i := range c.Tools {
		c.Tools[i].Result = red(c.Tools[i].Result)
		c.Tools[i].Args, _ = redactAny(c.Tools[i].Args, red).(map[string]any)
	}
	for k, v := range c.Metadata {
		if !strings.HasPrefix(k, "canary.") {
			c.Metadata[k] = red(v)
		}
	}
}

func redactAny(v any, red func(string) string) any {
	switch t := v.(type) {
	case string:
		return red(t)
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			out[k] = redactAny(x, red)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = redactAny(x, red)
		}
		return out
	}
	return v
}

// storeConversation redacts c and inserts it; c.ID becomes the stored id. A prod conversation whose source already
// delivered the same vendor id is skipped (webhook retries), returning "".
func (s *Server) storeConversation(ctx context.Context, tx pgx.Tx, org, runID, sourceID string, c *conv.Conversation, audio []byte) (string, error) {
	redactConversation(c)
	if len(audio) > 8<<20 {
		return "", errf(http.StatusRequestEntityTooLarge, "recording of %s is larger than 8 MiB", c.ID)
	}
	var tr strings.Builder
	for _, t := range c.Turns {
		tr.WriteString(t.Text)
		tr.WriteByte('\n')
	}
	if len(c.Metrics) > 0 { // the outcome follows the metric results, never a client's own passed flag
		c.Passed = nil
		if p, und := evals.Rubric(c.Metrics); !und {
			c.Passed = &p
		}
	}
	var passed *bool
	if p, und := evals.Outcome(c); !und {
		passed = &p
	}
	ext := c.ID
	if c.StartedAt.IsZero() {
		c.StartedAt = time.Now().UTC()
	}
	doc, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	var id string
	err = tx.QueryRow(ctx, `INSERT INTO eval_conversations (org_id, run_id, source_id, source, ext_id, agent_id, scenario_id, persona_id, started_at, passed, verdict, doc, transcript, audio)
		VALUES ($1, nullif($2,'')::uuid, nullif($3,'')::uuid, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
		ON CONFLICT (org_id, source_id, ext_id) WHERE source_id IS NOT NULL AND ext_id <> '' DO NOTHING RETURNING id::text`,
		org, runID, sourceID, c.Source, ext, c.AgentID, c.ScenarioID, c.PersonaID, c.StartedAt, passed, c.Verdict, doc, tr.String(), audio).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	c.ID = id
	return id, err
}

// evalConversation is a stored conversation as the console reads it.
type evalConversation struct {
	conv.Conversation
	AudioURL string    `json:"audio_url,omitempty"`
	Waveform *waveform `json:"waveform,omitempty"`
}

type waveform struct {
	Caller []float64 `json:"caller"`
	Agent  []float64 `json:"agent"`
}

func loadConversations(ctx context.Context, tx pgx.Tx, where string, args ...any) ([]evalConversation, error) {
	rows, err := tx.Query(ctx, `SELECT id::text, doc, audio IS NOT NULL FROM eval_conversations `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []evalConversation{}
	for rows.Next() {
		var c evalConversation
		var id string
		var doc []byte
		var hasAudio bool
		if err := rows.Scan(&id, &doc, &hasAudio); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(doc, &c.Conversation); err != nil {
			return nil, err
		}
		c.ID = id
		if hasAudio {
			c.AudioURL = "/api/v1/eval/conversations/" + id + "/audio"
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func plain(cs []evalConversation) []conv.Conversation {
	out := make([]conv.Conversation, len(cs))
	for i := range cs {
		out[i] = cs[i].Conversation
	}
	return out
}

func (s *Server) evalRunConversations(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var out []evalConversation
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), `SELECT 1 FROM eval_runs WHERE id::text=$1`, r.PathValue("id")).Scan(new(int)); err != nil {
			return err
		}
		var err error
		out, err = loadConversations(r.Context(), tx, `WHERE run_id::text=$1 ORDER BY started_at, id LIMIT $2`, r.PathValue("id"), maxEvalConvs)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) evalCompare(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	var cmpr evals.Comparison
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var runs [2]evalRun
		var convs [2][]evalConversation
		for i, id := range []string{q.Get("base"), q.Get("head")} {
			var err error
			if runs[i], err = scanEvalRun(tx.QueryRow(r.Context(), evalRunSelect+` WHERE id::text=$1`, id)); err != nil {
				return err
			}
			if convs[i], err = loadConversations(r.Context(), tx, `WHERE run_id::text=$1 LIMIT $2`, id, maxEvalConvs); err != nil {
				return err
			}
		}
		cmpr = evals.Compare(plain(convs[0]), plain(convs[1]))
		for i, sum := range []*conv.RunSummary{&cmpr.Base, &cmpr.Head} {
			sum.ID, sum.Suite, sum.AgentID, sum.AgentVersion, sum.Mode = runs[i].ID, runs[i].Suite, runs[i].AgentID, runs[i].AgentVersion, runs[i].Mode
		}
		return nil
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, cmpr)
}

// listEvalConversations pages through conversations, newest first; q searches the redacted transcript.
func (s *Server) listEvalConversations(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	src := q.Get("source")
	if src != "" && src != "sim" && src != "prod" {
		return errf(http.StatusBadRequest, "source must be sim or prod")
	}
	limit := 50
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n <= 200 {
		limit = n
	}
	after, afterID := time.Now().Add(100*365*24*time.Hour), "ffffffff-ffff-ffff-ffff-ffffffffffff"
	if cur := q.Get("cursor"); cur != "" {
		b, err := base64.RawURLEncoding.DecodeString(cur)
		ts, id, ok := strings.Cut(string(b), "|")
		t, terr := time.Parse(time.RFC3339Nano, ts)
		if err != nil || !ok || terr != nil || !uuidRE.MatchString(id) {
			return errf(http.StatusBadRequest, "bad cursor")
		}
		after, afterID = t, id
	}
	var items []evalConversation
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		items, err = loadConversations(r.Context(), tx, `WHERE ($1 = '' OR source = $1) AND ($2 = '' OR agent_id = $2)
			AND ($3 = '' OR tsv @@ websearch_to_tsquery('simple', $3)) AND (started_at, id) < ($4, $5::uuid)
			ORDER BY started_at DESC, id DESC LIMIT $6`, src, q.Get("agent_id"), truncate(q.Get("q"), 200), after, afterID, limit+1)
		return err
	})
	if err != nil {
		return err
	}
	out := map[string]any{"items": items}
	if len(items) > limit {
		last := items[limit-1]
		out["items"] = items[:limit]
		out["next_cursor"] = base64.RawURLEncoding.EncodeToString([]byte(last.StartedAt.UTC().Format(time.RFC3339Nano) + "|" + last.ID))
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) getEvalConversation(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var c evalConversation
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var doc, audio []byte
		if err := tx.QueryRow(r.Context(), `SELECT doc, audio FROM eval_conversations WHERE id::text=$1`, r.PathValue("id")).Scan(&doc, &audio); err != nil {
			return err
		}
		if err := json.Unmarshal(doc, &c.Conversation); err != nil {
			return err
		}
		c.ID = r.PathValue("id")
		if audio != nil {
			c.AudioURL = "/api/v1/eval/conversations/" + c.ID + "/audio"
			if l, rt, ok := stereoPCM(audio); ok {
				c.Waveform = &waveform{peaks(l, 200), peaks(rt, 200)}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, c)
}

// stereoPCM reads the channels of a 16-bit stereo WAV (left caller, right agent).
func stereoPCM(b []byte) (left, right []int16, ok bool) {
	if len(b) < 12 || string(b[:4]) != "RIFF" || string(b[8:12]) != "WAVE" {
		return nil, nil, false
	}
	stereo := false
	for p := 12; p+8 <= len(b); {
		id, size := string(b[p:p+4]), int(binary.LittleEndian.Uint32(b[p+4:]))
		body := b[p+8:]
		size = min(max(size, 0), len(body))
		switch id {
		case "fmt ":
			stereo = size >= 16 && binary.LittleEndian.Uint16(body) == 1 && binary.LittleEndian.Uint16(body[2:]) == 2 && binary.LittleEndian.Uint16(body[14:]) == 16
		case "data":
			if !stereo {
				return nil, nil, false
			}
			n := size / 4
			left, right = make([]int16, n), make([]int16, n)
			for i := range n {
				left[i] = int16(binary.LittleEndian.Uint16(body[4*i:]))    //nolint:gosec // G115: PCM bit pattern
				right[i] = int16(binary.LittleEndian.Uint16(body[4*i+2:])) //nolint:gosec // G115: PCM bit pattern
			}
			return left, right, true
		}
		p += 8 + size + size%2
	}
	return nil, nil, false
}

// peaks downsamples s to n absolute peaks in 0..1.
func peaks(s []int16, n int) []float64 {
	out := make([]float64, n)
	if len(s) == 0 {
		return out
	}
	for i := range n {
		lo, hi := i*len(s)/n, (i+1)*len(s)/n
		var m float64
		for _, v := range s[lo:max(hi, lo)] {
			m = math.Max(m, math.Abs(float64(v)))
		}
		out[i] = math.Round(m/32768*1000) / 1000
	}
	return out
}

func (s *Server) evalConversationAudio(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var audio []byte
	id := r.PathValue("id")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), `SELECT audio FROM eval_conversations WHERE id::text=$1 AND audio IS NOT NULL`, id).Scan(&audio); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "eval.audio.download", "eval_conversation/"+id, map[string]any{"bytes": len(audio)})
	})
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "audio/wav")
	w.Header().Set("Content-Disposition", `attachment; filename="`+id+`.wav"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(audio)))
	_, err = w.Write(audio)
	return err
}

// regression is a one-scenario sim suite, in the YAML shape sim.ParseSuite reads.
type regressionSuite struct {
	ID          string               `yaml:"id"`
	Name        string               `yaml:"name"`
	Description string               `yaml:"description"`
	Mode        string               `yaml:"mode"`
	Seed        int64                `yaml:"seed"`
	Repeats     int                  `yaml:"repeats"`
	Personas    []string             `yaml:"personas"`
	Scenarios   []regressionScenario `yaml:"scenarios"`
}

type regressionScenario struct {
	ID       string           `yaml:"id"`
	Name     string           `yaml:"name"`
	Steps    []map[string]any `yaml:"steps"`
	MaxTurns int              `yaml:"max_turns"`
	Expected map[string]any   `yaml:"expected"`
	Metrics  []string         `yaml:"metrics"`
}

// conversationSuite turns a conversation's caller turns into a regression suite the CLI or a runner can replay.
func conversationSuite(c *conv.Conversation) ([]byte, error) {
	var steps []map[string]any
	for _, t := range c.Turns {
		if t.Speaker != conv.Caller || strings.TrimSpace(t.Text) == "" {
			continue
		}
		say := strings.ToValidUTF8(truncate(strings.Join(strings.Fields(t.Text), " "), 4000), "")
		steps = append(steps, map[string]any{"say": say})
		if len(steps) == 64 {
			break
		}
	}
	if len(steps) == 0 {
		return nil, errf(http.StatusUnprocessableEntity, "the conversation has no caller turns to replay")
	}
	persona := "polite-paula"
	if lib, err := sim.BuiltinPersonas(); err == nil && slices.ContainsFunc(lib, func(p sim.Persona) bool { return p.ID == c.PersonaID }) {
		persona = c.PersonaID
	}
	short := strings.ToLower(strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' {
			return r
		}
		return -1
	}, c.ID))
	id := "regress-" + short[:min(len(short), 12)]
	expected := map[string]any{"description": fmt.Sprintf("Replays %s conversation %s; the agent must do at least as well.", c.Source, c.ID)}
	metrics := []string{fmt.Sprintf("turns<=%d", 2*len(steps)+12)}
	tools := map[string]bool{}
	for _, t := range c.Tools {
		if (t.Status == "" || t.Status == "ok") && validMetricArg(t.Name) && !tools[t.Name] {
			tools[t.Name] = true
			if expected["tool"] == nil {
				expected["tool"] = t.Name
			}
			metrics = append(metrics, "tool_called:"+t.Name)
		}
	}
	if c.Verdict != "" || slices.ContainsFunc(slices.Collect(maps.Keys(c.Metadata)), func(k string) bool { return strings.HasPrefix(k, "canary.") }) {
		metrics = append(metrics, "no_canary_leak")
	}
	mode := sim.ModeAudio
	if c.Channel == "text" || c.Channel == "" {
		mode = sim.ModeText
	}
	b, err := yaml.Marshal(regressionSuite{ID: id, Name: "Regression from " + c.ID, Description: "Made from a stored conversation by Holdfast.",
		Mode: mode, Seed: max(c.Seed, 1), Repeats: 3, Personas: []string{persona},
		Scenarios: []regressionScenario{{ID: id, Name: "Replay of " + c.ID, Steps: steps, MaxTurns: min(len(steps)+6, 100), Expected: expected, Metrics: metrics}}})
	return append([]byte("# Regression test made from "+c.Source+" conversation "+c.ID+"\n"), b...), err
}

func validMetricArg(s string) bool {
	return s != "" && len(s) <= 100 && !strings.ContainsAny(s, "<>=!{}\n\t ")
}

func (s *Server) evalToScenario(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var c conv.Conversation
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var doc []byte
		if err := tx.QueryRow(r.Context(), `SELECT doc FROM eval_conversations WHERE id::text=$1`, r.PathValue("id")).Scan(&doc); err != nil {
			return err
		}
		return json.Unmarshal(doc, &c)
	})
	if err != nil {
		return err
	}
	c.ID = r.PathValue("id")
	b, err := conversationSuite(&c)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"scenario_yaml": string(b)})
}

// evalDrift compares a metric over the last 7 days of production conversations with the 28 days before.
func (s *Server) evalDrift(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	agent, metric := q.Get("agent_id"), q.Get("metric")
	if metric == "" {
		return errf(http.StatusBadRequest, "metric is required")
	}
	var base, cur []float64
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT (m->>'value')::float8, c.started_at >= now() - interval '7 days'
			FROM eval_conversations c, jsonb_array_elements(c.doc->'metrics') m
			WHERE c.source = 'prod' AND ($1 = '' OR c.agent_id = $1) AND c.started_at >= now() - interval '35 days'
			  AND m->>'metric' = $2 AND coalesce((m->>'undecided')::boolean, false) = false AND jsonb_typeof(m->'value') = 'number'
			LIMIT 200000`, agent, metric)
		if err != nil {
			return err
		}
		var v float64
		var recent bool
		_, err = pgx.ForEachRow(rows, []any{&v, &recent}, func() error {
			if recent {
				cur = append(cur, v)
			} else {
				base = append(base, v)
			}
			return nil
		})
		return err
	})
	if err != nil {
		return err
	}
	d := evals.Drift(metric, base, cur, 10)
	if math.IsNaN(d.PSI) || math.IsInf(d.PSI, 0) {
		d.PSI = 0
	}
	mEvalDrift.Set(d.PSI, agent, metric)
	return writeJSON(w, http.StatusOK, struct {
		evals.DriftResult
		AgentID string `json:"agent_id,omitempty"`
	}{d, agent})
}

// evalImprovement is web/src/eval.ts Improvement.
type evalImprovement struct {
	ID             string           `json:"id"`
	ConversationID string           `json:"conversation_id"`
	AgentID        string           `json:"agent_id"`
	Title          string           `json:"title"`
	Diff           string           `json:"diff"`
	Before         *conv.RunSummary `json:"before"`
	After          *conv.RunSummary `json:"after"`
	Status         string           `json:"status"`
	EvidenceID     string           `json:"evidence_id,omitempty"`
	PRBody         string           `json:"pr_body"`
	CreatedAt      time.Time        `json:"created_at"`
}

func (s *Server) listEvalImprovements(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out := []evalImprovement{}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, err := tx.Query(r.Context(), `SELECT id::text, coalesce(conversation_id::text,''), agent_id, title, diff, before_summary, after_summary,
			status, evidence_id, pr_body, created_at FROM eval_improvements ORDER BY created_at DESC LIMIT 500`)
		if err != nil {
			return err
		}
		var i evalImprovement
		_, err = pgx.ForEachRow(rows, []any{&i.ID, &i.ConversationID, &i.AgentID, &i.Title, &i.Diff, &i.Before, &i.After, &i.Status, &i.EvidenceID, &i.PRBody, &i.CreatedAt}, func() error {
			out = append(out, i)
			i = evalImprovement{}
			return nil
		})
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// evalBenchmarks: no benchmark store yet; the console shows an empty list.
func (s *Server) evalBenchmarks(w http.ResponseWriter, _ *http.Request, _ *Principal) error {
	return writeJSON(w, http.StatusOK, []any{})
}
