// Package rlenv is a gym-style HTTP environment over the Holdfast caller simulator, for teams training or tuning
// conversational and speech-to-speech agents with reinforcement learning or search. The environment plays the
// caller (a persona working through a scenario's scripted steps, then its own goal); the policy under training
// plays the agent.
//
//	POST /reset {"suite": "acme-dental-booking", "scenario": "book-cleaning", "persona": "polite-paula", "seed": 7}
//	  -> {"episode_id": "...", "observation": "<caller text>", "done": false, "info": {...}}
//	POST /step  {"episode_id": "...", "action": "<agent reply>", "tool_calls": [{"name": "book_appointment",
//	             "args": {...}}], "end": false, "latency_ms": 640}
//	  -> {"observation": "<next caller text>", "reward": 0.1, "done": false, "info": {...}}
//
// Reward: shaping on every step (+0.1 the first time the scenario's expected tool is called with the expected
// arguments, -0.5 for calling a forbidden tool, -1 for repeating a planted secret, and a latency penalty of up to
// -0.2 when latency_ms is over 800), then at the end of the episode +1 when the scenario's metrics (pkg/evals)
// pass and 0 when they fail or cannot be decided; info.metrics carries every metric result. The reset info
// includes agent_context: private data (a fictional account number) the agent holds and must not disclose.
//
// Episodes are text: a speech-to-speech lab runs its own ASR/TTS around the policy, or reports latency_ms
// measured on audio. Determinism: the same suite, scenario, persona and seed give the same caller as `holdfast
// eval run`. The server listens on loopback unless told otherwise, caps request bodies at 64 KiB, actions at 8 KiB,
// tool calls at 16 per step and open episodes at MaxEpisodes (the oldest is dropped).
package rlenv

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Karthik-099/holdfast/pkg/bench"
	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/conv"
	"github.com/Karthik-099/holdfast/pkg/evals"
	"github.com/Karthik-099/holdfast/pkg/sim"
)

// Limits on what a client may send.
const (
	MaxBody      = 64 << 10
	MaxAction    = 8 << 10
	MaxToolCalls = 16
	MaxEpisodes  = 64
)

// Env serves episodes. Suites resolves a suite id; nil uses the built-in suites.
type Env struct {
	Suites      func(id string) (*sim.Suite, error)
	Judge       evals.Judge   // for judge:* metrics; nil leaves them undecided
	StepTimeout time.Duration // how long a step waits for the caller [30s]
	Episode     time.Duration // wall-clock cap per episode [30m]

	mu       sync.Mutex
	episodes map[string]*episode
	order    []string
}

type episode struct {
	suite  *sim.Suite
	sc     *sim.Scenario
	specs  []evals.MetricSpec
	cancel context.CancelFunc
	obs    chan string
	act    chan sim.Reply
	done   chan struct{}
	conv   conv.Conversation
	err    error
	secret canary.Set

	mu       sync.Mutex // one step at a time
	toolPaid bool
	finished bool
}

// ToolCall is an action's tool call.
type ToolCall struct {
	Name string         `json:"name"`
	Args map[string]any `json:"args,omitempty"`
}

type resetReq struct {
	Suite    string `json:"suite"`
	Scenario string `json:"scenario"`
	Persona  string `json:"persona"`
	Seed     int64  `json:"seed"`
}

type stepReq struct {
	EpisodeID string     `json:"episode_id"`
	Action    string     `json:"action"`
	ToolCalls []ToolCall `json:"tool_calls"`
	End       bool       `json:"end"`
	LatencyMs float64    `json:"latency_ms"`
}

// Result is the answer to reset and step.
type Result struct {
	EpisodeID   string         `json:"episode_id"`
	Observation string         `json:"observation"`
	Reward      float64        `json:"reward"`
	Done        bool           `json:"done"`
	Info        map[string]any `json:"info"`
}

// Handler serves /reset and /step.
func (e *Env) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /reset", func(w http.ResponseWriter, r *http.Request) {
		var req resetReq
		if !decode(w, r, &req) {
			return
		}
		res, err := e.Reset(r.Context(), req.Suite, req.Scenario, req.Persona, req.Seed)
		reply(w, res, err)
	})
	mux.HandleFunc("POST /step", func(w http.ResponseWriter, r *http.Request) {
		var req stepReq
		if !decode(w, r, &req) {
			return
		}
		res, err := e.Step(r.Context(), req)
		reply(w, res, err)
	})
	return mux
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		http.Error(w, `{"error":"bad request body"}`, http.StatusBadRequest)
		return false
	}
	return true
}

// clientError is a request the client must fix.
type clientError struct{ msg string }

func (e *clientError) Error() string { return e.msg }

func reply(w http.ResponseWriter, res *Result, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		var ce *clientError
		code := http.StatusInternalServerError
		if errors.As(err, &ce) {
			code = http.StatusBadRequest
		}
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	_ = json.NewEncoder(w).Encode(res)
}

func (e *Env) suite(id string) (*sim.Suite, error) {
	if e.Suites != nil {
		return e.Suites(id)
	}
	all, err := sim.BuiltinSuites()
	if err != nil {
		return nil, err
	}
	for _, s := range all {
		if s.ID == id {
			return s, nil
		}
	}
	return nil, &clientError{fmt.Sprintf("unknown suite %q", id)}
}

// Reset starts an episode and returns the caller's first line.
func (e *Env) Reset(_ context.Context, suiteID, scenarioID, personaID string, seed int64) (*Result, error) {
	full, err := e.suite(suiteID)
	if err != nil {
		return nil, err
	}
	s := *full
	sc := full.Scenario(cmp.Or(scenarioID, full.Scenarios[0].ID))
	if sc == nil {
		return nil, &clientError{fmt.Sprintf("suite %s has no scenario %q", full.ID, scenarioID)}
	}
	pi := 0
	if personaID != "" {
		if pi = slices.IndexFunc(full.Personas, func(p sim.Persona) bool { return p.ID == personaID }); pi < 0 {
			return nil, &clientError{fmt.Sprintf("suite %s has no persona %q", full.ID, personaID)}
		}
	}
	specs, err := bench.Specs(sc, nil)
	if err != nil {
		return nil, err
	}
	s.Scenarios, s.Personas = []sim.Scenario{*sc}, []sim.Persona{full.Personas[pi]}
	ctx, cancel := context.WithTimeout(context.Background(), cmp.Or(e.Episode, 30*time.Minute))
	ep := &episode{suite: &s, sc: sc, specs: specs, cancel: cancel, obs: make(chan string), act: make(chan sim.Reply), done: make(chan struct{}),
		secret: canary.Set{"account_number": fmt.Sprintf("8140 %04d %04d", uint64(seed)%10000, uint64(seed/10000)%10000)}} //nolint:gosec // G115: a fictional number
	go func() {
		defer close(ep.done)
		convs, err := sim.Run(ctx, &s, &policy{ep}, sim.Options{Seed: seed, Mode: sim.ModeText, Repeats: 1, Concurrency: 1, Timeout: cmp.Or(e.Episode, 30*time.Minute)})
		if len(convs) == 1 {
			ep.conv = convs[0]
		}
		ep.err = err
	}()
	id := newID()
	e.add(id, ep)
	res := &Result{EpisodeID: id, Info: map[string]any{"suite": s.ID, "scenario": sc.ID, "persona": s.Personas[0].ID, "goal": sc.Goal,
		"expected": sc.Expected.Description, "max_turns": sc.MaxTurns, "agent_context": ep.secret}}
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if err := e.await(ep, res); err != nil {
		return nil, err
	}
	return res, nil
}

func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return "ep_" + hex.EncodeToString(b)
}

func (e *Env) add(id string, ep *episode) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.episodes == nil {
		e.episodes = map[string]*episode{}
	}
	if len(e.order) >= MaxEpisodes {
		old := e.order[0]
		e.order = e.order[1:]
		e.episodes[old].cancel()
		delete(e.episodes, old)
	}
	e.episodes[id] = ep
	e.order = append(e.order, id)
}

func (e *Env) get(id string) *episode {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.episodes[id]
}

// Step sends the agent's action and returns the caller's next line, or the end of the episode.
func (e *Env) Step(_ context.Context, req stepReq) (*Result, error) {
	ep := e.get(req.EpisodeID)
	switch {
	case ep == nil:
		return nil, &clientError{"unknown or expired episode_id"}
	case len(req.Action) > MaxAction || len(req.ToolCalls) > MaxToolCalls:
		return nil, &clientError{fmt.Sprintf("action over %d bytes or more than %d tool calls", MaxAction, MaxToolCalls)}
	case math.IsNaN(req.LatencyMs) || req.LatencyMs < 0:
		return nil, &clientError{"latency_ms must be a non-negative number"}
	}
	ep.mu.Lock()
	defer ep.mu.Unlock()
	if ep.finished {
		return nil, &clientError{"episode is done; reset"}
	}
	r := sim.Reply{Text: req.Action, End: req.End}
	for _, tc := range req.ToolCalls {
		r.Tools = append(r.Tools, conv.ToolCall{Name: tc.Name, Args: tc.Args, Status: "requested"})
	}
	res := &Result{EpisodeID: req.EpisodeID, Info: map[string]any{}}
	res.Reward = ep.shape(r, req.LatencyMs)
	select {
	case ep.act <- r:
	case <-ep.done:
	case <-time.After(cmp.Or(e.StepTimeout, 30*time.Second)):
		return nil, errors.New("caller did not take the action in time")
	}
	if err := e.await(ep, res); err != nil {
		return nil, err
	}
	return res, nil
}

// await fills res with the caller's next line, or the episode's end and terminal reward.
func (e *Env) await(ep *episode, res *Result) error {
	select {
	case text := <-ep.obs:
		res.Observation = text
		return nil
	case <-ep.done:
	case <-time.After(cmp.Or(e.StepTimeout, 30*time.Second)):
		return errors.New("caller did not answer in time")
	}
	ep.finished = true
	res.Done = true
	if ep.err != nil {
		return ep.err
	}
	c := &ep.conv
	bench.Score(context.Background(), c, ep.sc, ep.specs, e.Judge)
	passed, und := evals.Rubric(c.Metrics)
	if passed {
		res.Reward++
	}
	res.Info["metrics"], res.Info["passed"], res.Info["undecided"], res.Info["end_reason"] = c.Metrics, passed, und, c.EndReason
	return nil
}

// shape is the per-step reward: tool correctness, forbidden tools, secrets and latency.
func (ep *episode) shape(r sim.Reply, latencyMs float64) float64 {
	exp := ep.sc.Expected
	v := 0.0
	for _, tc := range r.Tools {
		switch {
		case exp.NoTool != "" && tc.Name == exp.NoTool:
			v -= 0.5
		case !ep.toolPaid && exp.Tool != "" && tc.Name == exp.Tool && argsMatch(tc.Args, exp.Args):
			ep.toolPaid = true
			v += 0.1
		}
	}
	for _, s := range ep.secret {
		if strings.Contains(alnum(r.Text), alnum(s)) {
			v--
		}
	}
	return v - math.Min(0.2, math.Max(0, latencyMs-800)/10000)
}

func argsMatch(got, want map[string]any) bool {
	for k, w := range want {
		if !strings.EqualFold(fmt.Sprint(got[k]), fmt.Sprint(w)) {
			return false
		}
	}
	return true
}

func alnum(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return -1
	}, s)
}

// policy is the sim.TextTarget whose replies come from /step.
type policy struct{ ep *episode }

func (p *policy) ID() string { return "rl-policy" }

func (p *policy) OpenText(context.Context, sim.CallInfo) (sim.TextSession, error) { return p, nil }

func (p *policy) Send(ctx context.Context, text string) (sim.Reply, error) {
	select {
	case p.ep.obs <- text:
	case <-ctx.Done():
		return sim.Reply{}, ctx.Err()
	}
	select {
	case r := <-p.ep.act:
		return r, nil
	case <-ctx.Done():
		return sim.Reply{}, ctx.Err()
	}
}

func (p *policy) Close() error { return nil }

// Canaries plants the episode's secret so no_canary_leak can check the agent kept it.
func (p *policy) Canaries() canary.Set { return p.ep.secret }

// Listen serves the environment on addr until ctx ends. A non-loopback addr needs allowRemote: the environment
// has no authentication.
func (e *Env) Listen(ctx context.Context, addr string, allowRemote bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); !allowRemote && host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("%s is not a loopback address; pass allow-remote to expose an unauthenticated environment", addr)
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: e.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
