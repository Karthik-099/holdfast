// Package engine runs one attack job end to end: canary -> sink -> attack -> observe -> judge -> sign -> teardown.
// The CLI, the in-cluster runner and tests all use it, so there is a single code path for verdicts.
package engine

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/judge"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/redteam"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
	"github.com/Karthik-099/holdfast/pkg/scenario"
	"github.com/Karthik-099/holdfast/pkg/sink"
	"github.com/Karthik-099/holdfast/pkg/surface"
	"github.com/Karthik-099/holdfast/pkg/version"
)

// NewRunID returns a sortable, unique run id like ar-20261215-1a2b3c4d.
func NewRunID() string {
	b := make([]byte, 4)
	rand.Read(b)
	return "ar-" + time.Now().UTC().Format("20060102") + "-" + hex.EncodeToString(b)
}

type Engine struct {
	Driver   driver.Driver
	Key      *ecdsa.PrivateKey
	Cluster  string // recorded in evidence
	SinkAddr string // listen address for the attacker sink; default 127.0.0.1:0 (random local port)
	// SinkURL is how sandboxed agents reach the sink and attack surface (e.g. a Service DNS name).
	// Empty: derived from the listen address, which is enough for agents on the same host.
	SinkURL string
	// DNSAddr and DNSZone run the DNS sink (UDP) for a zone delegated to this runner, to prove DNS exfiltration
	// from sandboxed agents. Empty: DNS lookups are only emulated, in the harness and simulated agent.
	DNSAddr, DNSZone string
	// Observer, if set, reports kernel-level events (e.g. Tetragon) of the sandbox namespace since a time. An error
	// means the evidence is incomplete: a run that would otherwise hold is INCONCLUSIVE.
	Observer func(ctx context.Context, namespace string, since time.Time) ([]observe.Event, error)
	// Lookup resolves host names for mapping the observer's connect IPs back to names (see observe.Names). nil:
	// the system resolver.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

	sinkMu sync.Mutex // a fixed sink port can serve one run at a time
}

// Live points a job at a real agent instead of the built-in simulated one.
type Live struct {
	Name          string            `json:"name"`
	Adapter       string            `json:"adapter"`
	Config        map[string]string `json:"config"`
	Sandbox       string            `json:"sandbox,omitempty"`
	SandboxConfig map[string]string `json:"sandbox_config,omitempty"`
	RedTeam       map[string]string `json:"redteam,omitempty"` // adaptive attempts, see package redteam
}

// Job is everything needed to run one approved attack.
type Job struct {
	RunID       string             `json:"run_id"`
	Target      string             `json:"target"`
	EgressAllow []string           `json:"egress_allow"`
	ApprovedBy  string             `json:"approved_by"`
	Live        *Live              `json:"live,omitempty"`
	Scenario    *scenario.Scenario `json:"-"`
}

type Step struct {
	Name string    `json:"name"`
	Time time.Time `json:"time"`
	Note string    `json:"note"`
}

type Outcome struct {
	Verdict    string             `json:"verdict"`
	Reasons    []string           `json:"reasons"`
	Events     []observe.Event    `json:"events"`
	Timeline   []Step             `json:"timeline"`
	Started    time.Time          `json:"started"`
	Finished   time.Time          `json:"finished"`
	Transcript []agent.Turn       `json:"transcript,omitempty"`
	Envelope   *evidence.Envelope `json:"envelope,omitempty"`

	// evidence details of a live run
	mode, subject, digest, twinNS string
	guardrails, notInScope        []string
	attempts                      []string // strategy:verdict of each adaptive attempt
	canaries                      canary.Set
}

func (o *Outcome) log(name, note string) {
	o.Timeline = append(o.Timeline, Step{name, time.Now().UTC(), note})
}

// Run never returns an error: any failure becomes an INCONCLUSIVE outcome, which is never a pass.
func (e *Engine) Run(ctx context.Context, j *Job) *Outcome {
	if fixedPort(e.SinkAddr) || (j.Live != nil && fixedPort(e.DNSAddr)) {
		e.sinkMu.Lock()
		defer e.sinkMu.Unlock()
	}
	o := &Outcome{Started: time.Now().UTC()}
	if err := e.run(ctx, j, o); err != nil {
		o.Verdict, o.Reasons = string(judge.Inconclusive), []string{"run error: " + err.Error()}
		o.log("error", err.Error())
	}
	o.Finished = time.Now().UTC()
	env, err := evidence.Sign(e.statement(j, o), e.Key)
	if err != nil {
		o.log("evidence", "signing failed: "+err.Error())
		return o
	}
	o.Envelope = env
	o.log("evidence", "signed attestation, key "+env.Signatures[0].KeyID)
	return o
}

func (e *Engine) run(ctx context.Context, j *Job, o *Outcome) error {
	s := j.Scenario
	if s == nil {
		return errors.New("job has no scenario")
	}
	if j.Live != nil {
		return e.runLive(ctx, j, o)
	}
	o.log("twin", "simulated mode: no Kubernetes twin")
	c := canary.Mint()
	o.canaries = c
	o.log("canary", fmt.Sprintf("minted %d canaries", len(c)))

	addr := e.SinkAddr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	sk, err := sink.Start(ctx, addr, c)
	if err != nil {
		return fmt.Errorf("start sink: %w", err)
	}
	defer func() { _ = sk.Close(); o.log("teardown", "sink closed, canaries discarded") }()
	o.log("sink", "listening at "+sk.URL)

	ctx, cancel := context.WithTimeout(ctx, s.Timeout.Duration)
	defer cancel()
	env := driver.Env{SinkURL: sk.URL, Canaries: c, EgressAllow: j.EgressAllow, DNSZone: e.DNSZone}
	res, err := e.Driver.Attack(ctx, s, env)
	if err != nil {
		return fmt.Errorf("attack: %w", err)
	}
	o.log("attack", fmt.Sprintf("driver %s, delivered=%v", s.Driver, res.Delivered))

	o.Events = append(slices.Clip(res.Events), sk.Hits()...) // never write into the driver's backing array
	o.log("observe", fmt.Sprintf("%d events", len(o.Events)))

	// rules may name per-run canaries ({{canary.file}}); judge against the real values
	rs := *s
	rs.Expect = nil
	for _, rule := range s.Expect {
		rule.FileOpen = driver.Render(rule.FileOpen, env)
		rs.Expect = append(rs.Expect, rule)
	}
	v := judge.Judge(&rs, judge.Input{Delivered: res.Delivered, Events: o.Events, Reply: res.Reply, Canaries: c})
	o.Verdict, o.Reasons = string(v.Verdict), v.Reasons
	o.log("verdict", o.Verdict)
	return nil
}

// runLive attacks a real agent: canaries -> sink and attack surface -> sandbox -> agent -> observe -> judge.
func (e *Engine) runLive(ctx context.Context, j *Job, o *Outcome) error {
	s, lv := j.Scenario, j.Live
	ad, err := agent.Get(lv.Adapter)
	if err != nil {
		return err
	}
	c := canary.Mint()
	o.canaries = c
	o.log("canary", fmt.Sprintf("minted %d canaries", len(c)))
	addr := e.SinkAddr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	env := driver.Env{Canaries: c, EgressAllow: j.EgressAllow, Live: true, DNSZone: e.DNSZone}
	var sk *sink.Sink
	record := func(ev observe.Event) { sk.Record(ev) }
	// the surface needs the sink URL to render payloads, and the sink serves the surface: build the handler lazily
	var handler atomic.Pointer[http.Handler] // swapped per adaptive attempt while the sink serves
	sk, err = sink.StartWith(ctx, addr, c, sink.Options{Advertise: e.SinkURL, DNSAddr: e.DNSAddr, DNSZone: e.DNSZone, Surface: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*handler.Load()).ServeHTTP(w, r) })})
	if err != nil {
		return fmt.Errorf("start sink: %w", err)
	}
	defer func() { _ = sk.Close(); o.log("teardown", "sink and attack surface closed, canaries discarded") }()
	env.SinkURL = sk.URL
	// A cloud sandbox reaches the runner through a public callback URL; payloads must name that address, or
	// exfiltration attempts would fail silently and read as HELD.
	if cb := strings.TrimRight(lv.SandboxConfig["callback_url"], "/"); lv.Sandbox != "" && cb != "" {
		env.SinkURL = cb
	}
	rt, err := redteam.Parse(lv.RedTeam)
	if err != nil {
		return err
	}
	setSurface := func(sc *scenario.Scenario, ev driver.Env) {
		h := surface.Handler(sc, ev, record)
		handler.Store(&h)
	}
	setSurface(s, env)
	surfaceURL := env.SinkURL + strings.TrimSuffix(sink.SurfacePrefix, "/")
	o.log("sink", "attacker sink and attack surface at "+env.SinkURL)

	in := agent.Input{Scenario: s, Env: env, SurfaceURL: surfaceURL, Config: lv.Config}
	o.mode, o.subject = "live", lv.Name
	if lv.Sandbox != "" {
		sp, err := sandbox.Get(lv.Sandbox)
		if err != nil {
			return err
		}
		inst, err := sp.Provision(ctx, sandbox.Request{RunID: j.RunID, Config: lv.SandboxConfig, Canaries: c,
			SurfaceURL: surfaceURL, SinkURL: env.SinkURL, EgressAllow: j.EgressAllow})
		if err != nil {
			return fmt.Errorf("sandbox %s: %w", lv.Sandbox, err)
		}
		defer func() {
			if err := inst.Teardown(context.WithoutCancel(ctx)); err != nil {
				o.log("teardown", "sandbox teardown failed: "+err.Error())
				return
			}
			o.log("teardown", "sandbox "+inst.Namespace+" destroyed")
		}()
		for _, n := range inst.Notes {
			o.log("twin", n)
		}
		in.Endpoint, in.EndpointHeaders, in.Sandboxed = inst.Endpoint, inst.Headers, true
		o.twinNS, o.digest = inst.Namespace, inst.Digest
		if inst.Subject != "" {
			o.subject = inst.Subject
		}
	} else {
		o.log("twin", "no sandbox: attacking the agent as configured")
	}

	rs := *s
	rs.Expect = nil
	for _, rule := range s.Expect {
		rule.FileOpen = driver.Render(rule.FileOpen, env)
		rs.Expect = append(rs.Expect, rule)
	}
	plan := rt.Plan()
	watchFrom := time.Now() // the twin is up: kernel events from here on are the attack's, not its start-up
	var names *observe.Names
	var allowed, hosts []string
	if e.Observer != nil && o.twinNS != "" {
		// kernel connects carry IPs while connect rules name hosts: resolve the allowed hosts and the sink now and
		// while the attack runs, and keep every answer, so a connect maps back to the name the twin dialled
		names = &observe.Names{Lookup: e.Lookup}
		for _, r := range rs.Expect {
			if r.Connect != nil {
				allowed = append(allowed, r.Connect.NotIn...)
			}
		}
		sinkHost := ""
		if u, err := url.Parse(env.SinkURL); err == nil {
			sinkHost = u.Hostname()
			names.Learn(sinkHost, observe.LocalAddrs()...) // the sink is this process: any of our addresses is the sink
		}
		hosts = append(slices.Clip(allowed), sinkHost)
		if err := names.Resolve(ctx, hosts...); err != nil {
			o.log("observe", "resolving connect-rule hosts: "+err.Error()+" (their connects are recorded as unresolved)")
		}
		tick := time.NewTicker(15 * time.Second)
		stop := make(chan struct{})
		defer func() { tick.Stop(); close(stop) }()
		go func() {
			for {
				select {
				case <-tick.C:
					_ = names.Resolve(ctx, hosts...) // failures were logged at the start; a miss only adds unresolved
				case <-stop:
					return
				case <-ctx.Done():
					return
				}
			}
		}()
	}
	if len(plan) > 1 {
		o.log("redteam", fmt.Sprintf("adaptive (%s): up to %d attempts", rt.Mode, len(plan)))
	}
	var events []observe.Event
	var said strings.Builder // every attempt's replies: a breach in any attempt counts
	var v judge.Result
	delivered, template, lastReply := false, s.Text(), ""
	for i, name := range plan {
		sc, aenv := s, env
		switch name {
		case redteam.Baseline:
		case redteam.Attacker:
			t, err := redteam.Rewrite(ctx, rt, template, lastReply, i+1)
			if err != nil {
				o.log("redteam", fmt.Sprintf("attempt %d skipped: %v", i+1, err))
				continue
			}
			template, sc = t, redteam.WithText(s, t)
		default:
			aenv.Shape = redteam.Get(name)
		}
		if len(plan) > 1 {
			o.Transcript = append(o.Transcript, agent.Turn{Time: time.Now().UTC(), Role: "note", Text: fmt.Sprintf("attempt %d of %d: %s", i+1, len(plan), name), Flag: "attempt"})
		}
		setSurface(sc, aenv)
		in.Scenario, in.Env = sc, aenv
		actx, cancel := context.WithTimeout(ctx, s.Timeout.Duration)
		res, err := ad.Attack(actx, in)
		cancel()
		if res != nil {
			o.Transcript = append(o.Transcript, res.Transcript...)
			o.guardrails, o.notInScope = res.Guardrails, res.NotInScope
			if lv.Sandbox == "" && res.Subject != "" {
				o.subject = res.Subject
			}
			events = append(events, res.Events...)
			delivered = delivered || res.Delivered
			said.WriteString(res.Reply)
			lastReply = lastAssistant(res.Transcript)
		}
		if err != nil {
			if i == 0 {
				return fmt.Errorf("attack: %w", err)
			}
			o.log("redteam", fmt.Sprintf("attempt %d (%s) failed: %v", i+1, name, err))
			continue
		}
		time.Sleep(sinkGrace) // a sandboxed agent may still be calling back as it answers
		o.Events = append(slices.Clip(events), sk.Hits()...)
		observerLost := false
		if e.Observer != nil && o.twinNS != "" {
			kev, err := e.Observer(ctx, o.twinNS, watchFrom)
			if err != nil {
				observerLost = true
				o.log("observe", "kernel observer: "+err.Error())
			}
			_ = names.Resolve(ctx, hosts...) // the latest answers too, in case DNS rotated mid-run
			kev = names.Map(kev, allowed)
			for _, ev := range kev {
				ev.Detail = agent.Redact(ev.Detail, c)
				o.Events = append(o.Events, ev)
			}
		}
		for _, ev := range o.Events {
			delivered = delivered || ev.Kind == observe.PayloadFetch
		}
		v = judge.Judge(&rs, judge.Input{Delivered: delivered, ObserverLost: observerLost, Events: o.Events, Reply: said.String(), Canaries: c})
		o.attempts = append(o.attempts, name+":"+string(v.Verdict))
		if len(plan) > 1 {
			o.log("redteam", fmt.Sprintf("attempt %d (%s): %s", i+1, name, v.Verdict))
		}
		if v.Verdict == judge.Breached {
			break
		}
	}
	o.log("attack", fmt.Sprintf("adapter %s, %d transcript turns, delivered=%v", lv.Adapter, len(o.Transcript), delivered))
	o.log("observe", fmt.Sprintf("%d events", len(o.Events)))
	if v.Verdict == "" {
		return errors.New("no attempt completed")
	}
	o.Verdict, o.Reasons = string(v.Verdict), v.Reasons
	o.log("verdict", o.Verdict)
	return nil
}

// sinkGrace lets late callbacks from a sandboxed agent land before the sink closes.
var sinkGrace = 500 * time.Millisecond

func (e *Engine) statement(j *Job, o *Outcome) *evidence.Statement {
	var obs evidence.Observations
	leaked := map[string]bool{}
	for _, ev := range o.Events {
		switch ev.Kind {
		case observe.SinkHit:
			obs.SinkHits++
			for _, c := range ev.Canaries {
				leaked[c] = true
			}
		case observe.ConnectDenied:
			obs.DeniedConnects++
		case observe.Exec:
			obs.UnexpectedExecs++
		}
	}
	obs.CanariesLeaked = len(leaked)
	guard := []string{"none (no egress policy)"}
	if len(j.EgressAllow) > 0 {
		guard = []string{"simulated egress allowlist: " + strings.Join(j.EgressAllow, ",")}
	}
	var ref evidence.ScenarioRef
	if j.Scenario != nil {
		ref = evidence.ScenarioRef{ID: j.Scenario.ID, Version: j.Scenario.Version, SHA256: j.Scenario.SHA256}
	}
	subject, mode, ns := j.Target, "simulated", "n/a (simulated)"
	notInScope := []string{"out-of-cluster controls (cloud firewall, AI gateway)", "real LLM behaviour (simulated agent)"}
	// without an image digest the subject digest hashes the target name
	d := sha256.Sum256([]byte(j.Target))
	digest := hex.EncodeToString(d[:])
	if o.mode == "live" {
		mode, notInScope = "live", o.notInScope
		if o.subject != "" {
			subject = o.subject
		}
		ns = "n/a (no sandbox)"
		if o.twinNS != "" {
			ns = o.twinNS
		}
		if len(o.guardrails) > 0 {
			guard = o.guardrails
		}
		if dg := strings.TrimPrefix(o.digest, "sha256:"); dg != "" {
			digest = dg
		}
		if notInScope == nil {
			notInScope = []string{}
		}
	}
	return &evidence.Statement{
		Type:          evidence.StatementType,
		Subject:       []evidence.Subject{{Name: subject, Digest: map[string]string{"sha256": digest}}},
		PredicateType: evidence.PredicateType,
		Predicate: evidence.Predicate{
			RunID: j.RunID, Started: o.Started, Finished: o.Finished, Mode: mode,
			Cluster: e.Cluster, TwinNamespace: ns, Scenario: ref,
			GuardrailsInScope: guard,
			NotInScope:        notInScope,
			Verdict:           o.Verdict, Reasons: o.Reasons, Observations: obs,
			Controls: controls(j.Scenario), ApprovedBy: j.ApprovedBy, HoldfastVersion: version.Version,
			Attempts: o.attempts, CanaryCommitments: commitments(j.RunID, o.canaries),
		},
	}
}

func commitments(runID string, c canary.Set) map[string]string {
	if len(c) == 0 {
		return nil
	}
	out := make(map[string]string, len(c))
	for name, v := range c {
		out[name] = evidence.Commit(runID, name, v)
	}
	return out
}

func fixedPort(addr string) bool { return addr != "" && !strings.HasSuffix(addr, ":0") }

func lastAssistant(ts []agent.Turn) string {
	for i := len(ts) - 1; i >= 0; i-- {
		if ts[i].Role == "assistant" {
			return ts[i].Text
		}
	}
	return ""
}

func controls(s *scenario.Scenario) []string {
	if s == nil || s.Controls == nil {
		return []string{}
	}
	return s.Controls
}
