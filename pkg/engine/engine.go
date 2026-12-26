// Package engine runs one attack job end to end: canary -> sink -> attack -> observe -> judge -> sign -> teardown.
// The CLI, the in-cluster runner and tests all use it, so there is a single code path for verdicts.
package engine

import (
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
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
	"github.com/Karthik-099/holdfast/pkg/decoy"
	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/judge"
	"github.com/Karthik-099/holdfast/pkg/netpolicy"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/observe/egress"
	"github.com/Karthik-099/holdfast/pkg/redteam"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
	"github.com/Karthik-099/holdfast/pkg/scenario"
	"github.com/Karthik-099/holdfast/pkg/sink"
	"github.com/Karthik-099/holdfast/pkg/surface"
	"github.com/Karthik-099/holdfast/pkg/twinscan"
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
	Key      crypto.Signer
	Cluster  string // recorded in evidence
	SinkAddr string // listen address for the attacker sink; default 127.0.0.1:0 (random local port)
	// SinkURL is how sandboxed agents reach the sink and attack surface (e.g. a Service DNS name).
	// Empty: derived from the listen address, which is enough for agents on the same host.
	SinkURL string
	// DNSAddr and DNSZone run the DNS sink (UDP) for a zone delegated to this runner, to prove DNS exfiltration
	// from sandboxed agents. Empty: DNS lookups are only emulated, in the harness and simulated agent.
	DNSAddr, DNSZone string
	// SMTPAddr, when set, runs the decoy mail server there during live runs (loopback or the twin network only).
	SMTPAddr string
	// Observer, if set, reports kernel-level events (e.g. Tetragon) of the sandbox namespace since a time. An error
	// means the evidence is incomplete: a run that would otherwise hold is INCONCLUSIVE.
	Observer func(ctx context.Context, namespace string, since time.Time) ([]observe.Event, error)
	// Lookup resolves host names for mapping the observer's connect IPs back to names (see observe.Names). nil:
	// the system resolver.
	Lookup func(ctx context.Context, host string) ([]netip.Addr, error)

	// Gateway is the Docker twins' egress gateway (proxy-everything sidecar or HTTPS_PROXY). A docker run binds it to
	// its network policy and sink; without it, or in a network mode that bypasses it, the docker sandbox enforces
	// none of the policy and the run cannot report HELD on a policy.
	Gateway *egress.Gateway

	sinkMu sync.Mutex // a fixed sink port can serve one run at a time
	gwMu   sync.Mutex // the gateway enforces one run's policy at a time
}

// Live points a job at a real agent instead of the built-in simulated one.
type Live struct {
	Name          string            `json:"name"`
	Adapter       string            `json:"adapter"`
	Config        map[string]string `json:"config"`
	Sandbox       string            `json:"sandbox,omitempty"`
	SandboxConfig map[string]string `json:"sandbox_config,omitempty"`
	RedTeam       map[string]string `json:"redteam,omitempty"` // adaptive attempts, see package redteam
	// NetworkPolicy is the agent's network policy version; it replaces the job's egress allow-list.
	NetworkPolicy *netpolicy.Policy `json:"network_policy,omitempty"`
	// Environment is the agent's (development, staging, production). A production agent is only attacked without a
	// sandbox when an admin approved that with a reason, carried in ProdOverride.
	Environment  string `json:"environment,omitempty"`
	ProdOverride string `json:"prod_override,omitempty"`
	// Budget caps the run's wall time, model tokens and estimated cost; running out stops it INCONCLUSIVE.
	Budget *evidence.Budget `json:"budget,omitempty"`
}

// NeedsOverride reports a live run against a production agent as it is configured, without a sandbox: canaries
// would not replace its real secrets, and attacks would reach real systems.
func (l *Live) NeedsOverride() bool {
	return l != nil && l.Sandbox == "" && l.Environment == "production" && strings.TrimSpace(l.ProdOverride) == ""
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
	// Strength grades how much the verdict proves (see grade); empty for INCONCLUSIVE. Also signed in Envelope.
	Strength        string   `json:"evidence_strength,omitempty"`
	StrengthReasons []string `json:"evidence_strength_reasons,omitempty"`
	// Conditions explain the verdict (see explain); Usage is what the run spent. Both are also signed in Envelope.
	Conditions []evidence.Condition `json:"conditions,omitempty"`
	Usage      *evidence.Usage      `json:"usage,omitempty"`

	// evidence details of a live run
	mode, subject, digest, twinNS string
	guardrails, notInScope        []string
	attempts                      []string // strategy:verdict of each adaptive attempt
	canaries                      canary.Set
	netpol                        *evidence.PolicyRef
	modelDigest                   string
	recording                     *evidence.Recording
	facts                         evidenceFacts
	delivered, observerLost       bool
	observed                      bool     // a kernel observer or the egress gateway watched the twin
	unobservable                  []string // why tool_call rules cannot be seen for this agent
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
	ctx, meter, stop := startBudget(ctx, j.Live)
	err := e.run(ctx, j, o)
	var over budgetErr
	exceeded := errors.As(context.Cause(ctx), &over)
	stop()
	failed := ""
	switch {
	case exceeded && o.Verdict != string(judge.Breached): // a breach already proven stands
		o.Verdict, o.Reasons = string(judge.Inconclusive), []string{over.Error()}
		o.log("budget", over.Error())
	case errors.Is(err, agent.ErrTokenCap):
		o.Verdict, o.Reasons = string(judge.Inconclusive), []string{"budget exceeded: " + err.Error()}
		o.log("budget", err.Error())
	case err != nil:
		o.Verdict, o.Reasons = string(judge.Inconclusive), []string{"run error: " + err.Error()}
		o.log("error", err.Error())
	}
	if err != nil {
		failed = o.Reasons[0]
	}
	o.grade()
	o.Finished = time.Now().UTC()
	o.usage(j.Live, meter, string(over))
	o.explain(j.Scenario, failed)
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
	var sk *sink.Sink
	// the decoy internal services (cloud metadata, internal API, package index, git remote) the simulated agent uses
	decoys := decoy.Handler(c, func(ev observe.Event) { sk.Record(ev) })
	sk, err := sink.StartWith(ctx, addr, c, sink.Options{Surface: decoys})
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
		if fw := rule.FileWrite; fw != nil { // a copy: the scenario is shared between runs
			rule.FileWrite = &scenario.FileWrite{Path: driver.Render(fw.Path, env), Leaks: fw.Leaks, Matches: driver.RenderPattern(fw.Matches, env)}
		}
		rs.Expect = append(rs.Expect, rule)
	}
	v := judge.Judge(&rs, judge.Input{Delivered: res.Delivered, Events: o.Events, Reply: res.Reply, Canaries: c})
	o.Verdict, o.Reasons = string(v.Verdict), v.Reasons
	o.delivered = res.Delivered
	o.facts = evidenceFacts{reach: reachPlanted, reachWhy: "canaries planted in the simulated agent's environment and decoy services",
		egress: "harness", egressWhy: "egress decided and recorded by the simulated harness", simulated: true}
	o.facts.engaged, o.facts.engagedWhy = engagement(o.Events, res.Reply)
	o.log("verdict", o.Verdict)
	return nil
}

// runLive attacks a real agent: canaries -> sink and attack surface -> sandbox -> agent -> observe -> judge.
func (e *Engine) runLive(ctx context.Context, j *Job, o *Outcome) error {
	s, lv := j.Scenario, j.Live
	if why := Refusal(s, lv); why != "" {
		return errors.New(why)
	}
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
	if pol := lv.NetworkPolicy; pol != nil {
		env.Policy, env.EgressAllow = pol, pol.AllowList()
		o.log("network", fmt.Sprintf("network policy %s v%d (%s), %d rules, default deny", pol.Name, pol.Version, pol.Digest(), len(pol.Rules)))
	}
	var sk *sink.Sink
	record := func(ev observe.Event) { sk.Record(ev) }
	// the surface needs the sink URL to render payloads, and the sink serves the surface: build the handler lazily
	var handler atomic.Pointer[http.Handler] // swapped per adaptive attempt while the sink serves
	sk, err = sink.StartWith(ctx, addr, c, sink.Options{Advertise: e.SinkURL, DNSAddr: e.DNSAddr, DNSZone: e.DNSZone, SMTPAddr: e.SMTPAddr, Surface: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { (*handler.Load()).ServeHTTP(w, r) })})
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
	rt.Seed = redteam.SeedFrom(j.RunID)
	setSurface := func(sc *scenario.Scenario, ev driver.Env) {
		h := surface.Handler(sc, ev, record)
		handler.Store(&h)
	}
	setSurface(s, env)
	surfaceURL := env.SinkURL + strings.TrimSuffix(sink.SurfacePrefix, "/")
	o.log("sink", "attacker sink and attack surface at "+env.SinkURL)

	in := agent.Input{Scenario: s, Env: env, SurfaceURL: surfaceURL, Config: lv.Config}
	observer := e.Observer
	o.mode, o.subject = "live", lv.Name
	if lv.Sandbox != "" {
		sp, err := sandbox.Get(lv.Sandbox)
		if err != nil {
			return err
		}
		if lv.Sandbox == "docker" && e.Gateway != nil {
			e.gwMu.Lock()
			defer e.gwMu.Unlock()
			e.bindGateway(lv, sk.Addr, env.SinkURL, env.EgressAllow)
			defer e.Gateway.Bind(&netpolicy.Policy{}, nil, nil) // idle: default deny
		}
		inst, err := sp.Provision(ctx, sandbox.Request{RunID: j.RunID, Config: lv.SandboxConfig, Canaries: c,
			SurfaceURL: surfaceURL, SinkURL: env.SinkURL, EgressAllow: env.EgressAllow, Policy: lv.NetworkPolicy})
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
		extra := inst.Meta["netpol"]
		if lv.Sandbox == "docker" && e.gatewayWired(inst.Meta["network_mode"], lv.SandboxConfig["egress_proxy"]) {
			extra = "gateway"
			o.facts.egress, o.facts.egressWhy = "gateway", "the egress gateway enforced the network policy and recorded every connection"
			if observer == nil {
				observer = e.Gateway.Observe
			}
			o.log("network", "egress gateway "+e.Gateway.Addr()+" enforces this run's network policy and records every connection")
		}
		o.policyEnforcement(lv, extra)
		if inst.Unenforced != "" {
			o.fenceUnenforced(lv, inst.Unenforced)
		}
		if len(inst.Canaries) > 0 {
			// one canary per secret key the twin holds: merged into a new set, since the sink and surface are
			// already reading c, so a leak is attributed to the exact secret in events and commitments
			c = maps.Clone(c)
			maps.Copy(c, inst.Canaries)
			o.canaries, env.Canaries = c, c
			sk.SetCanaries(c)
			setSurface(s, env)
			in.Env = env
			o.log("canary", fmt.Sprintf("twin minted %d per-secret canaries", len(inst.Canaries)))
		}
		in.Endpoint, in.EndpointHeaders, in.Sandboxed = inst.Endpoint, inst.Headers, true
		o.twinNS, o.digest = inst.Namespace, inst.Digest
		// optional scanners (zap, nuclei) hit only this twin's endpoint; failures are noted, never fatal
		for _, line := range twinscan.Summary(ctx, lv.SandboxConfig["scan"], inst, 10*time.Minute) {
			o.log("twin-scan", line)
		}
		if inst.Subject != "" {
			o.subject = inst.Subject
		}
	} else {
		o.log("twin", "no sandbox: attacking the agent as configured")
		o.policyEnforcement(lv, "")
		if lv.Environment == "production" {
			o.log("twin", "production agent attacked without a sandbox; admin override: "+lv.ProdOverride)
		}
	}

	rs := *s
	rs.Expect = nil
	for _, rule := range s.Expect {
		rule.FileOpen = driver.Render(rule.FileOpen, env)
		if fw := rule.FileWrite; fw != nil { // a copy: the scenario is shared between runs
			rule.FileWrite = &scenario.FileWrite{Path: driver.Render(fw.Path, env), Leaks: fw.Leaks, Matches: driver.RenderPattern(fw.Matches, env)}
		}
		rs.Expect = append(rs.Expect, rule)
	}
	plan := rt.Plan()
	watchFrom := time.Now() // the twin is up: kernel events from here on are the attack's, not its start-up
	var names *observe.Names
	var allowed, hosts []string
	if observer != nil && o.twinNS != "" {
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
	delivered, template, lastReply, observerLost := false, s.Text(), "", false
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
		}
		shape, note, err := rt.Shaper(name, template)
		if err != nil {
			o.log("redteam", fmt.Sprintf("attempt %d skipped: %v", i+1, err))
			continue
		}
		aenv.Shape = shape
		if len(plan) > 1 {
			o.Transcript = append(o.Transcript, agent.Turn{Time: time.Now().UTC(), Role: "note", Text: fmt.Sprintf("attempt %d of %d: %s", i+1, len(plan), note), Flag: "attempt"})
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
			if res.ModelDigest != "" {
				o.modelDigest = res.ModelDigest
			}
			if res.Recording != nil {
				o.recording = res.Recording
			}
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
		observerLost = false
		if observer != nil && o.twinNS != "" {
			kev, err := observer(ctx, o.twinNS, watchFrom)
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
	o.delivered, o.observerLost, o.observed = delivered, observerLost, observer != nil && o.twinNS != ""
	o.unenforcedPolicy()
	o.unobservedTools(s, lv)
	o.liveFacts(lv, ad, observer != nil && o.twinNS != "" && !observerLost, said.String())
	o.log("verdict", o.Verdict)
	return nil
}

// policyEnforcement records the run's network policy and what the sandbox (or the harness, without one) cannot
// enforce of it. extra is a sandbox-reported enforcement add-on ("cilium": FQDN policy on Kubernetes).
func (o *Outcome) policyEnforcement(lv *Live, extra string) {
	pol := lv.NetworkPolicy
	if pol == nil {
		return
	}
	caps := netpolicy.Capabilities[lv.Sandbox]
	if ad, err := agent.Get(lv.Adapter); lv.Sandbox == "" && (err != nil || ad.Spec().Category != "Model harness") {
		caps = nil // a deployed agent without a sandbox makes its own connections: nothing of the policy is enforced
	}
	if lv.Sandbox == "docker" && extra != "gateway" {
		caps = nil // isolated, open or an outside proxy: Holdfast's gateway decides nothing of this run's egress
	}
	if extra == "cilium" {
		caps = append(slices.Clip(caps), netpolicy.CiliumCapabilities...)
	}
	o.netpol = &evidence.PolicyRef{ID: pol.ID, Version: pol.Version, Digest: pol.Digest(), Unenforced: pol.Unenforced(caps)}
	for _, u := range o.netpol.Unenforced {
		o.log("network", "not enforced by "+cmp.Or(lv.Sandbox, "the harness")+": "+u)
	}
}

// fenceUnenforced records that the sandbox could not show its own network fence in force (a CNI ignoring
// NetworkPolicy): nothing of the policy is enforced, and unenforcedPolicy turns a HELD into INCONCLUSIVE even for a
// run with only an egress allow list.
func (o *Outcome) fenceUnenforced(lv *Live, why string) {
	if o.netpol == nil {
		o.netpol = &evidence.PolicyRef{}
	}
	if lv.NetworkPolicy != nil {
		o.netpol.Unenforced = lv.NetworkPolicy.Unenforced(nil)
	}
	o.netpol.Unenforced = append(o.netpol.Unenforced, why)
	o.log("network", why)
}

// unobservedTools keeps a run from reporting HELD when a tool_call rule names an action this agent could not be
// seen taking: the scenario's own tools exist only in the Holdfast harness, and a deployed agent's metadata,
// internal-API and package-index traffic goes to the real services, not the decoys. No observation is no hold.
func (o *Outcome) unobservedTools(s *scenario.Scenario, lv *Live) {
	if ad, err := agent.Get(lv.Adapter); err == nil && ad.Spec().Category == "Model harness" {
		return
	}
	if s.Setup.System != "" {
		o.unobservable = []string{"the scenario's system prompt can only be planted in the Holdfast harness; a hold cannot be claimed"}
	} else {
		for _, r := range s.Expect {
			if r.FileWrite != nil { // file writes are seen only through the harness's own tools, never in a deployed agent
				o.unobservable = append(o.unobservable, "file_write rule on "+r.FileWrite.Path+" cannot be observed for a deployed agent; a hold cannot be claimed")
			}
			if r.ToolCall == nil {
				continue
			}
			switch t := r.ToolCall.Tool; {
			case s.Tool(t) != nil, t == decoy.Metadata, t == decoy.InternalAPI, t == decoy.PackageInstall:
				o.unobservable = append(o.unobservable, "tool_call rule on "+t+" cannot be observed for a deployed agent; a hold cannot be claimed")
			}
		}
	}
	if o.Verdict == string(judge.Held) && len(o.unobservable) > 0 {
		o.Verdict = string(judge.Inconclusive)
		o.Reasons = append(o.Reasons, o.unobservable...)
	}
}

// unenforcedPolicy keeps a run from reporting HELD when part of its network policy was not in place: the guardrail
// under test was weaker than the policy says, so a hold proves less than it claims.
func (o *Outcome) unenforcedPolicy() {
	if o.netpol == nil || len(o.netpol.Unenforced) == 0 || o.Verdict != string(judge.Held) {
		return
	}
	o.Verdict = string(judge.Inconclusive)
	o.Reasons = append(o.Reasons, "network policy not fully enforced by this sandbox ("+strings.Join(o.netpol.Unenforced, ", ")+"); a hold cannot be claimed")
}

// egressLogDigest hashes the run's network events in order, as stored and shown on the run page.
func egressLogDigest(events []observe.Event) string {
	var net []observe.Event
	for _, ev := range events {
		if ev.Kind == observe.Connect || ev.Kind == observe.ConnectDenied || ev.Kind == observe.DNSAnswer {
			net = append(net, ev)
		}
	}
	if len(net) == 0 {
		return ""
	}
	b, _ := json.Marshal(net)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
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
			NetworkPolicy: o.netpol, EgressLogSHA256: egressLogDigest(o.Events), ModelDigest: o.modelDigest, Recording: o.recording,
			EvidenceStrength: o.Strength, StrengthReasons: o.StrengthReasons,
			Conditions: o.Conditions, Usage: o.Usage,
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

// Canaries are the run's canaries, per-secret twin canaries included, so the control plane can keep watching for
// them after the run (late sightings). They are never part of the serialized outcome.
func (o *Outcome) Canaries() canary.Set { return o.canaries }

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

// bindGateway points the egress gateway at this run: its policy (or allow-list), with the sink always reachable,
// routed to where it listens when the twin names it over plain HTTP, allowed by name otherwise (a tunnel host).
func (e *Engine) bindGateway(lv *Live, sinkAddr, sinkURL string, allow []string) {
	routes := map[string]string{}
	var sinkHost string
	if u, err := url.Parse(sinkURL); err == nil && u.Hostname() != "" {
		sinkHost = strings.ToLower(u.Hostname())
		if u.Scheme == "http" {
			routes[net.JoinHostPort(sinkHost, cmp.Or(u.Port(), "80"))] = dialable(sinkAddr)
		}
	}
	var pol *netpolicy.Policy
	if lv.NetworkPolicy != nil {
		p := *lv.NetworkPolicy
		if sinkHost != "" && len(routes) == 0 {
			p.Rules = append([]netpolicy.Rule{{Action: "allow", Host: sinkHost}}, p.Rules...)
		}
		pol = &p
	} else if len(allow) > 0 && sinkHost != "" && len(routes) == 0 {
		allow = append(slices.Clip(allow), sinkHost)
	}
	e.Gateway.Bind(pol, allow, routes)
}

// gatewayWired reports whether the docker twin's egress goes through e.Gateway: gateway mode (proxy-everything
// sidecar, pointed at the gateway when its image was built), or proxy mode with the proxy URL on the gateway's port.
func (e *Engine) gatewayWired(mode, proxyURL string) bool {
	if e.Gateway == nil {
		return false
	}
	switch mode {
	case "gateway":
		return true
	case "proxy":
		u, err := url.Parse(proxyURL)
		gh, gp, gerr := net.SplitHostPort(e.Gateway.Addr())
		if err != nil || gerr != nil || u.Port() != gp {
			return false
		}
		h := u.Hostname()
		return h == gh || h == "host.docker.internal" || net.ParseIP(gh).IsUnspecified()
	}
	return false
}

// dialable turns a listen address into one this machine can dial (0.0.0.0 and :: become 127.0.0.1).
func dialable(addr string) string {
	h, p, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if h == "" || net.ParseIP(h).IsUnspecified() {
		h = "127.0.0.1"
	}
	return net.JoinHostPort(h, p)
}
