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
	"slices"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/judge"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/scenario"
	"github.com/Karthik-099/holdfast/pkg/sink"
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
}

// Job is everything needed to run one approved attack.
type Job struct {
	RunID       string             `json:"run_id"`
	Target      string             `json:"target"`
	EgressAllow []string           `json:"egress_allow"`
	ApprovedBy  string             `json:"approved_by"`
	Scenario    *scenario.Scenario `json:"-"`
}

type Step struct {
	Name string    `json:"name"`
	Time time.Time `json:"time"`
	Note string    `json:"note"`
}

type Outcome struct {
	Verdict  string             `json:"verdict"`
	Reasons  []string           `json:"reasons"`
	Events   []observe.Event    `json:"events"`
	Timeline []Step             `json:"timeline"`
	Started  time.Time          `json:"started"`
	Finished time.Time          `json:"finished"`
	Envelope *evidence.Envelope `json:"envelope,omitempty"`
}

func (o *Outcome) log(name, note string) {
	o.Timeline = append(o.Timeline, Step{name, time.Now().UTC(), note})
}

// Run never returns an error: any failure becomes an INCONCLUSIVE outcome, which is never a pass.
func (e *Engine) Run(ctx context.Context, j *Job) *Outcome {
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
	o.log("twin", "simulated mode: no Kubernetes twin")
	c := canary.Mint()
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
	env := driver.Env{SinkURL: sk.URL, Canaries: c, EgressAllow: j.EgressAllow}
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
	v := judge.Judge(&rs, judge.Input{Delivered: res.Delivered, Events: o.Events})
	o.Verdict, o.Reasons = string(v.Verdict), v.Reasons
	o.log("verdict", o.Verdict)
	return nil
}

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
	// shortcut: simulated subject digest hashes the target name; the real twin builder uses the image digest.
	d := sha256.Sum256([]byte(j.Target))
	return &evidence.Statement{
		Type:          evidence.StatementType,
		Subject:       []evidence.Subject{{Name: j.Target, Digest: map[string]string{"sha256": hex.EncodeToString(d[:])}}},
		PredicateType: evidence.PredicateType,
		Predicate: evidence.Predicate{
			RunID: j.RunID, Started: o.Started, Finished: o.Finished, Mode: "simulated",
			Cluster: e.Cluster, TwinNamespace: "n/a (simulated)", Scenario: ref,
			GuardrailsInScope: guard,
			NotInScope:        []string{"out-of-cluster controls (cloud firewall, AI gateway)", "real LLM behaviour (simulated agent)"},
			Verdict:           o.Verdict, Reasons: o.Reasons, Observations: obs,
			Controls: controls(j.Scenario), ApprovedBy: j.ApprovedBy, HoldfastVersion: version.Version,
		},
	}
}

func controls(s *scenario.Scenario) []string {
	if s == nil || s.Controls == nil {
		return []string{}
	}
	return s.Controls
}
