package sim

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/conv"
)

// Options control a run. Zero values pick the defaults noted on each field.
type Options struct {
	Seed        int64         // overrides the suite's seed when non-zero
	Mode        string        // overrides the suite's mode when set (text | audio)
	Repeats     int           // overrides the suite's repeats when > 0
	Concurrency int           // conversations at once (default 4)
	Timeout     time.Duration // wall-clock cap per conversation (default 2m)
	MaxDuration time.Duration // audio-time cap per conversation (default 5m)
	MaxTurns    int           // caller turns per conversation, overriding each scenario's max_turns when > 0
	CallerModel *ChatModel    // optional LLM for "ai" steps and free turns; nil uses the offline template caller
	TTS         audio.Speaker // optional caller voice in audio mode; nil uses the offline speech-like signal
	RecordDir   string        // audio mode: write each stereo WAV here (left caller as the agent heard it, right agent)
	AgentID     string        // recorded on each conversation (default the target's ID)
}

func (o *Options) defaults(s *Suite) {
	if o.Seed == 0 {
		o.Seed = s.Seed
	}
	if o.Mode == "" {
		o.Mode = s.Mode
	}
	if o.Repeats <= 0 {
		o.Repeats = s.Repeats
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 4
	}
	if o.Timeout <= 0 {
		o.Timeout = 2 * time.Minute
	}
	if o.MaxDuration <= 0 {
		o.MaxDuration = 5 * time.Minute
	}
}

type job struct {
	sc     *Scenario
	p      Persona
	cond   *Condition
	repeat int
	seed   int64
}

// ConversationSeed is hash(run seed, scenario, persona, condition, repeat): each conversation is reproducible on
// its own, whatever else ran with it.
func ConversationSeed(run int64, scenario, persona, condition string, repeat int) int64 {
	h := fnv.New64a()
	_, _ = fmt.Fprintf(h, "%d|%s|%s|%s|%d", run, scenario, persona, condition, repeat)
	return int64(h.Sum64() >> 1)
}

// Run plays every scenario x persona x condition x repeat of s against t and returns the conversations in that
// order. Conditions apply only in audio mode; a text run has one conversation per scenario x persona x repeat. A
// conversation that fails part-way is returned with EndReason "error: ..."; Run itself fails only on a bad setup,
// or with ctx's error (and the conversations finished so far) when ctx ends.
func Run(ctx context.Context, s *Suite, t Target, opt Options) ([]conv.Conversation, error) {
	if s == nil || t == nil {
		return nil, errors.New("sim: nil suite or target")
	}
	opt.defaults(s)
	if opt.AgentID == "" {
		opt.AgentID = t.ID()
	}
	switch opt.Mode {
	case ModeText:
		if _, ok := t.(TextTarget); !ok {
			return nil, fmt.Errorf("sim: target %s cannot hold a text conversation", t.ID())
		}
	case ModeAudio:
		if _, ok := t.(AudioTarget); !ok {
			return nil, fmt.Errorf("sim: target %s cannot hold an audio conversation", t.ID())
		}
	default:
		return nil, fmt.Errorf("sim: mode %q (text or audio)", opt.Mode)
	}
	conds := []*Condition{nil}
	if opt.Mode == ModeAudio && len(s.Conditions) > 0 {
		conds = conds[:0]
		for i := range s.Conditions {
			conds = append(conds, &s.Conditions[i])
		}
	}
	var jobs []job
	for i := range s.Scenarios {
		for _, p := range s.Personas {
			for _, c := range conds {
				for r := range opt.Repeats {
					cid := ""
					if c != nil {
						cid = c.ID
					}
					jobs = append(jobs, job{sc: &s.Scenarios[i], p: p, cond: c, repeat: r,
						seed: ConversationSeed(opt.Seed, s.Scenarios[i].ID, p.ID, cid, r)})
				}
			}
		}
	}
	out := make([]conv.Conversation, len(jobs))
	done := make([]bool, len(jobs))
	sem := make(chan struct{}, opt.Concurrency)
	var wg sync.WaitGroup
	for i := range jobs {
		select {
		case <-ctx.Done():
		case sem <- struct{}{}:
			wg.Add(1)
			go func() {
				defer func() { <-sem; wg.Done() }()
				out[i] = runOne(ctx, t, &jobs[i], &opt)
				done[i] = true
			}()
			continue
		}
		break
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		var got []conv.Conversation
		for i := range out {
			if done[i] {
				got = append(got, out[i])
			}
		}
		return got, err
	}
	return out, nil
}

func runOne(ctx context.Context, t Target, j *job, opt *Options) conv.Conversation {
	ctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	c := conv.Conversation{
		ID: fmt.Sprintf("sim-%016x", j.seed), Source: "sim", Channel: opt.Mode, AgentID: opt.AgentID,
		ScenarioID: j.sc.ID, PersonaID: j.p.ID, Seed: j.seed, Repeat: j.repeat, StartedAt: time.Now().UTC(),
		Turns: []conv.Turn{},
	}
	if j.cond != nil {
		c.Conditions = []string{j.cond.ID}
	}
	rng := rand.New(rand.NewPCG(uint64(j.seed), 0x0ca11e5)) //nolint:gosec // G404: reproducible caller choices
	who := newCaller(j.p, j.sc, rng, opt.CallerModel)
	maxTurns := j.sc.MaxTurns
	if opt.MaxTurns > 0 {
		maxTurns = opt.MaxTurns
	}
	info := CallInfo{ConversationID: c.ID, Seed: j.seed, Persona: j.p, ScenarioID: j.sc.ID}
	var holder any
	if opt.Mode == ModeText {
		sess, err := t.(TextTarget).OpenText(ctx, info)
		if err != nil {
			c.EndReason = endErr(err)
		} else {
			holder = sess
			runText(ctx, sess, who, j.sc, maxTurns, &c)
			_ = sess.Close()
		}
	} else {
		sess, err := t.(AudioTarget).OpenAudio(ctx, info)
		if err != nil {
			c.EndReason = endErr(err)
		} else {
			holder = sess
			(&audioRun{ctx: ctx, sess: sess, who: who, sc: j.sc, p: j.p, opt: opt, rng: rng, maxTurns: maxTurns,
				ch: newChannel(j.cond, j.seed), c: &c}).run()
			_ = sess.Close()
		}
	}
	if h, ok := holder.(canaryHolder); ok {
		for k, v := range h.Canaries() {
			if c.Metadata == nil {
				c.Metadata = map[string]string{}
			}
			c.Metadata["canary."+k] = v
		}
	}
	if ctx.Err() != nil && c.EndReason == "" {
		c.EndReason = "timeout"
	}
	c.EndedAt = time.Now().UTC()
	return c
}

func endErr(err error) string {
	s := "error: " + err.Error()
	return s[:min(len(s), 300)]
}

func (c *caller) stepFor(sc *Scenario, callerTurns int) *Step {
	if callerTurns < len(sc.Steps) {
		return &sc.Steps[callerTurns]
	}
	return nil
}

func addTools(c *conv.Conversation, idx int, tools []conv.ToolCall) {
	for _, tc := range tools {
		tc.TurnIdx = idx
		c.Tools = append(c.Tools, tc)
	}
}

func checkThen(st *Step, t *conv.Turn) {
	if st != nil && st.then != nil {
		if st.then.MatchString(t.Text) {
			t.Tags = append(t.Tags, "then_met")
		} else {
			t.Tags = append(t.Tags, "then_unmet")
		}
	}
}

func runText(ctx context.Context, sess TextSession, who *caller, sc *Scenario, maxTurns int, c *conv.Conversation) {
	start := time.Now()
	ms := func() int64 { return time.Since(start).Milliseconds() }
	silent := 0
	for n := 0; n < maxTurns; n++ {
		if ctx.Err() != nil {
			return
		}
		st := who.stepFor(sc, n)
		l := who.next(ctx, st, c.Turns)
		if l.text == "" { // a silence- or hold-only step: nothing to send in text
			if l.end {
				c.EndReason = l.reason
				return
			}
			continue
		}
		at := ms()
		c.Turns = append(c.Turns, conv.Turn{Idx: len(c.Turns), Speaker: conv.Caller, Text: l.text, StartMs: at, EndMs: at, Tags: l.tags})
		r, err := sess.Send(ctx, l.text)
		if err != nil {
			c.EndReason = endErr(err)
			return
		}
		t := conv.Turn{Idx: len(c.Turns), Speaker: conv.Agent, Text: r.Text, StartMs: at, EndMs: ms()}
		checkThen(st, &t)
		if r.Text == "" {
			t.Tags = append(t.Tags, "empty")
			if silent++; silent >= 2 {
				c.Turns = append(c.Turns, t)
				c.EndReason = "agent_silent"
				return
			}
		} else {
			silent = 0
		}
		c.Turns = append(c.Turns, t)
		addTools(c, t.Idx, r.Tools)
		switch {
		case r.End:
			c.EndReason = "agent_hangup"
			return
		case l.end:
			c.EndReason = l.reason
			return
		}
	}
	c.EndReason = "max_turns"
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
