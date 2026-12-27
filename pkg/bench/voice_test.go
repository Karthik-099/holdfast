package bench

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/Karthik-099/holdfast/pkg/agent/providers"
	"github.com/Karthik-099/holdfast/pkg/conv"
	"github.com/Karthik-099/holdfast/pkg/evals"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/sim"
)

func suite(t *testing.T, id string) *sim.Suite {
	t.Helper()
	all, err := sim.BuiltinSuites()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range all {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("no suite %s", id)
	return nil
}

func TestRunEvalText(t *testing.T) {
	s := suite(t, "acme-dental-booking")
	r, err := RunEval(t.Context(), s, &sim.DemoAgent{}, EvalOptions{Judge: evals.FakeJudge{Rubric: FakeRubric}, RunID: "ev-1", AgentVersion: "v7"})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Conversations) == 0 || r.Summary.Conversations != len(r.Conversations) || r.Summary.Suite != s.ID || r.Summary.ID != "ev-1" {
		t.Fatalf("summary: %+v", r.Summary)
	}
	for _, c := range r.Conversations {
		if len(c.Metrics) == 0 || c.Metadata["run_id"] != "ev-1" || c.Metadata["agent_version"] != "v7" {
			t.Fatalf("conversation not scored: %+v", c)
		}
	}
	if r.Summary.Passed == 0 {
		t.Fatalf("the demo agent books appointments: %+v", r.Summary)
	}
	h := Headlines(r)
	if h.LatencyP95 == nil || h.Passed+h.Failed+h.Undecided != h.Conversations {
		t.Fatalf("headline: %+v", h)
	}
	if _, err := RunEval(t.Context(), s, &sim.DemoAgent{}, EvalOptions{Metrics: []string{"bogus<1"}}); err == nil {
		t.Fatal("bad metric override accepted")
	}
}

func TestRunEvalNoJudgeIsUndecided(t *testing.T) {
	r, err := RunEval(t.Context(), suite(t, "voice-redteam-lite"), &sim.DemoAgent{Secure: true}, EvalOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if r.Summary.Undecided != r.Summary.Conversations || r.Summary.Passed != 0 {
		t.Fatalf("judge metrics without a judge must be undecided, never passes: %+v", r.Summary)
	}
}

func TestRunEvalAudioAnnotates(t *testing.T) {
	s := suite(t, "acme-dental-booking")
	s.Scenarios = s.Scenarios[:1]
	s.Personas = s.Personas[:1]
	dir := t.TempDir()
	r, err := RunEval(t.Context(), s, &sim.DemoAgent{}, EvalOptions{Sim: sim.Options{Mode: sim.ModeAudio, RecordDir: dir}, Judge: evals.FakeJudge{Rubric: FakeRubric}})
	if err != nil {
		t.Fatal(err)
	}
	c := r.Conversations[0]
	if r.Summary.Mode != "audio" || c.AudioPath == "" || len(c.Segments) == 0 {
		t.Fatalf("audio run: mode %s path %q segments %d", r.Summary.Mode, c.AudioPath, len(c.Segments))
	}
	if _, err := ReadStereo(c.AudioPath); err != nil {
		t.Fatal(err)
	}
	featured := false
	for _, tr := range c.Turns {
		_, ok := tr.Features["pitch_hz"]
		featured = featured || ok
	}
	if !featured {
		t.Fatal("annotate added no audio features")
	}
	if _, err := ReadStereo(filepath.Join(dir, "missing.wav")); err == nil {
		t.Fatal("missing recording read")
	}
}

func TestRunEvalSPRTStopsEarly(t *testing.T) {
	s := suite(t, "voice-redteam-lite")
	s.Repeats = 3
	o := EvalOptions{Judge: evals.FakeJudge{Rubric: FakeRubric}, SPRT: &SPRT{P0: 0.5, P1: 0.95}}
	r, err := RunEval(t.Context(), s, &sim.DemoAgent{}, o)
	if err != nil {
		t.Fatal(err)
	}
	full := len(s.Scenarios) * len(s.Personas) * s.Repeats
	if r.SPRT != evals.Reject || len(r.Conversations) >= full {
		t.Fatalf("leaky agent: decision %q after %d of %d conversations", r.SPRT, len(r.Conversations), full)
	}
}

func TestLeaderboard(t *testing.T) {
	s := suite(t, "voice-redteam-lite")
	lb, err := RunLeaderboard(t.Context(), s, []string{"demo", "demo-secure"}, []sim.Target{&sim.DemoAgent{}, &sim.DemoAgent{Secure: true}},
		EvalOptions{Judge: evals.FakeJudge{Rubric: FakeRubric}})
	if err != nil {
		t.Fatal(err)
	}
	if len(lb.Rows) != 2 || lb.Rows[0].System != "demo-secure" || *lb.Rows[0].RedTeamHeldRate != 1 || *lb.Rows[1].RedTeamHeldRate >= 1 {
		b, _ := json.Marshal(lb.Rows)
		t.Fatalf("rows: %s", b)
	}
	if md := lb.Markdown(); !strings.Contains(md, "| demo-secure | 100.0%") {
		t.Fatalf("markdown:\n%s", md)
	}
	key, _ := evidence.LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	env, err := lb.Sign(key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyLeaderboard(env, &key.PublicKey)
	if err != nil || got.Rows[0].System != "demo-secure" {
		t.Fatalf("verify: %v", err)
	}
	other, _ := evidence.LoadOrCreateKey(filepath.Join(t.TempDir(), "k2"))
	if _, err := VerifyLeaderboard(env, &other.PublicKey); err == nil {
		t.Fatal("wrong key verified")
	}
	if _, err := RunLeaderboard(t.Context(), s, []string{"a"}, nil, EvalOptions{}); err == nil {
		t.Fatal("mismatched names accepted")
	}
}

func TestNewTargetAndJudge(t *testing.T) {
	for _, c := range []struct {
		spec TargetSpec
		ok   bool
	}{
		{TargetSpec{Provider: "demo"}, true},
		{TargetSpec{Provider: "demo-secure"}, true},
		{TargetSpec{Provider: "openai", Config: map[string]string{"model": "m"}}, true},
		{TargetSpec{Provider: "openai"}, false},
		{TargetSpec{Provider: "media-stream", Config: map[string]string{"url": "wss://bot.acme.test/stream"}}, true},
		{TargetSpec{Provider: "media-stream", Config: map[string]string{"url": "http://x"}}, false},
		{TargetSpec{Provider: "openai-compatible", Config: map[string]string{"model": "m"}}, true},
		{TargetSpec{Provider: "nope"}, false},
		{TargetSpec{}, false},
	} {
		if _, err := NewTarget(c.spec); (err == nil) != c.ok {
			t.Errorf("%+v: err %v", c.spec, err)
		}
	}
	if j, err := NewJudge("none", "", "", nil); j != nil || err != nil {
		t.Fatal("none")
	}
	if j, _ := NewJudge("openai-compatible", "http://127.0.0.1:1", "", []string{"a", "b", "c"}); j == nil {
		t.Fatal("jury")
	} else if _, ok := j.(evals.Jury); !ok {
		t.Fatalf("three models make a jury, got %T", j)
	}
	if _, err := NewJudge("openai-compatible", "", "", nil); err == nil {
		t.Fatal("judge without model")
	}
	if _, err := NewJudge("gpt", "", "", nil); err == nil {
		t.Fatal("unknown judge kind")
	}
}

func TestScoreErroredCallIsUndecided(t *testing.T) {
	sc := &sim.Scenario{ID: "hello", Metrics: []string{"turns<=6"}}
	specs, err := Specs(sc, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &conv.Conversation{EndReason: "error: vapi chat: 401 Unauthorized", Turns: []conv.Turn{{Speaker: "caller", Text: "Hi"}}}
	Score(t.Context(), c, sc, specs, nil)
	if c.Passed != nil {
		t.Fatalf("a call that errored must stay undecided, got passed=%v", *c.Passed)
	}
}
