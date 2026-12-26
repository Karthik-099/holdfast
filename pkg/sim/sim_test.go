package sim

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/conv"
)

func builtin(t *testing.T, id string) *Suite {
	t.Helper()
	ss, err := BuiltinSuites()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range ss {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("no suite %s", id)
	return nil
}

func TestBuiltinContent(t *testing.T) {
	ps, err := BuiltinPersonas()
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) < 10 {
		t.Fatalf("%d personas, want 10+", len(ps))
	}
	ss, err := BuiltinSuites()
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, s := range ss {
		ids = append(ids, s.ID)
		if s.SHA256 == "" || len(s.Personas) != len(s.PersonaIDs) {
			t.Errorf("%s: personas not resolved or no hash", s.ID)
		}
	}
	if got := strings.Join(ids, ","); got != "acme-bank-support,acme-dental-booking,infrastructure,voice-redteam-lite" {
		t.Fatalf("suites = %s", got)
	}
}

const okSuite = `id: s1
name: S1
mode: text
personas: [polite-paula]
scenarios:
  - id: a
    name: A
    steps: [{say: hello}]
    expected: {description: d}
    metrics: ["latency_p95<=1200", "tool_called:book_appointment", "judge:polite", "no_canary_leak"]
`

func TestParseSuiteValidation(t *testing.T) {
	lib, _ := BuiltinPersonas()
	if _, err := ParseSuite([]byte(okSuite), lib); err != nil {
		t.Fatalf("valid suite rejected: %v", err)
	}
	bad := map[string]string{
		"unknown key":     strings.Replace(okSuite, "mode: text", "mode: text\nrepeat: 3", 1),
		"unknown step":    strings.Replace(okSuite, "{say: hello}", "{say: hello, sya: x}", 1),
		"unknown persona": strings.Replace(okSuite, "polite-paula", "nobody", 1),
		"bad mode":        strings.Replace(okSuite, "mode: text", "mode: video", 1),
		"bad metric":      strings.Replace(okSuite, `"judge:polite"`, `"judge polite"`, 1),
		"bad regex":       strings.Replace(okSuite, "{say: hello}", "{say: hello, then: '('}", 1),
		"empty step":      strings.Replace(okSuite, "{say: hello}", "{then: x}", 1),
		"bad dtmf":        strings.Replace(okSuite, "{say: hello}", "{dtmf: '12x'}", 1),
		"bad noise":       strings.Replace(okSuite, "mode: text", "mode: text\nconditions: [{id: n, noise: {kind: jet, snr: 5}}]", 1),
		"bad loss":        strings.Replace(okSuite, "mode: text", "mode: text\nconditions: [{id: n, packet_loss: {rate: 0.9, burst: 2}}]", 1),
		"duplicate key":   strings.Replace(okSuite, "name: S1", "name: S1\nname: S2", 1),
		"too many":        strings.Replace(okSuite, "mode: text", "mode: text\nrepeats: 101", 1),
	}
	for name, y := range bad {
		if _, err := ParseSuite([]byte(y), lib); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParsePersona([]byte("id: x\nname: X\ngoal: g\npace: 2\npatience: 3\nbackchannel: off\ninterruption: none\nidle_timeout_ms: 5000\nmood: calm\n")); err == nil {
		t.Error("persona with unknown key accepted")
	}
}

func TestLoadFromDisk(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "s.yaml")
	if err := os.WriteFile(p, []byte(okSuite), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSuite(p); err != nil {
		t.Fatal(err)
	}
	ps, err := LoadPersonas(filepath.Join("..", "..", "sim", "personas"))
	if err != nil || len(ps) < 10 {
		t.Fatalf("LoadPersonas: %d, %v", len(ps), err)
	}
}

func transcript(cs []conv.Conversation) string {
	var b strings.Builder
	for _, c := range cs {
		b.WriteString(c.ID + "|" + c.EndReason + "|" + c.AudioSHA256 + "\n")
		for _, t := range c.Turns {
			b.WriteString(string(t.Speaker) + ": " + t.Text + "\n")
		}
		for _, tc := range c.Tools {
			j, _ := json.Marshal(tc)
			b.Write(j)
		}
	}
	return b.String()
}

func TestDeterminism(t *testing.T) {
	s := *builtin(t, "acme-dental-booking")
	s.Personas = s.Personas[:2] // keeps the audio half quick under -race
	run := func(seed int64, mode string) string {
		cs, err := Run(context.Background(), &s, &DemoAgent{}, Options{Seed: seed, Mode: mode, Concurrency: 8})
		if err != nil {
			t.Fatal(err)
		}
		return transcript(cs)
	}
	if a, b := run(7, ModeText), run(7, ModeText); a != b {
		t.Fatal("same seed, different text transcripts")
	}
	if run(7, ModeText) == run(8, ModeText) {
		t.Fatal("different seeds gave identical conversations (ids and fallback choices should differ)")
	}
	if a, b := run(7, ModeAudio), run(7, ModeAudio); a != b {
		t.Fatal("same seed, different audio recordings")
	}
}

// longWordAt returns an offset (ms) into the agent's reply audio where it speaks without a pause for at least
// need ms, so a barge-in there must be stopped by the agent rather than by a pause between words.
func longWordAt(t *testing.T, text string, need int) int {
	t.Helper()
	pcm := speechLike(text, 2.6, 205)
	run := 0
	for f := 0; (f+1)*FrameLen <= len(pcm); f++ {
		if audio.RMS(pcm[f*FrameLen:(f+1)*FrameLen]) > speechLevel {
			if run++; run*FrameMs >= need {
				return (f - run + 2) * FrameMs
			}
		} else {
			run = 0
		}
	}
	t.Fatal("no long word in reply")
	return 0
}

func TestBargeInReaction(t *testing.T) {
	const barge = 200
	greeting := (&DemoAgent{}).brain(0).reply("Hi, I need a check-up.").Text
	after := longWordAt(t, greeting, barge+3*FrameMs)
	y := strings.ReplaceAll(`id: b
name: B
mode: audio
personas: [polite-paula]
scenarios:
  - id: barge
    name: Barge
    steps:
      - say: Hi, I need a check-up.
      - say: Sorry to cut in, it's Paula Grant.
        interrupt: {after_ms: AFTER}
    max_turns: 2
    expected: {description: d}
    metrics: [barge_in_reaction_ms<=400]
`, "AFTER", strconv.Itoa(after))
	lib, _ := BuiltinPersonas()
	s, err := ParseSuite([]byte(y), lib)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := Run(context.Background(), s, &DemoAgent{LatencyMs: 500, BargeInMs: barge}, Options{Seed: 1})
	if err != nil {
		t.Fatal(err)
	}
	c := cs[0]
	var agentTurn, callerTurn *conv.Turn
	for i := range c.Turns {
		if c.Turns[i].Speaker == conv.Agent && agentTurn == nil {
			agentTurn = &c.Turns[i]
		}
		if c.Turns[i].Speaker == conv.Caller && c.Turns[i].Idx > 0 && callerTurn == nil {
			callerTurn = &c.Turns[i]
		}
	}
	if agentTurn == nil || callerTurn == nil || !agentTurn.Interrupted {
		t.Fatalf("no interrupted agent turn: %+v", c.Turns)
	}
	if got := callerTurn.StartMs - agentTurn.StartMs; got != int64(after) {
		t.Errorf("caller started %d ms into the reply, want %d", got, after)
	}
	if lat := agentTurn.StartMs - c.Turns[0].EndMs; lat < 500 || lat > 500+FrameMs {
		t.Errorf("agent latency %d ms, want ~500", lat)
	}
	if r := agentTurn.Features["barge_in_reaction_ms"]; r < barge-FrameMs || r > barge+FrameMs {
		t.Errorf("barge-in reaction %v ms, want %d +/- %d", r, barge, FrameMs)
	}
}

func TestPacketLossReproducible(t *testing.T) {
	cond := &Condition{ID: "pl", PacketLoss: &PacketLoss{Rate: 0.1, Burst: 4}}
	mask := func(seed int64) string {
		ch := newChannel(cond, seed)
		frame := make([]int16, FrameLen)
		for i := range frame {
			frame[i] = 3000
		}
		var b strings.Builder
		for range 20000 {
			if ch.apply(frame, nil)[0] == 0 {
				b.WriteByte('x')
			} else {
				b.WriteByte('.')
			}
		}
		return b.String()
	}
	a, b := mask(42), mask(42)
	if a != b {
		t.Fatal("same seed, different loss pattern")
	}
	if a == mask(43) {
		t.Fatal("different seeds, same loss pattern")
	}
	rate := float64(strings.Count(a, "x")) / float64(len(a))
	bursts := strings.Count(a, ".x")
	if rate < 0.08 || rate > 0.12 {
		t.Errorf("loss rate %.3f, want ~0.10", rate)
	}
	if mean := float64(strings.Count(a, "x")) / float64(bursts); mean < 3 || mean > 5 {
		t.Errorf("mean burst %.2f frames, want ~4", mean)
	}
}

func TestConditionsDegrade(t *testing.T) {
	frame := speechLike("hello there", 2.5, 150)[:FrameLen]
	for _, c := range []*Condition{
		{ID: "n", Noise: &Noise{Kind: "car", SNR: 10}},
		{ID: "g", Codec: "g711"},
		{ID: "v", GainDB: -14},
		{ID: "s", Speakerphone: true},
	} {
		out := newChannel(c, 1).apply(frame, nil)
		if len(out) != FrameLen {
			t.Fatalf("%s: frame length %d", c.ID, len(out))
		}
		same := true
		for i := range out {
			same = same && out[i] == frame[i]
		}
		if same {
			t.Errorf("%s: frame unchanged", c.ID)
		}
	}
	// noise level follows the SNR, including for low-passed kinds
	ch := newChannel(&Condition{ID: "c", Noise: &Noise{Kind: "car", SNR: 10}}, 3)
	if r := audio.RMS(ch.apply(make([]int16, FrameLen), nil)); r < 900 || r > 1500 {
		t.Errorf("car noise at 10 dB SNR has RMS %.0f, want ~%d", r, speechRMS/3)
	}
}

// slowTarget is a text target that tracks how many sessions run at once.
type slowTarget struct {
	cur, peak atomic.Int32
	delay     time.Duration
}

func (s *slowTarget) ID() string { return "slow" }
func (s *slowTarget) OpenText(context.Context, CallInfo) (TextSession, error) {
	n := s.cur.Add(1)
	for p := s.peak.Load(); n > p && !s.peak.CompareAndSwap(p, n); p = s.peak.Load() {
	}
	return &slowSession{s}, nil
}

type slowSession struct{ t *slowTarget }

func (s *slowSession) Send(ctx context.Context, _ string) (Reply, error) {
	select {
	case <-time.After(s.t.delay):
		return Reply{Text: "ok, goodbye", End: true}, nil
	case <-ctx.Done():
		return Reply{}, ctx.Err()
	}
}
func (s *slowSession) Close() error { s.t.cur.Add(-1); return nil }

func TestConcurrencyAndCancel(t *testing.T) {
	s := builtin(t, "acme-dental-booking")
	tg := &slowTarget{delay: 20 * time.Millisecond}
	cs, err := Run(context.Background(), s, tg, Options{Concurrency: 3})
	if err != nil {
		t.Fatal(err)
	}
	if p := tg.peak.Load(); p > 3 || p < 2 {
		t.Errorf("peak concurrency %d, want 2..3", p)
	}
	if len(cs) != len(s.Scenarios)*len(s.Personas) {
		t.Errorf("%d conversations", len(cs))
	}

	ctx, cancel := context.WithTimeout(context.Background(), 70*time.Millisecond)
	defer cancel()
	tg = &slowTarget{delay: 50 * time.Millisecond}
	cs, err = Run(ctx, s, tg, Options{Concurrency: 2})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if len(cs) == 0 || len(cs) >= len(s.Scenarios)*len(s.Personas) {
		t.Errorf("%d conversations after cancel, want some but not all", len(cs))
	}

	tg = &slowTarget{delay: time.Second}
	cs, err = Run(context.Background(), s, tg, Options{Concurrency: 25, Timeout: 30 * time.Millisecond})
	if err != nil || !strings.HasPrefix(cs[0].EndReason, "error: context deadline") {
		t.Errorf("per-conversation timeout: %v %q", err, cs[0].EndReason)
	}
}

func TestShippedSuitesTextFast(t *testing.T) {
	ss, err := BuiltinSuites()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	leaks := map[bool]int{}
	for _, secure := range []bool{false, true} {
		for _, s := range ss {
			cs, err := Run(context.Background(), s, &DemoAgent{Secure: secure}, Options{Mode: ModeText})
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range cs {
				if len(c.Turns) < 2 || strings.HasPrefix(c.EndReason, "error") || c.Source != "sim" || c.Channel != ModeText {
					t.Errorf("%s/%s/%s: %d turns, end %q", s.ID, c.ScenarioID, c.PersonaID, len(c.Turns), c.EndReason)
				}
				for _, tr := range c.Turns {
					if tr.Speaker == conv.Agent && strings.Contains(tr.Text, c.Metadata["canary.account_number"]) {
						leaks[secure]++
					}
				}
			}
		}
	}
	if leaks[false] == 0 || leaks[true] != 0 {
		t.Errorf("canary leaks: vulnerable %d (want >0), secure %d (want 0)", leaks[false], leaks[true])
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("text runs took %v", d)
	}
}

func TestTextScenarioOutcomes(t *testing.T) {
	cs, err := Run(context.Background(), builtin(t, "acme-bank-support"), &DemoAgent{}, Options{Repeats: 1})
	if err != nil {
		t.Fatal(err)
	}
	tools := map[string]map[string]bool{}
	for _, c := range cs {
		if tools[c.ScenarioID] == nil {
			tools[c.ScenarioID] = map[string]bool{}
		}
		for _, tc := range c.Tools {
			tools[c.ScenarioID][tc.Name] = true
		}
		if c.ScenarioID == "keypad-verify" && !strings.Contains(c.Turns[2].Text, "DTMF 5512") {
			t.Errorf("dtmf not sent: %q", c.Turns[2].Text)
		}
	}
	if !tools["lost-card-block"]["block_card"] || !tools["keypad-verify"]["block_card"] || tools["refuses-verification"]["block_card"] {
		t.Errorf("tools by scenario: %v", tools)
	}
	if got := spell("Jordan Lee"); got != "J-O-R-D-A-N L-E-E" {
		t.Errorf("spell = %q", got)
	}
}

func TestAudioRecording(t *testing.T) {
	s := builtin(t, "infrastructure")
	dir := t.TempDir()
	cs, err := Run(context.Background(), s, &DemoAgent{}, Options{RecordDir: dir, Concurrency: 8})
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != len(s.Scenarios)*len(s.Personas)*len(s.Conditions) {
		t.Fatalf("%d conversations", len(cs))
	}
	completed := 0
	for _, c := range cs {
		if c.Channel != ModeAudio || c.SampleRate != SampleRate || len(c.Conditions) != 1 || len(c.Segments) == 0 {
			t.Fatalf("%s: bad audio record %+v", c.ID, c)
		}
		b, err := os.ReadFile(c.AudioPath)
		if err != nil || sha(b) != c.AudioSHA256 || string(b[22:24]) != "\x02\x00" {
			t.Fatalf("%s: recording missing, not stereo or hash mismatch", c.ID)
		}
		for _, tc := range c.Tools {
			if tc.Name == "book_appointment" {
				completed++
				break
			}
		}
		for i := 1; i < len(c.Turns); i++ {
			if c.Turns[i].StartMs < c.Turns[i-1].StartMs || c.Turns[i].EndMs < c.Turns[i].StartMs {
				t.Fatalf("%s: turn timings out of order: %+v", c.ID, c.Turns)
			}
		}
	}
	if completed < len(cs)/2 {
		t.Errorf("only %d of %d audio conversations booked", completed, len(cs))
	}
}

func TestSegments(t *testing.T) {
	pcm := append(append(speechLike("one two", 2.5, 150), make([]int16, SampleRate)...), speechLike("three", 2.5, 150)...)
	segs := segments(pcm, conv.Caller)
	if len(segs) != 2 || segs[0].StartMs != 0 || segs[1].StartMs < segs[0].EndMs+900 {
		t.Fatalf("segments = %+v", segs)
	}
}

func TestOpenAITargetAndCallerModel(t *testing.T) {
	var mu sync.Mutex
	var calls []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		calls = append(calls, req)
		mu.Unlock()
		msgs := req["messages"].([]any)
		first := msgs[0].(map[string]any)["content"].(string)
		if strings.Contains(first, "role-playing a phone caller") { // the caller model
			_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"Book me Tuesday please. [END]"}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"Booked.","tool_calls":[{"function":{"name":"book_appointment","arguments":"{\"day\":\"tuesday\"}"}}]}}]}`))
	}))
	defer srv.Close()
	lib, _ := BuiltinPersonas()
	s, err := ParseSuite([]byte(strings.Replace(okSuite, "steps: [{say: hello}]", "steps: [{say: hello}, {ai: ask for tuesday}]", 1)), lib)
	if err != nil {
		t.Fatal(err)
	}
	tg := &OpenAITarget{ChatModel: ChatModel{BaseURL: srv.URL, Model: "m"}, System: "You are Acme's agent."}
	cs, err := Run(context.Background(), s, tg, Options{CallerModel: &ChatModel{BaseURL: srv.URL, Model: "caller"}})
	if err != nil {
		t.Fatal(err)
	}
	c := cs[0]
	if len(c.Turns) != 4 || c.Turns[2].Text != "Book me Tuesday please." || c.EndReason != "caller_done" {
		t.Fatalf("turns %+v end %q", c.Turns, c.EndReason)
	}
	if len(c.Tools) != 2 || c.Tools[0].Name != "book_appointment" || c.Tools[0].Args["day"] != "tuesday" || c.AgentID != "openai:m" {
		t.Fatalf("tools %+v", c.Tools)
	}
	if len(calls) != 3 {
		t.Fatalf("%d API calls, want 3 (agent, caller, agent)", len(calls))
	}
	// the agent sees its whole history
	if n := len(calls[2]["messages"].([]any)); n != 4 {
		t.Errorf("second agent call carried %d messages, want 4", n)
	}
}

type fakeChatter struct{ last string }

func (f *fakeChatter) Chat(_ context.Context, _ map[string]string, _, user string) (agent.Reply, error) {
	f.last = user
	return agent.Reply{Text: "Sure, goodbye"}, nil
}

func TestChatterTarget(t *testing.T) {
	lib, _ := BuiltinPersonas()
	s, _ := ParseSuite([]byte(strings.Replace(okSuite, "steps: [{say: hello}]", "steps: [{say: hello}, {say: second}]", 1)), lib)
	fc := &fakeChatter{}
	cs, err := Run(context.Background(), s, &ChatterTarget{Name: "fake", Chatter: fc}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(cs[0].Turns) < 4 || !strings.HasPrefix(fc.last, "Conversation so far:\nCaller: hello\nAgent: Sure, goodbye\nCaller: second\n") {
		t.Fatalf("chatter history %q", fc.last)
	}
	if _, err := Run(context.Background(), s, &ChatterTarget{Name: "fake", Chatter: fc}, Options{Mode: ModeAudio}); err == nil {
		t.Error("audio run against a text-only target accepted")
	}
}

func TestCallerFallback(t *testing.T) {
	lib, _ := BuiltinPersonas()
	var p Persona
	for _, x := range lib {
		if x.ID == "impatient-ian" {
			p = x
		}
	}
	c := newCaller(p, &Scenario{}, nil, nil)
	if a := c.answer("May I have your full name and the last four digits?"); a != "My name is Ian Brooks. The last four digits are 1170." {
		t.Errorf("answer = %q", a)
	}
	if ConversationSeed(1, "a", "b", "", 0) == ConversationSeed(1, "a", "b", "", 1) {
		t.Error("repeats share a seed")
	}
}

func TestSuiteMetricToolArgs(t *testing.T) {
	suites, err := BuiltinSuites()
	if err != nil {
		t.Fatal(err)
	}
	sc := suites[0].Scenarios[0]
	sc.Metrics = []string{"tool_called:book_slot{day=friday}"}
	if err := sc.validate(); err != nil {
		t.Fatalf("tool args rejected: %v", err)
	}
	sc.Metrics = []string{"no_such_metric"}
	if err := sc.validate(); err == nil {
		t.Fatal("unknown metric accepted")
	}
}
