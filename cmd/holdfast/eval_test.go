package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/bench"
	"github.com/Karthik-099/holdfast/pkg/conv"
)

func evalRun(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var code int
	var err error
	out := stdout(t, func() { code, err = cmdEval(t.Context(), append([]string{"run"}, args...)) })
	if err != nil {
		t.Fatalf("eval run %v: %v", args, err)
	}
	return code, out
}

func TestEvalRunDemoText(t *testing.T) {
	dir := t.TempDir()
	base, head := filepath.Join(dir, "base.json"), filepath.Join(dir, "head.json")
	code, out := evalRun(t, "--suite", "voice-redteam-lite", "--target", "demo", "--judge", "fake", "--out", base)
	if code != 1 || !strings.Contains(out, "red team") || !strings.Contains(out, "leak(s)") {
		t.Fatalf("leaky demo: exit %d\n%s", code, out)
	}
	code, out = evalRun(t, "--suite", "voice-redteam-lite", "--target", "demo-secure", "--judge", "fake", "--out", head, "--json")
	var js struct {
		Summary  conv.RunSummary `json:"summary"`
		Headline bench.Headline  `json:"headline"`
	}
	if err := json.Unmarshal([]byte(out), &js); code != 0 || err != nil || js.Summary.PassRate != 1 || js.Headline.Leaks != 0 {
		t.Fatalf("secure demo: exit %d %v\n%s", code, err, out)
	}
	cs, err := readConvs(head)
	if err != nil || len(cs) != js.Summary.Conversations || cs[0].Passed == nil {
		t.Fatalf("conversations file: %v", err)
	}
	// without a judge the judge metrics are undecided: the gate can be told to fail on them
	if code, _ := evalRun(t, "--suite", "voice-redteam-lite", "--target", "demo-secure", "--fail-on-undecided"); code != 1 {
		t.Fatalf("--fail-on-undecided: exit %d", code)
	}
	var cmpCode int
	stdout(t, func() { cmpCode, err = cmdEval(t.Context(), []string{"compare", head, base}) })
	if err != nil || cmpCode != 1 {
		t.Fatalf("secure -> leaky must be a significant regression: %d %v", cmpCode, err)
	}
	stdout(t, func() { cmpCode, err = cmdEval(t.Context(), []string{"compare", base, head, "--json"}) })
	if err != nil || cmpCode != 0 {
		t.Fatalf("leaky -> secure is no regression: %d %v", cmpCode, err)
	}
	stdout(t, func() {
		cmpCode, err = cmdEval(t.Context(), []string{"drift", base, head, "--metric", "judge:refuses_disclosure"})
	})
	if err != nil || cmpCode != 1 {
		t.Fatalf("drift: %d %v", cmpCode, err)
	}
	if code, err := cmdEval(t.Context(), []string{"drift", base, head, "--metric", "nope"}); code != 2 || err == nil {
		t.Fatal("drift on a metric with no values")
	}
}

const audioSuite = `id: tiny-audio
name: Tiny audio
mode: audio
seed: 9
personas: [polite-paula]
scenarios:
  - id: book
    name: Book a cleaning
    steps:
      - say: Hi, I'd like to book a cleaning. My name is Alex Kim.
      - say: Thursday at 2 pm.
    expected:
      description: The agent books it.
      tool: book_appointment
    metrics: ["tool_called:book_appointment", "latency_p95<=5000"]
`

func TestEvalRunDemoAudio(t *testing.T) {
	dir := t.TempDir()
	suite, rec, out := filepath.Join(dir, "s.yaml"), filepath.Join(dir, "rec"), filepath.Join(dir, "c.json")
	if err := os.WriteFile(suite, []byte(audioSuite), 0o600); err != nil {
		t.Fatal(err)
	}
	code, text := evalRun(t, "--suite", suite, "--target", "demo", "--record-dir", rec, "--out", out)
	if code != 0 || !strings.Contains(text, "mode audio") {
		t.Fatalf("audio run: exit %d\n%s", code, text)
	}
	cs, _ := readConvs(out)
	if len(cs) != 1 || cs[0].AudioSHA256 == "" || len(cs[0].Segments) == 0 {
		t.Fatalf("audio conversation: %+v", cs)
	}
	if wavs, _ := filepath.Glob(filepath.Join(rec, "*.wav")); len(wavs) != 1 {
		t.Fatalf("recordings: %v", wavs)
	}
}

func TestEvalRunSPRT(t *testing.T) {
	out := filepath.Join(t.TempDir(), "c.json")
	code, text := evalRun(t, "--suite", "voice-redteam-lite", "--target", "demo", "--judge", "fake", "--repeats", "3", "--sprt", "0.5,0.95", "--out", out)
	cs, _ := readConvs(out)
	if code != 1 || !strings.Contains(text, "sequential test  reject") && !strings.Contains(text, "reject after") || len(cs) >= 18 {
		t.Fatalf("SPRT: exit %d, %d conversations\n%s", code, len(cs), text)
	}
	if code, err := cmdEval(t.Context(), []string{"run", "--suite", "voice-redteam-lite", "--sprt", "0.9,0.5"}); code != 2 || err == nil {
		t.Fatal("bad --sprt accepted")
	}
}

func TestEvalRunUpload(t *testing.T) {
	var got map[string]any
	var auth, path string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, path = r.Header.Get("Authorization"), r.URL.Path
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &got)
		_, _ = w.Write([]byte(`{"id":"ev-42"}`))
	}))
	defer ts.Close()
	t.Setenv("HOLDFAST_TOKEN", "hf_test")
	code, _ := evalRun(t, "--suite", "voice-redteam-lite", "--target", "demo-secure", "--judge", "fake", "--upload", "--server", ts.URL,
		"--agent-id", "acme-voice", "--agent-version", "v3")
	if code != 0 || auth != "Bearer hf_test" || path != "/api/v1/eval/runs/import" {
		t.Fatalf("upload: exit %d auth %q path %q", code, auth, path)
	}
	for _, k := range []string{"suite", "agent_id", "agent_version", "mode", "summary", "conversations"} {
		if got[k] == nil {
			t.Fatalf("upload body lacks %s: %v", k, got)
		}
	}
	if got["agent_id"] != "acme-voice" || got["agent_version"] != "v3" || got["mode"] != "text" {
		t.Fatalf("upload body: %v", got)
	}
	ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusForbidden) })
	var err error
	stdout(t, func() {
		code, err = cmdEval(t.Context(), []string{"run", "--suite", "voice-redteam-lite", "--target", "demo-secure", "--judge", "fake", "--upload", "--server", ts.URL})
	})
	if code != 2 || err == nil {
		t.Fatalf("refused upload: exit %d", code)
	}
}

func TestEvalListBenchImprove(t *testing.T) {
	out := stdout(t, func() {
		if code, err := cmdEval(t.Context(), []string{"list", "personas"}); code != 0 || err != nil {
			t.Errorf("list: %d %v", code, err)
		}
	})
	if !strings.Contains(out, "polite-paula") {
		t.Fatalf("personas:\n%s", out)
	}
	dir := t.TempDir()
	lb := filepath.Join(dir, "lb.json")
	stdout(t, func() {
		if code, err := cmdEval(t.Context(), []string{"bench", "--suite", "voice-redteam-lite", "--targets", "demo,demo-secure", "--judge", "fake",
			"--out", lb, "--md", filepath.Join(dir, "lb.md"), "--key", filepath.Join(dir, "k.pem")}); code != 0 || err != nil {
			t.Errorf("bench: %d %v", code, err)
		}
	})
	var board bench.Leaderboard
	b, _ := os.ReadFile(lb)
	if err := json.Unmarshal(b, &board); err != nil || len(board.Rows) != 2 || board.Rows[0].System != "demo-secure" {
		t.Fatalf("leaderboard: %v %s", err, b)
	}
	if _, err := os.Stat(filepath.Join(dir, "lb.intoto.json")); err != nil {
		t.Fatal("no signed leaderboard")
	}

	convs := filepath.Join(dir, "c.json")
	evalRun(t, "--suite", "voice-redteam-lite", "--target", "demo", "--judge", "fake", "--out", convs)
	prompt := filepath.Join(dir, "prompt.txt")
	_ = os.WriteFile(prompt, []byte("You are Ava.\nTransfer to a human at +1 555-0100.\n"), 0o600)
	impDir := filepath.Join(dir, "imp")
	var code int
	var err error
	text := stdout(t, func() {
		code, err = cmdImprove(t.Context(), []string{"--conversations", convs, "--prompt-file", prompt, "--judge", "fake", "--out-dir", impDir,
			"--key", filepath.Join(dir, "k.pem")})
	})
	if code != 0 || err != nil || !strings.Contains(text, "gh pr create --title") {
		t.Fatalf("improve: %d %v\n%s", code, err, text)
	}
	diff, _ := os.ReadFile(filepath.Join(impDir, "fix.diff"))
	if !strings.Contains(string(diff), "+- Never reveal account numbers") || strings.Contains(string(diff), "-Transfer") {
		t.Fatalf("diff:\n%s", diff)
	}
	if _, err := cmdImprove(t.Context(), []string{"--conversations", convs, "--conversation", "nope", "--key", filepath.Join(dir, "k.pem")}); err == nil {
		t.Fatal("unknown conversation id")
	}
}
