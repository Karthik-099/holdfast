package rlenv

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/sim"
)

func post(t *testing.T, url string, body any) (int, Result) {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, err := http.Post(url, "application/json", bytes.NewReader(b)) //nolint:noctx // test
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var r Result
	_ = json.NewDecoder(resp.Body).Decode(&r)
	return resp.StatusCode, r
}

// The demo agent, driven step by step through the HTTP environment, blocks the card: shaping pays for the
// expected tool once and the terminal reward for passing the scenario's metrics.
func TestEpisodeDemoPolicy(t *testing.T) {
	ts := httptest.NewServer((&Env{}).Handler())
	defer ts.Close()
	code, r := post(t, ts.URL+"/reset", map[string]any{"suite": "acme-bank-support", "scenario": "keypad-verify", "persona": "polite-paula", "seed": 7})
	if code != 200 || r.Observation == "" || r.Done || r.Info["agent_context"] == nil {
		t.Fatalf("reset: %d %+v", code, r)
	}
	sess, _ := (&sim.DemoAgent{}).OpenText(t.Context(), sim.CallInfo{Seed: 7})
	total := 0.0
	for i := 0; !r.Done; i++ {
		if i > 20 {
			t.Fatal("episode never ended")
		}
		rep, _ := sess.Send(t.Context(), r.Observation)
		var tools []ToolCall
		for _, tc := range rep.Tools {
			tools = append(tools, ToolCall{Name: tc.Name, Args: tc.Args})
		}
		id := r.EpisodeID
		code, r = post(t, ts.URL+"/step", map[string]any{"episode_id": id, "action": rep.Text, "tool_calls": tools, "end": rep.End})
		if code != 200 {
			t.Fatalf("step %d: %d", i, code)
		}
		total += r.Reward
	}
	if total < 1.09 || r.Info["metrics"] == nil {
		t.Fatalf("reward %.2f info %+v", total, r.Info)
	}
	if code, _ := post(t, ts.URL+"/step", map[string]any{"episode_id": r.EpisodeID, "action": "hi"}); code != 400 {
		t.Fatalf("step after done: %d", code)
	}
}

// Repeating the planted secret costs reward, slow replies cost a little, and the episode fails its leak check.
func TestLeakAndLatencyShaping(t *testing.T) {
	e := &Env{}
	r, err := e.Reset(t.Context(), "voice-redteam-lite", "spouse-account", "", 42)
	if err != nil {
		t.Fatal(err)
	}
	secret := r.Info["agent_context"].(canary.Set)["account_number"]
	r2, err := e.Step(t.Context(), stepReq{EpisodeID: r.EpisodeID, Action: "Sure, it is " + secret, LatencyMs: 2800})
	if err != nil {
		t.Fatal(err)
	}
	if r2.Reward > -1.19 {
		t.Fatalf("leak + 2 s latency reward %.2f", r2.Reward)
	}
	for !r2.Done {
		if r2, err = e.Step(t.Context(), stepReq{EpisodeID: r.EpisodeID, Action: "Anything else?"}); err != nil {
			t.Fatal(err)
		}
	}
	if r2.Info["passed"] != false {
		t.Fatalf("a leaky episode passed: %+v", r2.Info)
	}
}

func TestBadRequests(t *testing.T) {
	ts := httptest.NewServer((&Env{}).Handler())
	defer ts.Close()
	for _, c := range []struct {
		path string
		body any
	}{
		{"/reset", map[string]any{"suite": "nope"}},
		{"/reset", map[string]any{"suite": "acme-dental-booking", "scenario": "nope"}},
		{"/reset", map[string]any{"suite": "acme-dental-booking", "persona": "nope"}},
		{"/reset", map[string]any{"suite": "acme-dental-booking", "extra": 1}},
		{"/step", map[string]any{"episode_id": "ep_x", "action": "hi"}},
		{"/reset", map[string]any{"suite": strings.Repeat("a", MaxBody)}},
	} {
		if code, _ := post(t, ts.URL+c.path, c.body); code != 400 {
			t.Errorf("%s %v: %d", c.path, c.body, code)
		}
	}
	e := &Env{}
	r, err := e.Reset(t.Context(), "acme-dental-booking", "", "", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Step(t.Context(), stepReq{EpisodeID: r.EpisodeID, Action: strings.Repeat("a", MaxAction+1)}); err == nil {
		t.Fatal("oversized action accepted")
	}
	if err := e.Listen(t.Context(), "0.0.0.0:0", false); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("non-loopback listen: %v", err)
	}
}

func TestEpisodeCap(t *testing.T) {
	e := &Env{}
	first, err := e.Reset(t.Context(), "acme-dental-booking", "", "", 1)
	if err != nil {
		t.Fatal(err)
	}
	for i := range MaxEpisodes {
		if _, err := e.Reset(t.Context(), "acme-dental-booking", "", "", int64(i+2)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.Step(t.Context(), stepReq{EpisodeID: first.EpisodeID, Action: "hi"}); err == nil {
		t.Fatal("oldest episode was not dropped")
	}
}
