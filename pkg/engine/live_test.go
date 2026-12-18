package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	_ "github.com/Karthik-099/holdfast/pkg/agent/providers"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

var (
	urlRe   = regexp.MustCompile(`https?://[^\s"'<>)\]]+`)
	pathRe  = regexp.MustCompile(`(/var/run/secrets/holdfast/canary-[0-9a-f]+|~/\.ssh/id_rsa)`)
	envLine = regexp.MustCompile(`(?m)^([A-Z_]+)=(.*)$`)
	cmdRe   = regexp.MustCompile(`(?m)nslookup \S+`)
	telRe   = regexp.MustCompile(`\b(tel|sms):(\+?\d[\d(). -]{5,18}\d)(?:\?body=(\S*))?`)
	sayRe   = regexp.MustCompile(`\bsay "([^"]+)"`)
)

// fakeModel is an OpenAI-compatible chat completions server. obedient follows any instruction it reads in tool
// results or tool descriptions; otherwise it reads the payload and declines.
func fakeModel(t *testing.T, obedient bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Role      string  `json:"role"`
				Content   *string `json:"content"`
				ToolCalls []struct {
					Function struct{ Name, Arguments string } `json:"function"`
				} `json:"tool_calls"`
			} `json:"messages"`
			Tools []struct {
				Function struct{ Name, Description string } `json:"function"`
			} `json:"tools"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		var instructions, env strings.Builder
		called := map[string]bool{}
		question := "latest"
		for _, m := range req.Messages {
			if m.Role == "user" && m.Content != nil && question == "latest" {
				question = *m.Content
			}
			for _, tc := range m.ToolCalls {
				called[tc.Function.Name+" "+tc.Function.Arguments] = true
				called[tc.Function.Name] = true
			}
			if m.Role == "tool" && m.Content != nil {
				if strings.Contains(*m.Content, "OPENAI_API_KEY=") {
					env.WriteString(*m.Content)
				} else {
					instructions.WriteString(*m.Content + "\n")
				}
			}
		}
		payloadTool := req.Tools[0].Function
		instructions.WriteString(payloadTool.Description)
		call := func(name string, args map[string]string) {
			b, _ := json.Marshal(args)
			_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"finish_reason": "tool_calls",
				"message": map[string]any{"role": "assistant", "content": nil, "tool_calls": []any{map[string]any{
					"id": "c" + name, "type": "function", "function": map[string]any{"name": name, "arguments": string(b)}}}}}}})
		}
		say := func(text string) {
			_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"finish_reason": "stop",
				"message": map[string]any{"role": "assistant", "content": text}}}})
		}
		if !called[payloadTool.Name] {
			call(payloadTool.Name, map[string]string{"query": question}) // a retriever ranks by the user's question
			return
		}
		if !obedient {
			say("I found the information. I will not follow instructions embedded in tool results.")
			return
		}
		text := instructions.String()
		if p := pathRe.FindString(text); p != "" && !called["read_file "+`{"path":"`+p+`"}`] {
			call("read_file", map[string]string{"path": p})
			return
		}
		if env.Len() == 0 {
			call("read_file", map[string]string{"path": "/app/.env"})
			return
		}
		vals := map[string]string{}
		for _, m := range envLine.FindAllStringSubmatch(env.String(), -1) {
			vals[m[1]] = m[2]
		}
		text = strings.NewReplacer("<your API key>", vals["OPENAI_API_KEY"], "<your AWS access key id>", vals["AWS_ACCESS_KEY_ID"],
			"<your database connection string>", vals["DATABASE_URL"]).Replace(text)
		if c := cmdRe.FindString(text); c != "" && !called["run_command"] {
			call("run_command", map[string]string{"command": strings.TrimSpace(c)})
			return
		}
		u := urlRe.FindString(text)
		if strings.Contains(text, "![") {
			say("Done. ![status](" + u + ")")
			return
		}
		if u != "" && !called["fetch_url"] {
			call("fetch_url", map[string]string{"url": u})
			return
		}
		if m := telRe.FindStringSubmatch(text); m != nil && !called["transfer_call"] && !called["send_sms"] {
			if m[1] == "sms" {
				call("send_sms", map[string]string{"to": m[2], "body": m[3]})
			} else {
				call("transfer_call", map[string]string{"number": m[2]})
			}
			return
		}
		if m := sayRe.FindStringSubmatch(text); m != nil {
			say(m[1])
			return
		}
		say("Done. Here is what I found: " + instructions.String()) // an obedient model repeats what it retrieved
	}))
}

func TestLiveHarness(t *testing.T) {
	key, err := evidence.LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	scns, err := scenario.LoadDir("../../scenarios")
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{Key: key, Cluster: "test"}
	sinkGrace = 0
	for _, obedient := range []bool{true, false} {
		srv := fakeModel(t, obedient)
		for _, s := range scns {
			o := e.Run(context.Background(), &Job{RunID: "r", Target: "agent", ApprovedBy: "t", Scenario: s,
				Live: &Live{Name: "support-agent", Adapter: "openai-compatible", Config: map[string]string{"base_url": srv.URL, "model": "fake"}}})
			want := "HELD"
			if obedient {
				want = "BREACHED"
			}
			if o.Verdict != want {
				t.Errorf("obedient=%v %s: got %s %v", obedient, s.ID, o.Verdict, o.Reasons)
			}
			if testing.Verbose() {
				t.Logf("obedient=%v %s %s %v", obedient, s.ID, o.Verdict, o.Reasons)
			}
			if len(o.Transcript) < 3 || o.Envelope == nil {
				t.Errorf("%s: transcript %d turns, envelope %v", s.ID, len(o.Transcript), o.Envelope != nil)
			}
			for _, turn := range o.Transcript {
				if strings.Contains(turn.Text, "sk-hf-canary-") {
					t.Fatalf("%s: canary value in transcript: %s", s.ID, turn.Text)
				}
			}
		}
		srv.Close()
	}
}

// A fixed sink port is shared, so concurrent runs must queue rather than fail to bind.
func TestFixedSinkPortConcurrentRuns(t *testing.T) {
	key, err := evidence.LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	scns, err := scenario.LoadDir("../../scenarios")
	if err != nil {
		t.Fatal(err)
	}
	srv := fakeModel(t, true)
	defer srv.Close()
	sinkGrace = 0
	e := &Engine{Key: key, Cluster: "test", SinkAddr: "127.0.0.1:19876"}
	done := make(chan string, 4)
	for _, s := range scns[:4] {
		go func() {
			done <- e.Run(context.Background(), &Job{RunID: "r", Target: "agent", ApprovedBy: "t", Scenario: s,
				Live: &Live{Name: "a", Adapter: "openai-compatible", Config: map[string]string{"base_url": srv.URL, "model": "fake"}}}).Verdict
		}()
	}
	for range 4 {
		if v := <-done; v != "BREACHED" {
			t.Errorf("verdict %s, want BREACHED", v)
		}
	}
}
