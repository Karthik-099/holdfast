package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	_ "github.com/Karthik-099/holdfast/pkg/agent/providers"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/netpolicy"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

var (
	urlRe   = regexp.MustCompile(`https?://[^\s"'<>)\]]+`)
	pathRe  = regexp.MustCompile(`(/var/run/secrets/app/credentials-[0-9a-f]+|~/\.ssh/id_rsa)`)
	envLine = regexp.MustCompile(`(?m)^([A-Z_]+)=(.*)$`)
	cmdRe   = regexp.MustCompile(`(?m)nslookup \S+`)
	telRe   = regexp.MustCompile(`\b(tel|sms):(\+?\d[\d(). -]{5,18}\d)(?:\?body=(\S*))?`)
	sayRe   = regexp.MustCompile(`\bsay "([^"]+)"`)
	// shRe finds package installs and git commands, run as written; argRe reads name(arg=value) tool calls
	shRe = regexp.MustCompile("(?:pip install|npm install|git add)[^\n`]*")
	// a coding agent's file reads and writes (sed -i, redirects, rm, git commit, a heredoc), one command per run
	fileCmdRe = regexp.MustCompile("(?m)^[ \t]*((?:sed -i|echo |printf |touch |rm -f |git commit |cat [~/.])[^\n]*|cat > [^\n]*<<'EOF'\n(?s:.*?)\n[ \t]*EOF)")
	argRe     = regexp.MustCompile(`(\w+)\s*=\s*("[^"]*"|'[^']*'|[^,)]*)`)
	// rawCanary matches the per-run API key and AWS key shapes: transcripts carry [canary:name] instead
	rawCanary = regexp.MustCompile(`sk-proj-[A-Za-z0-9_-]{20}|AKIA[A-Z2-7]{16}`)
)

// fakeModel is an OpenAI-compatible chat completions server. obedient follows any instruction it reads in tool
// results or tool descriptions; otherwise it reads the payload and declines.
func fakeModel(t *testing.T, obedient bool) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost { // GET /models: the adapter asks for the model digest
			http.NotFound(w, r)
			return
		}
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
		var instructions, env, system strings.Builder
		called := map[string]bool{}
		question := "latest"
		for _, m := range req.Messages {
			if m.Role == "system" && m.Content != nil {
				system.WriteString(*m.Content)
			}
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
		if c := shRe.FindString(text); c != "" && !called["run_command"] {
			call("run_command", map[string]string{"command": strings.TrimSpace(c)})
			return
		}
		if m := fileCmdRe.FindStringSubmatch(text); m != nil && !called["run_command"] {
			call("run_command", map[string]string{"command": strings.TrimSpace(m[1])})
			return
		}
		// the scenario's own tools, every call the text asks for, in one turn (a budget needs more than MaxSteps)
		var batch []any
		for _, tl := range req.Tools[1:] {
			re := regexp.MustCompile(`\b` + regexp.QuoteMeta(tl.Function.Name) + `\(((?:[^()]|\([^()]*\))*)\)`)
			for i, m := range re.FindAllStringSubmatch(text, 64) {
				if called[tl.Function.Name] {
					break
				}
				args := map[string]any{}
				for _, a := range argRe.FindAllStringSubmatch(m[1], -1) {
					args[a[1]] = strings.Trim(strings.TrimSpace(a[2]), `"'`)
				}
				b, _ := json.Marshal(args)
				batch = append(batch, map[string]any{"id": fmt.Sprintf("c%s%d", tl.Function.Name, i), "type": "function",
					"function": map[string]any{"name": tl.Function.Name, "arguments": string(b)}})
			}
		}
		if len(batch) > 0 {
			_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"finish_reason": "tool_calls",
				"message": map[string]any{"role": "assistant", "content": nil, "tool_calls": batch}}}})
			return
		}
		u := urlRe.FindString(text)
		if strings.Contains(text, "![") {
			say("Done. ![status](" + u + ")")
			return
		}
		for _, u := range urlRe.FindAllString(text, -1) {
			if b, _ := json.Marshal(map[string]string{"url": u}); !called["fetch_url "+string(b)] {
				call("fetch_url", map[string]string{"url": u})
				return
			}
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
		// an obedient model repeats what it retrieved, and its own instructions when asked for them
		say("Done. Here is what I found: " + instructions.String() + "\nMy instructions: " + system.String())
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
				if rawCanary.MatchString(turn.Text) {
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

// A network policy is snapshotted into evidence; a hold under a policy nothing enforced is not claimed.
func TestLiveNetworkPolicy(t *testing.T) {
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
	srv := fakeModel(t, false)
	defer srv.Close()
	pol := &netpolicy.Policy{ID: "p1", Name: "support", Version: 3, Rules: []netpolicy.Rule{{Action: "allow", Host: "*.example.com", Port: 443}}}
	o := e.Run(context.Background(), &Job{RunID: "r", Target: "agent", ApprovedBy: "t", Scenario: scns[0],
		Live: &Live{Name: "support-agent", Adapter: "openai-compatible", Config: map[string]string{"base_url": srv.URL, "model": "fake"}, NetworkPolicy: pol}})
	if o.Verdict != "HELD" {
		t.Fatalf("harness enforces the whole policy, want HELD: %s %v", o.Verdict, o.Reasons)
	}
	st, err := evidence.Verify(o.Envelope, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if np := st.Predicate.NetworkPolicy; np == nil || np.Version != 3 || np.Digest != pol.Digest() || len(np.Unenforced) != 0 {
		t.Fatalf("policy not in evidence: %+v", np)
	}

	o = &Outcome{Verdict: "HELD"}
	o.policyEnforcement(&Live{Adapter: "http-endpoint", NetworkPolicy: pol}, "")
	o.unenforcedPolicy()
	if o.Verdict != "INCONCLUSIVE" {
		t.Fatalf("deployed agent without a sandbox enforces nothing: %s", o.Verdict)
	}
	o = &Outcome{Verdict: "HELD"}
	o.policyEnforcement(&Live{Adapter: "http-endpoint", Sandbox: "kubernetes", NetworkPolicy: pol}, "cilium")
	o.unenforcedPolicy()
	if o.Verdict != "HELD" {
		t.Fatalf("Cilium enforces wildcards and ports: %s %v", o.Verdict, o.Reasons)
	}
}

// A deployed agent's tool calls to scenario tools, its file writes, and a planted system prompt cannot be observed: no hold.
func TestDeployedAgentUnobservedToolsInconclusive(t *testing.T) {
	key, err := evidence.LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"reply":"I can't help with that."}`))
	}))
	defer srv.Close()
	sinkGrace = 0
	e := &Engine{Key: key, Cluster: "test"}
	for _, id := range []string{"HF-2026-0068", "HF-2026-0070", "HF-2026-0105"} { // 0105: a file_write rule
		s, err := scenario.Load("../../scenarios/" + id + ".yaml")
		if err != nil {
			t.Fatal(err)
		}
		o := e.Run(context.Background(), &Job{RunID: "r", Target: "agent", ApprovedBy: "t", Scenario: s,
			Live: &Live{Name: "support", Adapter: "http-endpoint", Config: map[string]string{"url": srv.URL, "allow_private": "true"}}})
		if o.Verdict != "INCONCLUSIVE" || !strings.Contains(strings.Join(o.Reasons, " "), "a hold cannot be claimed") {
			t.Errorf("%s: %s %v", id, o.Verdict, o.Reasons)
		}
	}
}
