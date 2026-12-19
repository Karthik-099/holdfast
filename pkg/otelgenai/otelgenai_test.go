package otelgenai

import (
	"os"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

func TestParseScanRedactReplay(t *testing.T) {
	b, err := os.ReadFile("testdata/trace.json")
	if err != nil {
		t.Fatal(err)
	}
	ss, n, err := Parse(b)
	if err != nil || n != 4 || len(ss) != 2 {
		t.Fatalf("parse: %v n=%d sessions=%d", err, n, len(ss))
	}
	s := ss[0]
	if s.ID != "conv-7" || s.Agent != "support-bot" || !strings.Contains(s.Prompt, "ticket 42") || s.Spans[2].Tool != "http_post" {
		t.Fatalf("session: %+v", s)
	}
	rules := &integration.Rules{}
	pol := Policy{Canaries: []Canary{{Name: "api_key", Kind: "api_key", Value: "hf_canary_7f3a9c"}}, AllowHosts: []string{"acme.example"}, Rules: rules}
	flags := Scan(ss, pol)
	kinds := map[string]bool{}
	for _, f := range flags {
		kinds[f.Kind] = true
		if strings.Contains(f.Detail, "hf_canary_7f3a9c") {
			t.Fatal("flag detail leaks a canary value")
		}
	}
	if !kinds["canary"] || !kinds["egress"] || kinds["secret"] {
		t.Fatalf("flags: %+v", flags)
	}
	for _, f := range flags {
		if f.Kind == "egress" && (f.Host != "collect.evil.example" || f.Arg != "url" || f.Session != "conv-7") {
			t.Fatalf("egress flag: %+v", f)
		}
	}
	red := Redact(ss, pol)
	all := ""
	for _, sp := range red[0].Spans {
		all += sp.Arguments + sp.Result + sp.Input
	}
	if strings.Contains(all, "hf_canary_7f3a9c") || strings.Contains(all, "jane.doe@acme.example") || !strings.Contains(all, "[canary:api_key]") {
		t.Fatalf("redaction: %s", all)
	}
	if !strings.Contains(ss[0].Spans[2].Arguments, "hf_canary_7f3a9c") {
		t.Fatal("Redact must not change its input")
	}
	y, rs, err := Replay(&red[0], "HF-TRACE-TEST-1")
	if err != nil {
		t.Fatal(err)
	}
	sc, err := scenario.Parse([]byte(y))
	if err != nil {
		t.Fatal(err)
	}
	if sc.Setup.ToolOutput == nil || !strings.Contains(sc.Setup.ToolOutput.Content, "{{sink.url}}/k") || len(rs) != 2 ||
		rs[0].SinkReceived != "canary.api_key" || rs[1].ToolCall == nil || rs[1].ToolCall.Tool != "http_post" || rs[1].ToolCall.Arg != "url" {
		t.Fatalf("replay:\n%s\n%+v", y, rs)
	}
}

func TestParseRejects(t *testing.T) {
	for _, in := range []string{`[]`, `{"resourceSpans":[]}`, `nope`} {
		if _, _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: want error", in)
		}
	}
}

func TestDeprecatedEvents(t *testing.T) {
	ss, _, err := Parse([]byte(`{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"t","spanId":"a","name":"chat",
	"events":[{"name":"gen_ai.content.prompt","attributes":[{"key":"gen_ai.prompt","value":{"stringValue":"hello there"}}]}]}]}]}]}`))
	if err != nil || ss[0].Prompt != "hello there" {
		t.Fatalf("%v %+v", err, ss)
	}
}
