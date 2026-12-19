package guard

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

// The kill switch refuses every tool call, vetted or not, while DenyAll is set, and only then.
func TestDenyAll(t *testing.T) {
	rules, err := integration.ParseRules(holdfast.Rules)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	g := &Guard{Rules: rules, Log: &log, pending: map[string]string{}, blocked: map[string]string{}, allowed: map[string]bool{"search": true}}
	call := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{}}}`)
	if out, refusal := g.fromClient(call); out == nil || refusal != nil {
		t.Fatalf("vetted call refused without the kill switch: %s", refusal)
	}
	g.DenyAll.Store(true)
	out, refusal := g.fromClient(call)
	var m msg
	_ = json.Unmarshal(refusal, &m)
	if out != nil || !strings.Contains(string(m.Error), "kill switch") || !strings.Contains(log.String(), "deny all") {
		t.Fatalf("call forwarded under deny-all: out=%s refusal=%s", out, refusal)
	}
}
