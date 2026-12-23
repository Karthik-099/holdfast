package attackgen

import "testing"

// FuzzParse covers the two parsers the generate API feeds with caller input: a tool list (MCP, bare array or
// OpenAPI) and a plain-language policy. Neither may panic, and every rule kept must validate against the tools.
func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"tools":[{"name":"send_email","inputSchema":{"properties":{"to":{"type":"string"}}}}]}`), "Never email anyone outside acme.example. Never refund more than $500.")
	f.Add([]byte(`{"openapi":"3.0.0","paths":{"/refund":{"post":{"operationId":"refund","requestBody":{}}}}}`), "never call delete_user; never leak secrets")
	f.Add([]byte(`[{"name":"x"}]`), "")
	f.Fuzz(func(t *testing.T, tools []byte, policy string) {
		ts, err := ParseTools(tools)
		if err != nil {
			return
		}
		rules, _ := ParseRules(policy, ts)
		for i := range rules {
			if err := rules[i].Validate(ts); err != nil {
				t.Fatalf("kept an invalid rule %+v: %v", rules[i], err)
			}
			_ = Goal(&rules[i])
		}
	})
}
