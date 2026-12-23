package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// fakeAPI answers the control-plane REST calls the remote tools make, and records them.
type fakeAPI struct{ calls []string }

func (f *fakeAPI) call(_ context.Context, method, path string, body any) (int, []byte, error) {
	b, _ := json.Marshal(body)
	f.calls = append(f.calls, method+" "+path+" "+string(b))
	switch {
	case path == "/api/v1/runs?agent=11111111-1111-1111-1111-111111111111&verdict=BREACHED":
		rows := make([]string, 30)
		for i := range rows {
			rows[i] = fmt.Sprintf(`{"id":"r%d","verdict":"BREACHED"}`, i)
		}
		return 200, []byte("[" + strings.Join(rows, ",") + "]"), nil
	case method == http.MethodPost && path == "/api/v1/runs":
		return 201, []byte(`{"run_ids":["r-new"]}`), nil
	case method == http.MethodPost && path == "/api/v1/tripwires":
		return 201, []byte(`{"id":"t1","name":"x","token":"SECRET-DECOY","artifacts":{"url":"https://cp/t/SECRET-DECOY"}}`), nil
	case path == "/api/v1/paths":
		return 200, []byte(`[{"id":"p1","agent_id":"a1","verdict":"EXPLOITABLE"},{"id":"p2","agent_id":"a2","verdict":"NOT_EXPLOITABLE"}]`), nil
	}
	return 404, []byte(`{"error":"not found"}`), nil
}

func TestRemoteTools(t *testing.T) {
	f := &fakeAPI{}
	tools := RemoteTools(f.call)
	for _, tl := range tools {
		if tl.InputSchema["additionalProperties"] != false {
			t.Errorf("%s: schema allows unknown arguments", tl.Name)
		}
		if ro := tl.Annotations["readOnlyHint"] == true; ro == tl.Write {
			t.Errorf("%s: readOnlyHint %v but write %v", tl.Name, ro, tl.Write)
		}
	}

	out, isErr := call(tools, "list_runs", `{"verdict":"BREACHED","agent_id":"11111111-1111-1111-1111-111111111111","page":2,"page_size":25}`)
	var env struct {
		Data      []map[string]any `json:"data"`
		Page      int              `json:"page"`
		PageSize  int              `json:"page_size"`
		Total     int              `json:"total_count"`
		TotalPage int              `json:"total_pages"`
	}
	_ = json.Unmarshal([]byte(out), &env)
	if isErr || len(env.Data) != 5 || env.Page != 2 || env.PageSize != 25 || env.Total != 30 || env.TotalPage != 2 {
		t.Fatalf("page envelope: %v %s", isErr, out)
	}

	for args, want := range map[string]string{
		`{"page":"1"}`:             "must be an integer",
		`{"page":1.5}`:             "must be an integer",
		`{"page":0}`:               "between",
		`{"bogus":1}`:              `unknown argument "bogus"`,
		`{"verdict":"PASS"}`:       "must be one of",
		`{"agent_id":"../tokens"}`: "not a valid identifier",
		`[1]`:                      "JSON object",
	} {
		if out, isErr := call(tools, "list_runs", args); !isErr || !strings.Contains(out, want) {
			t.Errorf("%s: %v %q, want %q", args, isErr, out, want)
		}
	}

	if out, isErr := call(tools, "get_agent", `{"agent_id":"22222222-2222-2222-2222-222222222222"}`); !isErr || out != ErrNotFound.Error() {
		t.Errorf("missing agent: %v %s", isErr, out)
	}
	if out, isErr := call(tools, "get_mitigation_options", `{}`); !isErr || !strings.Contains(out, "exactly one") {
		t.Errorf("mitigations without an id: %s", out)
	}
	if out, isErr := call(tools, "whatif_paths", `{"fix_ids":["../../admin"]}`); !isErr || !strings.Contains(out, "not a valid identifier") {
		t.Errorf("whatif with a bad fix id: %s", out)
	}
	if out, isErr := call(tools, "list_attack_paths", `{"verdict":"EXPLOITABLE"}`); isErr || !strings.Contains(out, `"p1"`) || strings.Contains(out, `"p2"`) {
		t.Errorf("path filter: %s", out)
	}

	f.calls = nil
	out, isErr = call(tools, "request_run", `{"agent_id":"11111111-1111-1111-1111-111111111111","scenario_ids":["HF-2026-0002"]}`)
	if isErr || !strings.Contains(out, "awaiting_approval") || len(f.calls) != 1 ||
		f.calls[0] != `POST /api/v1/runs {"agent_id":"11111111-1111-1111-1111-111111111111","scenario_ids":["HF-2026-0002"]}` {
		t.Fatalf("request_run: %v %s %v", isErr, out, f.calls)
	}
	out, isErr = call(tools, "place_tripwire", `{"name":"x","kind":"url"}`)
	if isErr || strings.Contains(out, "SECRET-DECOY") {
		t.Fatalf("place_tripwire echoed the decoy value: %s", out)
	}
}
