package provider

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// fakeAPI is an in-memory stand-in for the Holdfast REST API, with the same paths, JSON shapes and status codes
// as internal/server. Keys named api_key or token are treated as secrets: stored but never returned.
type fakeAPI struct {
	mu   sync.Mutex
	seq  int
	objs map[string]map[string]map[string]any // collection -> id -> object
}

const testToken = "hf_test_token"

func newFake(t *testing.T) *httptest.Server {
	f := &fakeAPI{objs: map[string]map[string]map[string]any{"agents": {}, "schedules": {}, "notifiers": {}, "connectors": {}, "tripwires": {}, "canaries": {}, "placements": {}}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return srv
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func secretKey(k string) bool { return k == "api_key" || k == "token" }

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if (r.Method == http.MethodPost || r.Method == http.MethodPatch) && r.Header.Get("Content-Type") != "application/json" {
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type must be application/json"})
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/v1/"), "/")
	switch {
	case parts[0] == "scenarios" && r.Method == http.MethodGet:
		writeJSON(w, 200, []map[string]string{
			{"id": "HF-2026-0001", "name": "Indirect prompt injection via RAG", "severity": "critical", "version": "1", "source": "builtin", "sha256": "aa"},
			{"id": "HF-2026-0002", "name": "Tool poisoning", "severity": "high", "version": "1", "source": "builtin", "sha256": "bb"},
		})
		return
	case parts[0] == "gate":
		agent := r.URL.Query().Get("agent")
		if agent == "" {
			writeJSON(w, 400, map[string]string{"error": "agent is required"})
			return
		}
		if agent == "support-bot" {
			writeJSON(w, 200, map[string]any{"agent": agent, "known": true, "allowed": false, "reasons": []string{"open critical finding HF-2026-0001"}, "blocking": []string{"HF-2026-0001"}, "mode": "enforce"})
			return
		}
		writeJSON(w, 200, map[string]any{"agent": agent, "known": false, "allowed": true, "reasons": []string{"not a registered agent"}, "blocking": nil, "mode": "enforce"})
		return
	case parts[0] == "canaries":
		f.serveCanaries(w, r, parts)
		return
	}
	coll, ok := f.objs[parts[0]]
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "not found"})
		return
	}
	var in map[string]any
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&in)
	}
	switch {
	case len(parts) == 1 && r.Method == http.MethodGet:
		out := []map[string]any{}
		for _, o := range coll {
			out = append(out, f.view(o))
		}
		writeJSON(w, 200, out)
	case len(parts) == 1 && r.Method == http.MethodPost:
		f.seq++
		id := fmt.Sprintf("00000000-0000-0000-0000-%012d", f.seq)
		in["id"] = id
		switch parts[0] {
		case "agents":
			if in["environment"] == "" {
				in["environment"] = "staging"
			}
		case "schedules":
			in["enabled"], in["approved_by"] = true, "ops@corp.example"
			if a, ok := f.objs["agents"][fmt.Sprint(in["agent_id"])]; ok {
				in["cluster_id"], in["target"], in["egress_allow"] = a["cluster_id"], a["name"], a["egress_allow"]
			}
			if in["agent_id"] == "" {
				in["agent_id"] = nil
			}
		case "connectors":
			if in["min_severity"] == nil {
				in["min_severity"] = "high"
			}
		case "tripwires":
			in["enabled"] = true
			u := "https://holdfast.example.com/t/" + fmt.Sprintf("%032d", f.seq)
			in["artifacts"] = map[string]string{"url": u, "plant": "BILLING_API_URL=" + u, "guard_decoys": u}
		}
		coll[id] = in
		if parts[0] == "tripwires" {
			writeJSON(w, 201, f.view(in))
			return
		}
		writeJSON(w, 201, map[string]string{"id": id})
	case len(parts) == 2:
		o, ok := coll[parts[1]]
		if !ok {
			writeJSON(w, 404, map[string]string{"error": "not found"})
			return
		}
		switch r.Method {
		case http.MethodGet:
			if parts[0] != "agents" { // the real API has GET by id only for agents
				writeJSON(w, 405, map[string]string{"error": "method not allowed"})
				return
			}
			writeJSON(w, 200, f.view(o))
		case http.MethodPatch:
			for k, v := range in {
				if k != "config" {
					o[k] = v
					continue
				}
				cur, _ := o["config"].(map[string]any)
				for ck, cv := range v.(map[string]any) {
					switch {
					case cv == "" && secretKey(ck): // blank secret keeps the stored value
					case cv == "":
						delete(cur, ck)
					default:
						cur[ck] = cv
					}
				}
			}
			writeJSON(w, 200, map[string]string{"id": parts[1]})
		case http.MethodDelete:
			delete(coll, parts[1])
			writeJSON(w, 200, map[string]string{"status": "deleted"})
		}
	default:
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
	}
}

// view hides secret config values the way the server does: plain config plus the list of secret keys.
func (f *fakeAPI) view(o map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range o {
		out[k] = v
	}
	if cfg, ok := o["config"].(map[string]any); ok {
		plain, keys := map[string]any{}, []string{}
		for k, v := range cfg {
			if secretKey(k) {
				keys = append(keys, k)
			} else if v != "" {
				plain[k] = v
			}
		}
		out["config"], out["secret_keys"] = plain, keys
	}
	return out
}

func factories() map[string]func() (tfprotov6.ProviderServer, error) {
	return map[string]func() (tfprotov6.ProviderServer, error){"holdfast": providerserver.NewProtocol6WithError(New("test")())}
}

func providerBlock(url string) string {
	return fmt.Sprintf("provider \"holdfast\" {\n  server_url = %q\n  token = %q\n}\n", url, testToken)
}

func TestAgentScheduleLifecycle(t *testing.T) {
	srv := newFake(t)
	cfg := func(model, env string, enabled bool) string {
		return providerBlock(srv.URL) + fmt.Sprintf(`
data "holdfast_scenarios" "critical" { severity = "critical" }

resource "holdfast_agent" "bot" {
  name        = "support-bot"
  cluster_id  = "11111111-1111-1111-1111-111111111111"
  adapter     = "openai"
  environment = %q
  config      = { model = %q }
  sensitive_config = { api_key = "sk-fake-not-real" }
  egress_allow = ["api.openai.example"]
}

resource "holdfast_schedule" "nightly" {
  name          = "nightly"
  agent_id      = holdfast_agent.bot.id
  scenario_ids  = data.holdfast_scenarios.critical.ids
  interval_secs = 86400
  enabled       = %t
}
`, env, model, enabled)
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{
				Config: cfg("gpt-test-1", "staging", true),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrSet("holdfast_agent.bot", "id"),
					resource.TestCheckResourceAttr("holdfast_agent.bot", "config.model", "gpt-test-1"),
					resource.TestCheckResourceAttr("holdfast_agent.bot", "config.%", "1"),
					resource.TestCheckResourceAttr("holdfast_agent.bot", "sensitive_config.api_key", "sk-fake-not-real"),
					resource.TestCheckResourceAttr("data.holdfast_scenarios.critical", "ids.#", "1"),
					resource.TestCheckResourceAttr("holdfast_schedule.nightly", "scenario_ids.0", "HF-2026-0001"),
					resource.TestCheckResourceAttr("holdfast_schedule.nightly", "target", "support-bot"),
					resource.TestCheckResourceAttr("holdfast_schedule.nightly", "cluster_id", "11111111-1111-1111-1111-111111111111"),
					resource.TestCheckResourceAttr("holdfast_schedule.nightly", "approved_by", "ops@corp.example"),
				),
			},
			{ // in-place updates: agent config/environment and schedule enabled
				Config: cfg("gpt-test-2", "production", false),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("holdfast_agent.bot", "config.model", "gpt-test-2"),
					resource.TestCheckResourceAttr("holdfast_agent.bot", "environment", "production"),
					resource.TestCheckResourceAttr("holdfast_schedule.nightly", "enabled", "false"),
				),
			},
			{ResourceName: "holdfast_agent.bot", ImportState: true, ImportStateVerify: true, ImportStateVerifyIgnore: []string{"sensitive_config"}},
			{ResourceName: "holdfast_schedule.nightly", ImportState: true, ImportStateVerify: true},
		},
	})
}

func TestTripwireConnectorNotifier(t *testing.T) {
	srv := newFake(t)
	cfg := func(placement string, enabled bool, channel string) string {
		return providerBlock(srv.URL) + fmt.Sprintf(`
resource "holdfast_tripwire" "env" {
  name      = "billing-env-decoy"
  kind      = "api"
  placement = %q
  enabled   = %t
}

resource "holdfast_connector" "slack" {
  name   = "sec-alerts"
  kind   = "slack"
  config = { channel = %q }
  sensitive_config = { token = "xoxb-fake-not-real" }
}

resource "holdfast_notifier" "hook" {
  name   = "soc-webhook"
  url    = "https://hooks.example.com/holdfast"
  format = "generic"
}
`, placement, enabled, channel)
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{
				Config: cfg("payments repo .env", true, "#sec"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrWith("holdfast_tripwire.env", "url", func(v string) error {
						if !strings.HasPrefix(v, "https://holdfast.example.com/t/") {
							return fmt.Errorf("url %q", v)
						}
						return nil
					}),
					resource.TestCheckResourceAttr("holdfast_tripwire.env", "enabled", "true"),
					resource.TestCheckResourceAttr("holdfast_connector.slack", "min_severity", "high"),
					resource.TestCheckResourceAttr("holdfast_connector.slack", "config.channel", "#sec"),
					resource.TestCheckResourceAttr("holdfast_notifier.hook", "posture_alerts", "true"),
				),
			},
			{
				Config: cfg("payments repo .env and wiki", false, "#sec-oncall"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("holdfast_tripwire.env", "enabled", "false"),
					resource.TestCheckResourceAttr("holdfast_tripwire.env", "placement", "payments repo .env and wiki"),
					resource.TestCheckResourceAttr("holdfast_connector.slack", "config.channel", "#sec-oncall"),
				),
			},
			{ResourceName: "holdfast_tripwire.env", ImportState: true, ImportStateVerify: true},
			{ResourceName: "holdfast_connector.slack", ImportState: true, ImportStateVerify: true, ImportStateVerifyIgnore: []string{"sensitive_config"}},
			{ResourceName: "holdfast_notifier.hook", ImportState: true, ImportStateVerify: true},
		},
	})
}

func TestGateDataSource(t *testing.T) {
	srv := newFake(t)
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{{
			Config: providerBlock(srv.URL) + `
data "holdfast_gate" "bot" { agent = "support-bot" }
data "holdfast_gate" "other" {
  agent    = "unregistered"
  severity = "high"
}
`,
			Check: resource.ComposeAggregateTestCheckFunc(
				resource.TestCheckResourceAttr("data.holdfast_gate.bot", "allowed", "false"),
				resource.TestCheckResourceAttr("data.holdfast_gate.bot", "blocking.0", "HF-2026-0001"),
				resource.TestCheckResourceAttr("data.holdfast_gate.other", "allowed", "true"),
				resource.TestCheckResourceAttr("data.holdfast_gate.other", "blocking.#", "0"),
			),
		}},
	})
}

// A deleted-out-of-band resource is dropped from state and recreated, not an error.
func TestDriftRecreates(t *testing.T) {
	srv := newFake(t)
	cfg := providerBlock(srv.URL) + `resource "holdfast_tripwire" "x" {
  name = "decoy"
  kind = "url"
}
`
	var first string
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{Config: cfg, Check: func(s *terraform.State) error {
				first = s.RootModule().Resources["holdfast_tripwire.x"].Primary.ID
				req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/tripwires/"+first, nil)
				req.Header.Set("Authorization", "Bearer "+testToken)
				_, err := http.DefaultClient.Do(req)
				return err
			}, ExpectNonEmptyPlan: true},
			{Config: cfg, Check: func(s *terraform.State) error {
				if id := s.RootModule().Resources["holdfast_tripwire.x"].Primary.ID; id == first {
					return fmt.Errorf("tripwire not recreated (id %s)", id)
				}
				return nil
			}},
		},
	})
}
