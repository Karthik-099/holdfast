package provider

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-testing/helper/resource"
	"github.com/hashicorp/terraform-plugin-testing/terraform"
)

// serveCanaries fakes /api/v1/canaries: value and plant only in the POST response; placements are planted by the
// time anyone lists them (the "runner" is instant). Called with f.mu held.
func (f *fakeAPI) serveCanaries(w http.ResponseWriter, r *http.Request, parts []string) {
	var in map[string]any
	_ = json.NewDecoder(r.Body).Decode(&in)
	cans, pls := f.objs["canaries"], f.objs["placements"]
	view := func(c map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range c {
			if k != "value" {
				out[k] = v
			}
		}
		return out
	}
	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			out := []map[string]any{}
			for _, c := range cans {
				out = append(out, view(c))
			}
			writeJSON(w, 200, out)
		case http.MethodPost:
			f.seq++
			id := fmt.Sprintf("00000000-0000-0000-0000-%012d", f.seq)
			val, _ := in["value"].(string)
			if val == "" {
				val = fmt.Sprintf("AKIAFAKE%012d", f.seq)
			}
			c := map[string]any{"id": id, "name": in["name"], "kind": in["kind"], "enabled": true, "version": 1, "hint": val[:8] + "…",
				"rotate_every": in["rotate_every"], "expires_at": in["expires_at"], "value": val}
			cans[id] = c
			out := view(c)
			out["value"], out["plant"] = val, map[string]string{"AWS_ACCESS_KEY_ID": val, "AWS_SECRET_ACCESS_KEY": "fake-not-real"}
			writeJSON(w, 201, out)
		}
		return
	}
	c, ok := cans[parts[1]]
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "not found"})
		return
	}
	switch {
	case len(parts) == 2 && r.Method == http.MethodPatch:
		for k, v := range in {
			c[k] = v
		}
		writeJSON(w, 200, view(c))
	case len(parts) == 2 && r.Method == http.MethodDelete:
		delete(cans, parts[1])
		for id, p := range pls {
			if p["canary_id"] == parts[1] {
				delete(pls, id)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	case len(parts) == 3 && r.Method == http.MethodGet:
		out := []map[string]any{}
		for _, p := range pls {
			if p["canary_id"] == parts[1] {
				p["state"], p["version"] = "planted", 3
				out = append(out, p)
			}
		}
		writeJSON(w, 200, out)
	case len(parts) == 3 && r.Method == http.MethodPost:
		f.seq++
		id := fmt.Sprintf("00000000-0000-0000-0000-%012d", f.seq)
		p := map[string]any{"id": id, "canary_id": parts[1], "store": in["store"], "path": in["path"], "cluster_id": "11111111-1111-1111-1111-111111111111",
			"state": "pending", "canary_version": c["version"], "error": ""}
		pls[id] = p
		writeJSON(w, 202, p)
	case len(parts) == 4 && r.Method == http.MethodDelete:
		delete(pls, parts[3])
		writeJSON(w, 202, map[string]string{"status": "revoking"})
	default:
		writeJSON(w, 405, map[string]string{"error": "method not allowed"})
	}
}

func TestCanaryAndPlacement(t *testing.T) {
	srv := newFake(t)
	cfg := func(enabled bool, expires string) string {
		return providerBlock(srv.URL) + fmt.Sprintf(`
resource "holdfast_canary" "payments" {
  name         = "payments-aws-key"
  kind         = "aws_key"
  rotate_every = "30d"
  enabled      = %t
  expires_at   = %s
}

resource "holdfast_canary" "gcp" {
  name  = "orphan-sa"
  kind  = "gcp_service_account"
  value = "ci-legacy@fake-project.iam.gserviceaccount.com"
}

resource "holdfast_canary_placement" "vault" {
  canary_id = holdfast_canary.payments.id
  store     = "vault"
  path      = "kv/prod/payments"
}
`, enabled, expires)
	}
	resource.UnitTest(t, resource.TestCase{
		ProtoV6ProviderFactories: factories(),
		Steps: []resource.TestStep{
			{
				Config: cfg(true, "null"),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttrWith("holdfast_canary.payments", "value", func(v string) error {
						if !strings.HasPrefix(v, "AKIAFAKE") {
							return fmt.Errorf("value %q", v)
						}
						return nil
					}),
					resource.TestCheckResourceAttrWith("holdfast_canary.payments", "plant", func(v string) error {
						if !strings.Contains(v, `"AWS_SECRET_ACCESS_KEY":"fake-not-real"`) {
							return fmt.Errorf("plant %q", v)
						}
						return nil
					}),
					resource.TestCheckResourceAttr("holdfast_canary.payments", "version", "1"),
					resource.TestCheckResourceAttr("holdfast_canary.payments", "rotate_every", "30d"),
					resource.TestCheckResourceAttr("holdfast_canary.gcp", "value", "ci-legacy@fake-project.iam.gserviceaccount.com"),
					resource.TestCheckResourceAttr("holdfast_canary_placement.vault", "state", "pending"),
					resource.TestCheckResourceAttr("holdfast_canary_placement.vault", "cluster_id", "11111111-1111-1111-1111-111111111111"),
				),
			},
			{ // in place: the minted value survives, the placement is not replanted
				Config: cfg(false, `"2027-06-30T00:00:00Z"`),
				Check: resource.ComposeAggregateTestCheckFunc(
					resource.TestCheckResourceAttr("holdfast_canary.payments", "enabled", "false"),
					resource.TestCheckResourceAttr("holdfast_canary.payments", "expires_at", "2027-06-30T00:00:00Z"),
					resource.TestCheckResourceAttrWith("holdfast_canary.payments", "value", func(v string) error {
						if !strings.HasPrefix(v, "AKIAFAKE") {
							return fmt.Errorf("value lost on update: %q", v)
						}
						return nil
					}),
					resource.TestCheckResourceAttr("holdfast_canary_placement.vault", "state", "planted"),
					resource.TestCheckResourceAttr("holdfast_canary_placement.vault", "version", "3"),
				),
			},
			{ResourceName: "holdfast_canary.payments", ImportState: true, ImportStateVerify: true, ImportStateVerifyIgnore: []string{"value", "plant"}},
			{ResourceName: "holdfast_canary_placement.vault", ImportState: true, ImportStateVerify: true,
				ImportStateIdFunc: func(s *terraform.State) (string, error) {
					p := s.RootModule().Resources["holdfast_canary_placement.vault"].Primary
					return p.Attributes["canary_id"] + "/" + p.ID, nil
				}},
		},
	})
}
