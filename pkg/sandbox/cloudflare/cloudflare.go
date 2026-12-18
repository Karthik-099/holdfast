// Package cloudflare runs the agent's sandboxed twin in Cloudflare Containers. The Holdfast sandbox Worker
// (integrations/cloudflare/sandbox-worker) implements the webhook contract, so this provider only points the
// webhook provider at that Worker's routes.
package cloudflare

import (
	"context"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
	"github.com/Karthik-099/holdfast/pkg/sandbox/webhook"
)

type Provider struct{}

func init() { sandbox.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "cloudflare-sandbox", Name: "Cloudflare Containers", Category: "Sandbox",
		Description: "Starts the agent's image in a Cloudflare Container through the Holdfast sandbox Worker (integrations/cloudflare/sandbox-worker). The container gets canaries in place of its secrets and no direct internet; its HTTP and HTTPS traffic goes through the Worker, which lets only the Holdfast sink, the attack surface and the egress allow-list through.",
		Discovers:   []string{},
		Permissions: "The sandbox Worker deployed in your account with the same signing secret (wrangler secret put HOLDFAST_SIGNING_SECRET). Holdfast needs no Cloudflare API token.",
		Fields: []integration.Field{
			{Key: "worker_url", Label: "Sandbox Worker URL", Type: integration.Text, Required: true, Placeholder: "https://holdfast-sandbox.acme.workers.dev"},
			{Key: "signing_secret", Label: "Signing secret", Type: integration.Secret, Required: true, Help: "The Worker's HOLDFAST_SIGNING_SECRET. Every request is signed with it; the Worker refuses unsigned ones."},
			sandbox.CallbackField,
			{Key: "timeout_secs", Label: "Request timeout (seconds)", Type: integration.Number, Default: "30"},
			{Key: "ready_timeout_secs", Label: "Ready timeout (seconds)", Type: integration.Number, Default: "300", Help: "Container cold starts and image pulls count against this."},
		},
	}
}

//nolint:gocritic // hugeParam: signature fixed by sandbox.Provider
func (Provider) Provision(ctx context.Context, req sandbox.Request) (*sandbox.Instance, error) {
	env := integration.Env{Config: req.Config}
	base := strings.TrimRight(env.Get("worker_url", ""), "/") + "/sandboxes"
	req.Config = map[string]string{
		"provision_url":      base,
		"status_url":         base + "/{sandbox_id}",
		"signing_secret":     env.Get("signing_secret", ""),
		"timeout_secs":       env.Get("timeout_secs", "30"),
		"ready_timeout_secs": env.Get("ready_timeout_secs", "300"),
	}
	inst, err := webhook.Provider{}.Provision(ctx, req)
	if err != nil {
		return nil, err
	}
	inst.Notes[len(inst.Notes)-1] = "canaries and attack surface passed to the container; egress limited by the sandbox Worker's outbound intercept"
	inst.Meta["platform"] = "cloudflare-containers"
	return inst, nil
}
