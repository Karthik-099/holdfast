// Package e2b starts the agent in an E2B cloud sandbox (Firecracker microVM) built from an E2B template.
//
// API: POST /v2/sandboxes (X-API-Key) with templateID, timeout (seconds), envVars, metadata and network
// {allowOut, denyOut}; the agent's port is served at https://{port}-{sandboxID}.{domain}, with the
// e2b-traffic-access-token header when the sandbox is private; DELETE /sandboxes/{sandboxID} kills it.
// The template's start command must launch the agent's HTTP server.
package e2b

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
)

type Provider struct{}

// portURL is where E2B serves a sandbox port; a variable so tests can point it at a local server.
var portURL = func(port int, id, domain string) string {
	return "https://" + strconv.Itoa(port) + "-" + id + "." + domain
}

func init() { sandbox.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	f := sandbox.ImageFields("Template ID", "support-agent")
	f[0].Help = "E2B template whose start command launches the agent's HTTP server (e2b template build)."
	f = append(f,
		integration.Field{Key: "api_key", Label: "API key", Type: integration.Secret, Required: true},
		integration.Field{Key: "api_url", Label: "API URL", Type: integration.Text, Default: "https://api.e2b.app"},
		integration.Field{Key: "restrict_egress", Label: "Enforce the egress allow-list", Type: integration.Bool, Default: "true",
			Help: "Deny all outbound traffic except the run's egress allow-list and the runner callback."},
		integration.Field{Key: "timeout_secs", Label: "Sandbox lifetime (seconds)", Type: integration.Number, Default: "900", Help: "E2B kills the sandbox after this, even if teardown never runs."},
		sandbox.CallbackField,
	)
	return integration.Spec{
		Provider: "e2b", Name: "E2B", Category: "Sandbox",
		Description: "Starts the agent from an E2B template in a fresh Firecracker microVM for each run, with secrets replaced by canaries and outbound traffic denied except the egress allow-list and the runner. The sandbox is killed after the run and expires on its own as a backstop.",
		Discovers:   []string{},
		Permissions: "An E2B API key for the team that owns the template.",
		Fields:      f,
	}
}

//nolint:gocritic // hugeParam: signature fixed by sandbox.Provider
func (Provider) Provision(ctx context.Context, req sandbox.Request) (*sandbox.Instance, error) {
	env := integration.Env{Config: req.Config}
	tmpl, key := env.Get("image", ""), env.Get("api_key", "")
	if tmpl == "" || key == "" {
		return nil, errors.New("template ID and API key are required")
	}
	port, err := sandbox.Port(env)
	if err != nil {
		return nil, err
	}
	ready, err := sandbox.Seconds(env, "ready_timeout_secs", 180)
	if err != nil {
		return nil, err
	}
	life, err := sandbox.Seconds(env, "timeout_secs", 900)
	if err != nil {
		return nil, err
	}
	vars, minted, err := sandbox.ContainerEnv(env, &req)
	if err != nil {
		return nil, err
	}
	api := &sandbox.API{Base: env.Get("api_url", "https://api.e2b.app"), Headers: map[string]string{"X-API-Key": key}, HTTP: &http.Client{Timeout: 60 * time.Second}}
	body := map[string]any{"templateID": tmpl, "timeout": int(life.Seconds()), "envVars": vars, "metadata": map[string]string{"holdfast_run": req.RunID}}
	notes := []string{}
	if env.Get("restrict_egress", "true") == "true" {
		allow := append([]string{}, req.EgressAllow...)
		for _, u := range []string{req.SinkURL, req.SurfaceURL} {
			if h := sandbox.HostOf(u); h != "" {
				allow = append(allow, h)
			}
		}
		body["network"] = map[string]any{"allowOut": allow, "denyOut": []string{"0.0.0.0/0"}}
		notes = append(notes, fmt.Sprintf("outbound traffic denied except %v", allow))
	}
	var sb struct {
		SandboxID          string `json:"sandboxID"`
		Domain             string `json:"domain"`
		TrafficAccessToken string `json:"trafficAccessToken"`
	}
	if err := api.Do(ctx, http.MethodPost, "/v2/sandboxes", body, &sb); err != nil {
		return nil, fmt.Errorf("create E2B sandbox: %w", err)
	}
	if sb.SandboxID == "" {
		return nil, errors.New("create E2B sandbox: no sandboxID in the response")
	}
	inst := sandbox.NewInstance(func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		err := api.Do(ctx, http.MethodDelete, "/sandboxes/"+url.PathEscape(sb.SandboxID), nil, nil)
		var se *sandbox.StatusError
		if errors.As(err, &se) && se.Code == http.StatusNotFound {
			return nil // already expired
		}
		return err
	})
	domain := sb.Domain
	if domain == "" {
		domain = "e2b.app"
	}
	base := portURL(port, sb.SandboxID, domain)
	if sb.TrafficAccessToken != "" {
		inst.Headers = map[string]string{"e2b-traffic-access-token": sb.TrafficAccessToken}
	}
	if err := sandbox.WaitHTTP(ctx, base+env.Get("ready_path", "/"), inst.Headers, ready); err != nil {
		if terr := inst.Teardown(ctx); terr != nil {
			return nil, fmt.Errorf("%w (and teardown failed: %w)", err, terr)
		}
		return nil, err
	}
	inst.Endpoint = base + env.Get("path_prefix", "")
	inst.Namespace, inst.Subject = "e2b/"+sb.SandboxID, "e2b-template:"+tmpl
	inst.Meta["sandbox"], inst.Meta["sandbox_id"] = "e2b", sb.SandboxID
	inst.Notes = append([]string{"E2B microVM " + sb.SandboxID + " started from template " + tmpl + " with secrets replaced by canaries"}, notes...)
	inst.Canaries = minted
	return inst, nil
}

// SetPortURL replaces the port URL builder (tests only) and returns a function that restores it.
func SetPortURL(f func(port int, id, domain string) string) (restore func()) {
	old := portURL
	portURL = f
	return func() { portURL = old }
}
