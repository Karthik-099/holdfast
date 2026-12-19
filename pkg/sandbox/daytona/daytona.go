// Package daytona starts the agent in a Daytona sandbox created from a Daytona snapshot.
//
// API (Bearer API key): POST /sandbox {snapshot, env, labels, public, networkBlockAll, networkAllowList,
// autoStopInterval}; GET /sandbox/{id} until state is "started"; optionally POST {toolboxProxyUrl}/{id}/process/execute
// to launch the agent; GET /sandbox/{id}/ports/{port}/preview-url for {url, token}, sent as x-daytona-preview-token;
// DELETE /sandbox/{id}.
package daytona

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
)

type Provider struct{}

func init() { sandbox.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	f := sandbox.ImageFields("Snapshot", "support-agent:1.4.2")
	f[0].Help = "Daytona snapshot that contains the agent."
	f = append(f,
		integration.Field{Key: "api_key", Label: "API key", Type: integration.Secret, Required: true},
		integration.Field{Key: "api_url", Label: "API URL", Type: integration.Text, Default: "https://app.daytona.io/api"},
		integration.Field{Key: "start_command", Label: "Start command", Type: integration.Text, Placeholder: "python -m agent.serve",
			Help: "Run in the background after the sandbox starts. Leave empty if the snapshot starts the agent itself."},
		integration.Field{Key: "network_block_all", Label: "Block outbound traffic", Type: integration.Bool, Default: "true",
			Help: "Block all egress except the IPs/CIDRs in the run's allow-list. Daytona filters by address, so hostnames in the allow-list are reported and blocked."},
		integration.Field{Key: "auto_stop_minutes", Label: "Auto-stop after (minutes)", Type: integration.Number, Default: "30", Help: "Backstop if teardown never runs."},
		sandbox.CallbackField,
	)
	return integration.Spec{
		Provider: "daytona", Name: "Daytona", Category: "Sandbox",
		Description: "Creates a Daytona sandbox from your snapshot for each run, with secrets replaced by canaries, outbound traffic blocked except the allow-listed addresses, and a private preview URL for the agent. The sandbox is deleted after the run.",
		Discovers:   []string{},
		Permissions: "A Daytona API key allowed to create and delete sandboxes.",
		Fields:      f,
	}
}

type box struct {
	ID              string `json:"id"`
	State           string `json:"state"`
	ErrorReason     string `json:"errorReason"`
	ToolboxProxyURL string `json:"toolboxProxyUrl"`
}

//nolint:gocritic // hugeParam: signature fixed by sandbox.Provider
func (Provider) Provision(ctx context.Context, req sandbox.Request) (*sandbox.Instance, error) {
	env := integration.Env{Config: req.Config}
	snap, key := env.Get("image", ""), env.Get("api_key", "")
	if snap == "" || key == "" {
		return nil, errors.New("snapshot and API key are required")
	}
	port, err := sandbox.Port(env)
	if err != nil {
		return nil, err
	}
	ready, err := sandbox.Seconds(env, "ready_timeout_secs", 180)
	if err != nil {
		return nil, err
	}
	stop, err := strconv.Atoi(env.Get("auto_stop_minutes", "30"))
	if err != nil || stop < 1 {
		return nil, errors.New("auto_stop_minutes must be a positive integer")
	}
	vars, minted, err := sandbox.ContainerEnv(env, &req)
	if err != nil {
		return nil, err
	}
	api := &sandbox.API{Base: env.Get("api_url", "https://app.daytona.io/api"), Headers: map[string]string{"Authorization": "Bearer " + key}, HTTP: &http.Client{Timeout: 60 * time.Second}}
	body := map[string]any{"snapshot": snap, "env": vars, "labels": map[string]string{"holdfast-run": req.RunID}, "public": false, "autoStopInterval": stop}
	var notes []string
	if env.Get("network_block_all", "true") == "true" {
		cidrs, hosts := sandbox.SplitEgress(req.EgressAllow)
		body["networkBlockAll"] = true
		if len(cidrs) > 0 {
			body["networkAllowList"] = strings.Join(cidrs, ",")
		}
		notes = append(notes, fmt.Sprintf("outbound traffic blocked except %v", cidrs))
		if len(hosts) > 0 {
			notes = append(notes, fmt.Sprintf("egress hostnames %v cannot be allow-listed by address and are blocked", hosts))
		}
	}
	var b box
	if err := api.Do(ctx, http.MethodPost, "/sandbox", body, &b); err != nil {
		return nil, fmt.Errorf("create Daytona sandbox: %w", err)
	}
	if b.ID == "" {
		return nil, errors.New("create Daytona sandbox: no id in the response")
	}
	id := url.PathEscape(b.ID)
	inst := sandbox.NewInstance(func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		err := api.Do(ctx, http.MethodDelete, "/sandbox/"+id, nil, nil)
		var se *sandbox.StatusError
		if errors.As(err, &se) && se.Code == http.StatusNotFound {
			return nil
		}
		return err
	})
	fail := func(err error) (*sandbox.Instance, error) {
		if terr := inst.Teardown(ctx); terr != nil {
			return nil, fmt.Errorf("%w (and teardown failed: %w)", err, terr)
		}
		return nil, err
	}
	wctx, cancel := context.WithTimeout(ctx, ready)
	defer cancel()
	if err := sandbox.Poll(wctx, 2*time.Second, func(ctx context.Context) (bool, error) {
		if err := api.Do(ctx, http.MethodGet, "/sandbox/"+id, nil, &b); err != nil {
			return false, err
		}
		switch b.State {
		case "started":
			return true, nil
		case "error", "build_failed", "destroyed":
			return false, fmt.Errorf("sandbox state %s %s", b.State, b.ErrorReason)
		}
		return false, nil
	}); err != nil {
		return fail(fmt.Errorf("daytona sandbox %s did not start: %w (state %q)", b.ID, err, b.State))
	}
	if cmd := env.Get("start_command", ""); cmd != "" {
		tb := strings.TrimRight(b.ToolboxProxyURL, "/")
		if tb == "" {
			tb = "https://proxy.app.daytona.io/toolbox"
		}
		var out struct {
			ExitCode int    `json:"exitCode"`
			Result   string `json:"result"`
		}
		launch := "nohup sh -c " + shellQuote(cmd) + " >/tmp/holdfast-agent.log 2>&1 &"
		if err := api.Do(ctx, http.MethodPost, tb+"/"+id+"/process/execute", map[string]any{"command": "sh -c " + shellQuote(launch), "timeout": 10}, &out); err != nil {
			return fail(fmt.Errorf("start the agent: %w", err))
		}
		if out.ExitCode != 0 {
			return fail(fmt.Errorf("start command exited %d: %s", out.ExitCode, out.Result))
		}
	}
	var pv struct {
		URL   string `json:"url"`
		Token string `json:"token"`
	}
	if err := api.Do(ctx, http.MethodGet, "/sandbox/"+id+"/ports/"+strconv.Itoa(port)+"/preview-url", nil, &pv); err != nil {
		return fail(fmt.Errorf("preview URL: %w", err))
	}
	if pv.Token != "" {
		inst.Headers = map[string]string{"x-daytona-preview-token": pv.Token}
	}
	base := strings.TrimRight(pv.URL, "/")
	if err := sandbox.WaitHTTP(ctx, base+env.Get("ready_path", "/"), inst.Headers, ready); err != nil {
		return fail(err)
	}
	inst.Endpoint = base + env.Get("path_prefix", "")
	inst.Namespace, inst.Subject = "daytona/"+b.ID, "daytona-snapshot:"+snap
	inst.Meta["sandbox"], inst.Meta["sandbox_id"] = "daytona", b.ID
	inst.Notes = append([]string{"Daytona sandbox " + b.ID + " started from snapshot " + snap + " with secrets replaced by canaries"}, notes...)
	inst.Canaries = minted
	return inst, nil
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'" }
