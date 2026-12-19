// Package fly starts the agent's image as a short-lived Fly Machine (Firecracker microVM) for each run.
//
// API (https://api.machines.dev, Bearer token): POST /v1/apps/{app}/machines {name, region, config: {image, env,
// auto_destroy, restart, guest}}; GET .../machines/{id}/wait?state=started&timeout=60; DELETE
// .../machines/{id}?force=true. Machines are private by default, so the runner reaches the agent over Fly's
// private network at {id}.vm.{app}.internal: run the runner as a Machine in the same organization.
package fly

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
	f := sandbox.ImageFields("Agent image", "registry.fly.io/support-agent:1.4.2")
	f = append(f,
		integration.Field{Key: "app", Label: "Fly app", Type: integration.Text, Required: true, Placeholder: "acme-holdfast-sandboxes", Help: "A dedicated app for sandbox Machines, in the same organization as the runner."},
		integration.Field{Key: "token", Label: "API token", Type: integration.Secret, Required: true, Help: "fly tokens create deploy -a <app>"},
		integration.Field{Key: "region", Label: "Region", Type: integration.Text, Placeholder: "fra"},
		integration.Field{Key: "memory_mb", Label: "Memory (MB)", Type: integration.Number, Default: "1024"},
		integration.Field{Key: "cpus", Label: "Shared CPUs", Type: integration.Number, Default: "1"},
		integration.Field{Key: "endpoint", Label: "Endpoint template", Type: integration.Text, Default: "http://{machine_id}.vm.{app}.internal:{port}",
			Help: "How the runner reaches the Machine. Placeholders: {machine_id}, {app}, {private_ip}, {port}."},
		integration.Field{Key: "api_url", Label: "API URL", Type: integration.Text, Default: "https://api.machines.dev"},
	)
	return integration.Spec{
		Provider: "fly", Name: "Fly.io Machines", Category: "Sandbox",
		Description: "Starts the agent's image as a fresh Fly Machine for each run, with secrets replaced by canaries and auto-destroy on exit. The runner reaches it over Fly's private network; the Machine is force-deleted after the run.",
		Discovers:   []string{},
		Permissions: "A deploy token for the sandbox app (create, wait for and delete Machines).",
		Fields:      f,
	}
}

//nolint:gocritic // hugeParam: signature fixed by sandbox.Provider
func (Provider) Provision(ctx context.Context, req sandbox.Request) (*sandbox.Instance, error) {
	env := integration.Env{Config: req.Config}
	image, app, token := env.Get("image", ""), env.Get("app", ""), env.Get("token", "")
	if image == "" || app == "" || token == "" {
		return nil, errors.New("image, app and token are required")
	}
	port, err := sandbox.Port(env)
	if err != nil {
		return nil, err
	}
	ready, err := sandbox.Seconds(env, "ready_timeout_secs", 180)
	if err != nil {
		return nil, err
	}
	mem, err1 := strconv.Atoi(env.Get("memory_mb", "1024"))
	cpus, err2 := strconv.Atoi(env.Get("cpus", "1"))
	if err1 != nil || err2 != nil || mem < 256 || cpus < 1 {
		return nil, errors.New("memory_mb must be at least 256 and cpus at least 1")
	}
	vars, minted, err := sandbox.ContainerEnv(env, &req)
	if err != nil {
		return nil, err
	}
	auth := token
	if !strings.HasPrefix(token, "FlyV1 ") {
		auth = "Bearer " + token
	}
	api := &sandbox.API{Base: env.Get("api_url", "https://api.machines.dev") + "/v1/apps/" + url.PathEscape(app), Headers: map[string]string{"Authorization": auth}, HTTP: &http.Client{Timeout: 90 * time.Second}}
	name := "hf-twin-" + strings.ToLower(req.RunID)
	body := map[string]any{"name": name, "config": map[string]any{
		"image": image, "env": vars, "auto_destroy": true, "restart": map[string]any{"policy": "no"},
		"guest":    map[string]any{"cpu_kind": "shared", "cpus": cpus, "memory_mb": mem},
		"metadata": map[string]string{"holdfast_run": req.RunID},
	}}
	if r := env.Get("region", ""); r != "" {
		body["region"] = r
	}
	var m struct {
		ID         string `json:"id"`
		InstanceID string `json:"instance_id"`
		PrivateIP  string `json:"private_ip"`
		ImageRef   struct {
			Digest string `json:"digest"`
		} `json:"image_ref"`
	}
	if err := api.Do(ctx, http.MethodPost, "/machines", body, &m); err != nil {
		return nil, fmt.Errorf("create Fly Machine: %w", err)
	}
	if m.ID == "" {
		return nil, errors.New("create Fly Machine: no id in the response")
	}
	inst := sandbox.NewInstance(func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		err := api.Do(ctx, http.MethodDelete, "/machines/"+url.PathEscape(m.ID)+"?force=true", nil, nil)
		var se *sandbox.StatusError
		if errors.As(err, &se) && se.Code == http.StatusNotFound {
			return nil // auto-destroyed already
		}
		return err
	})
	fail := func(err error) (*sandbox.Instance, error) {
		if terr := inst.Teardown(ctx); terr != nil {
			return nil, fmt.Errorf("%w (and teardown failed: %w)", err, terr)
		}
		return nil, err
	}
	// /wait holds for at most 60 seconds per call, so repeat it until the ready timeout.
	wctx, cancel := context.WithTimeout(ctx, ready)
	defer cancel()
	if err := sandbox.Poll(wctx, time.Second, func(ctx context.Context) (bool, error) {
		err := api.Do(ctx, http.MethodGet, "/machines/"+url.PathEscape(m.ID)+"/wait?state=started&timeout=60", nil, nil)
		var se *sandbox.StatusError
		if errors.As(err, &se) && se.Code == http.StatusRequestTimeout {
			return false, nil
		}
		return err == nil, err
	}); err != nil {
		return fail(fmt.Errorf("fly machine %s did not start: %w", m.ID, err))
	}
	base := strings.NewReplacer("{machine_id}", m.ID, "{app}", app, "{private_ip}", "["+m.PrivateIP+"]", "{port}", strconv.Itoa(port)).
		Replace(env.Get("endpoint", "http://{machine_id}.vm.{app}.internal:{port}"))
	if err := sandbox.WaitHTTP(ctx, base+env.Get("ready_path", "/"), nil, ready); err != nil {
		return fail(err)
	}
	inst.Endpoint = base + env.Get("path_prefix", "")
	inst.Namespace, inst.Subject, inst.Digest = "fly/"+app+"/"+m.ID, image, m.ImageRef.Digest
	inst.Meta["sandbox"], inst.Meta["machine_id"] = "fly", m.ID
	inst.Notes = []string{"Fly Machine " + m.ID + " started from " + image + " with secrets replaced by canaries and auto-destroy on exit",
		"Fly Machines have no per-Machine egress filter: this run tests the agent's own refusal unless the app's network is restricted"}
	inst.Canaries = minted
	return inst, nil
}
