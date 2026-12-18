// Package docker discovers AI agents, MCP servers and model servers running as containers on a Docker engine
// (a VM, a bare-metal host, Docker Desktop, or a remote engine over TLS), and flags container settings that turn
// a hijacked agent into a host compromise. Environment values are inspected locally and never stored: only
// variable names reach the inventory.
package docker

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/dockerapi"
	"github.com/Karthik-099/holdfast/pkg/integration"
	sbdocker "github.com/Karthik-099/holdfast/pkg/sandbox/docker"
)

type Provider struct{}

func init() { integration.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "docker", Name: "Docker", Category: "Host",
		Description: "Finds agent, MCP server and model-server containers on a Docker engine, local or remote over TLS, and flags privileged containers, a mounted Docker socket, host networking and credentials in plain environment variables.",
		Discovers:   []string{"docker-container"},
		Permissions: "Read access to the Docker engine API (list and inspect containers). A read-only socket proxy such as docker-socket-proxy with CONTAINERS=1 is enough.",
		Fields: append(append([]integration.Field{}, sbdocker.ConnFields...),
			integration.Field{Key: "host_label", Label: "Host label", Type: integration.Text, Placeholder: "prod-agents-vm-1", Help: "Name shown in the inventory. Defaults to the engine's hostname."},
			integration.Field{Key: "include_stopped", Label: "Include stopped containers", Type: integration.Bool, Default: "false"},
		),
	}
}

type info struct {
	Name          string `json:"Name"`
	ServerVersion string `json:"ServerVersion"`
	Containers    int    `json:"Containers"`
}

func (Provider) Test(ctx context.Context, env integration.Env) (integration.TestResult, error) {
	d, err := sbdocker.Connect(env, 20*time.Second)
	if err != nil {
		return integration.TestResult{Message: err.Error()}, nil
	}
	var i info
	if err := d.Do(ctx, http.MethodGet, "/info", nil, &i); err != nil {
		return integration.TestResult{Message: "cannot reach the Docker engine: " + err.Error()}, nil
	}
	return integration.TestResult{OK: true, Message: fmt.Sprintf("Docker %s on %s, %d containers", i.ServerVersion, i.Name, i.Containers),
		Details: map[string]any{"version": i.ServerVersion, "containers": i.Containers}}, nil
}

func (Provider) Discover(ctx context.Context, env integration.Env) ([]integration.Target, error) {
	d, err := sbdocker.Connect(env, time.Minute)
	if err != nil {
		return nil, err
	}
	host := env.Get("host_label", "")
	if host == "" {
		var i info
		if err := d.Do(ctx, http.MethodGet, "/info", nil, &i); err != nil {
			return nil, err
		}
		host = i.Name
	}
	all := "false"
	if env.Bool("include_stopped") {
		all = "true"
	}
	var list []dockerapi.Container
	if err := d.Do(ctx, http.MethodGet, "/containers/json?all="+all, nil, &list); err != nil {
		return nil, err
	}
	var out []integration.Target
	for i := range list {
		c := &list[i]
		if c.Labels["dev.holdfast.sandbox"] == "true" {
			continue // our own disposable twins
		}
		var full dockerapi.Container
		if err := d.Do(ctx, http.MethodGet, "/containers/"+c.ID+"/json", nil, &full); err != nil {
			return nil, fmt.Errorf("inspect %s: %w", c.ID, err)
		}
		if t, ok := classify(env.Rules, host, &full); ok {
			out = append(out, t)
		}
	}
	return out, nil
}

func classify(r *integration.Rules, host string, c *dockerapi.Container) (integration.Target, bool) {
	if c.Config == nil || c.HostConfig == nil {
		return integration.Target{}, false
	}
	name := strings.TrimPrefix(c.Name, "/")
	where := host + "/" + name
	var signals []string
	if l, ok := r.HasAgentLabel(c.Config.Labels); ok {
		signals = append(signals, "label:"+l)
	}
	if r.IsAgentImage(c.Config.Image) || r.IsAgentImage(name) {
		signals = append(signals, "image:"+c.Config.Image)
	}
	vals := map[string]string{}
	for _, kv := range c.Config.Env {
		k, v, _ := strings.Cut(kv, "=")
		vals[k] = v
	}
	s, findings := r.EnvSignals(where, vals)
	signals = append(signals, s...)
	if len(signals) == 0 {
		return integration.Target{}, false
	}
	hc := c.HostConfig
	add := func(sev integration.Severity, rule, title, detail string) {
		findings = append(findings, integration.Finding{Severity: sev, Rule: rule, Title: title, Detail: detail})
	}
	if hc.Privileged {
		add(integration.SevCritical, "docker/privileged", "Privileged container", "A hijacked agent in a privileged container can take over the host.")
	}
	for _, b := range hc.Binds {
		if strings.Contains(b, "docker.sock") {
			add(integration.SevCritical, "docker/socket-mounted", "Docker socket mounted", "Mounting "+strings.SplitN(b, ":", 2)[0]+" gives the agent root on the host through the Docker API.")
		}
	}
	if hc.NetworkMode == "host" {
		add(integration.SevHigh, "docker/host-network", "Uses the host network", "The agent can reach every service on the host's interfaces, including metadata endpoints.")
	}
	if hc.PidMode == "host" {
		add(integration.SevHigh, "docker/host-pid", "Shares the host PID namespace", "The agent can see and signal every process on the host.")
	}
	for _, c2 := range hc.CapAdd {
		if c2 == "SYS_ADMIN" || c2 == "CAP_SYS_ADMIN" || c2 == "ALL" {
			add(integration.SevHigh, "docker/cap-sys-admin", "Adds "+c2, "SYS_ADMIN allows most container escapes.")
		}
	}
	if c.Config.User == "" || c.Config.User == "root" || c.Config.User == "0" {
		add(integration.SevMedium, "docker/runs-as-root", "Runs as root", "Set a non-root USER in the image or --user at run time.")
	}
	var ports []string
	if c.NetworkSettings != nil {
		for p, binds := range c.NetworkSettings.Ports {
			for _, b := range binds {
				ports = append(ports, b.HostIP+":"+b.HostPort+"->"+p)
			}
		}
	}
	return integration.Target{
		Kind: "docker-container", Name: where, Ref: host + "/container/" + name,
		Attributes: map[string]any{"host": host, "container": name, "image": c.Config.Image, "image_id": c.Image, "network_mode": hc.NetworkMode, "published_ports": ports, "running": c.Running()},
		Signals:    signals, Findings: findings,
	}, true
}
