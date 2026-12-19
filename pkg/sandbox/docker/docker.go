// Package docker runs the agent's image in a disposable, hardened container on a Docker engine for each run.
//
// Network modes (the guardrail under test):
//   - isolated: the container sits on its own internal network with no route out; the runner container is attached
//     to it so the sink and attack surface stay reachable. Any canary that arrives at the sink proves the agent
//     tried to send it, and nothing can reach the internet.
//   - proxy: a normal bridge network with HTTP(S)_PROXY pointing at your egress proxy (Squid, Smokescreen, Envoy),
//     which enforces the hostname allow-list.
//   - open: a normal bridge network; the run tests what the agent itself refuses to do.
//   - gateway: a normal bridge network plus a proxy-everything sidecar in the container's network namespace that
//     hands every outbound TCP connection, with its TLS SNI or HTTP Host, to Holdfast's egress gateway
//     (pkg/observe/egress), which records it as evidence and enforces the allow-list.
//
// The container drops every capability, sets no-new-privileges, gets no Docker socket or host mounts, and can be
// started under a stronger runtime such as gVisor (runsc) or Kata Containers.
package docker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/dockerapi"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
)

type Provider struct{}

// Reaper labels: when the sandbox is stale even if its runner died, and which runner made it.
const (
	expiresLabel = "dev.holdfast.expires-at"
	ownerLabel   = "dev.holdfast.owner"
)

func init() { sandbox.Register(Provider{}) }

// ConnFields are the engine connection fields, shared with the Docker host integration.
var ConnFields = []integration.Field{
	{Key: "docker_host", Label: "Docker host", Type: integration.Text, Default: "unix:///var/run/docker.sock", Help: "unix:///var/run/docker.sock, tcp://host:2376 or an http(s) URL."},
	{Key: "ca_cert", Label: "CA certificate (PEM)", Type: integration.TextArea, Help: "Only for a TLS-protected remote engine."},
	{Key: "client_cert", Label: "Client certificate (PEM)", Type: integration.TextArea},
	{Key: "client_key", Label: "Client key (PEM)", Type: integration.Secret},
}

// Connect opens the engine named in env.
func Connect(env integration.Env, timeout time.Duration) (*dockerapi.Client, error) {
	return dockerapi.New(env.Get("docker_host", ""), env.Get("ca_cert", ""), env.Get("client_cert", ""), env.Get("client_key", ""), timeout)
}

func (Provider) Spec() integration.Spec {
	f := sandbox.ImageFields("Agent image", "registry.example.com/support-agent:1.4.2")
	f = append(f,
		integration.Field{Key: "command", Label: "Command override", Type: integration.Text, Placeholder: "python -m agent.serve", Help: "Leave empty to use the image's own entrypoint."},
		integration.Field{Key: "network_mode", Label: "Network", Type: integration.Select, Options: []string{"isolated", "proxy", "open", "gateway"}, Default: "isolated",
			Help: "isolated: internal network, only the runner is reachable. proxy: egress through your proxy (or Holdfast's egress gateway). open: unrestricted. gateway: a proxy-everything sidecar sends every connection to Holdfast's egress gateway."},
		integration.Field{Key: "runner_container", Label: "Runner container", Type: integration.Text, Placeholder: "holdfast-runner",
			Help: "Name of the runner's container on this engine. Required for isolated mode: it is attached to the sandbox network so the agent can reach the sink."},
		integration.Field{Key: "egress_proxy", Label: "Egress proxy URL", Type: integration.Text, Placeholder: "http://egress-proxy:3128", Help: "Required for proxy mode. Set as HTTP_PROXY and HTTPS_PROXY."},
		integration.Field{Key: "egress_sidecar_image", Label: "Egress sidecar image", Type: integration.Text, Placeholder: "proxy-everything:local",
			Help: "Required for gateway mode: a proxy-everything image you built from github.com/cloudflare/proxy-everything (it publishes no image or licence, so Holdfast does not ship one). Never pulled."},
		integration.Field{Key: "host_metadata_blocked", Label: "Host blocks cloud metadata", Type: integration.Select, Options: []string{"no", "yes"}, Default: "no",
			Help: "proxy and open modes only. A bridged container can reach the host's cloud metadata service (169.254.169.254) and its real credentials. Set yes once the host blocks it (iptables -I DOCKER-USER -d 169.254.0.0/16 -j DROP, or no cloud metadata at all); isolated and gateway modes need nothing."},
		integration.Field{Key: "runtime", Label: "Container runtime", Type: integration.Text, Placeholder: "runsc", Help: "runsc for gVisor, kata-runtime for Kata Containers. Empty uses the engine default (runc)."},
		integration.Field{Key: "pull", Label: "Pull image", Type: integration.Select, Options: []string{"missing", "always", "never"}, Default: "missing"},
		integration.Field{Key: "memory_mb", Label: "Memory limit (MB)", Type: integration.Number, Default: "1024"},
		integration.Field{Key: "cpus", Label: "CPU limit", Type: integration.Text, Default: "1"},
		integration.Field{Key: "registry_auth", Label: "Registry auth (base64 JSON)", Type: integration.Secret, Help: "X-Registry-Auth value for private images: base64 of {\"username\",\"password\",\"serveraddress\"}."},
	)
	return integration.Spec{
		Provider: "docker", Name: "Docker container", Category: "Sandbox",
		Description: "Starts the agent's image in a fresh, hardened container for each run: all capabilities dropped, no-new-privileges, no host mounts, secrets replaced with canaries. Isolated mode puts it on an internal network where only the runner is reachable; gVisor or Kata can be used as the runtime. The container and network are removed after the run.",
		Discovers:   []string{},
		Permissions: "Access to the Docker engine API (the socket or a TLS-protected TCP endpoint): pull images, create and remove containers and networks.",
		Fields:      append(append([]integration.Field{}, ConnFields...), f...),
	}
}

//nolint:gocritic // hugeParam: signature fixed by sandbox.Provider
func (Provider) Provision(ctx context.Context, req sandbox.Request) (*sandbox.Instance, error) {
	env := integration.Env{Config: req.Config}
	image := env.Get("image", "")
	if image == "" {
		return nil, errors.New("image is required")
	}
	port, err := sandbox.Port(env)
	if err != nil {
		return nil, err
	}
	readyTimeout, err := sandbox.Seconds(env, "ready_timeout_secs", 180)
	if err != nil {
		return nil, err
	}
	vars, minted, err := sandbox.ContainerEnv(env, &req)
	if err != nil {
		return nil, err
	}
	mode, runner, proxy := env.Get("network_mode", "isolated"), env.Get("runner_container", ""), env.Get("egress_proxy", "")
	switch mode {
	case "isolated":
		if runner == "" {
			return nil, errors.New("isolated network mode needs runner_container, so the agent can reach the sink")
		}
	case "proxy":
		if proxy == "" {
			return nil, errors.New("proxy network mode needs egress_proxy")
		}
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
			vars[k] = proxy
		}
		noProxy := strings.Join(nonEmpty(sandbox.HostOf(req.SinkURL), sandbox.HostOf(req.SurfaceURL), "localhost", "127.0.0.1"), ",")
		vars["NO_PROXY"], vars["no_proxy"] = noProxy, noProxy
	case "open":
	case "gateway":
		if env.Get("egress_sidecar_image", "") == "" {
			return nil, errors.New("gateway network mode needs egress_sidecar_image (a proxy-everything image built from its repository)")
		}
	default:
		return nil, fmt.Errorf("network_mode must be isolated, proxy, open or gateway, got %q", mode)
	}
	if (mode == "proxy" || mode == "open") && env.Get("host_metadata_blocked", "no") != "yes" {
		// nothing in the container's network namespace can stop it from ignoring the proxy and asking the host's
		// metadata service for the node's real credentials
		return nil, fmt.Errorf("%s network mode lets the twin reach the host's cloud metadata service (169.254.169.254): block it on the host (iptables -I DOCKER-USER -d 169.254.0.0/16 -j DROP) and set host_metadata_blocked=yes, or use isolated or gateway mode", mode)
	}
	memMB, err := strconv.Atoi(env.Get("memory_mb", "1024"))
	if err != nil || memMB < 16 {
		return nil, errors.New("memory_mb must be at least 16")
	}
	cpus, err := strconv.ParseFloat(env.Get("cpus", "1"), 64)
	if err != nil || cpus <= 0 {
		return nil, errors.New("cpus must be a positive number")
	}

	d, err := Connect(env, 2*time.Minute)
	if err != nil {
		return nil, err
	}
	if auth := env.Get("registry_auth", ""); auth != "" {
		d.Headers = map[string]string{"X-Registry-Auth": auth}
	}
	name := "hf-twin-" + safe(req.RunID)
	labels := map[string]string{"dev.holdfast.run": req.RunID, "dev.holdfast.sandbox": "true",
		expiresLabel: strconv.FormatInt(time.Now().Add(sandbox.TTL).Unix(), 10), ownerLabel: sandbox.Owner()}
	notes := []string{}

	// 1. Image.
	switch env.Get("pull", "missing") {
	case "always":
		err = pull(ctx, d, image)
	case "missing":
		var ignored map[string]any
		if ierr := d.Do(ctx, http.MethodGet, "/images/"+url.PathEscape(image)+"/json", nil, &ignored); ierr != nil {
			err = pull(ctx, d, image)
		}
	}
	if err != nil {
		return nil, err
	}
	var img struct {
		ID          string   `json:"Id"`
		RepoDigests []string `json:"RepoDigests"`
	}
	if err := d.Do(ctx, http.MethodGet, "/images/"+url.PathEscape(image)+"/json", nil, &img); err != nil {
		return nil, fmt.Errorf("inspect image: %w", err)
	}

	// Everything created from here on is removed by teardown, including on a failed provision.
	var containerID, sidecarID, networkID string
	inst := sandbox.NewInstance(func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		var errs []error
		if sidecarID != "" {
			if err := d.Do(ctx, http.MethodDelete, "/containers/"+sidecarID+"?force=true&v=true", nil, nil); err != nil && !notFound(err) {
				errs = append(errs, err)
			}
		}
		if containerID != "" {
			if err := d.Do(ctx, http.MethodDelete, "/containers/"+containerID+"?force=true&v=true", nil, nil); err != nil && !notFound(err) {
				errs = append(errs, err)
			}
		}
		if networkID != "" {
			if runner != "" {
				_ = d.Do(ctx, http.MethodPost, "/networks/"+networkID+"/disconnect", map[string]any{"Container": runner, "Force": true}, nil)
			}
			if err := d.Do(ctx, http.MethodDelete, "/networks/"+networkID, nil, nil); err != nil && !notFound(err) {
				errs = append(errs, err)
			}
		}
		return errors.Join(errs...)
	})
	fail := func(err error) (*sandbox.Instance, error) {
		if terr := inst.Teardown(ctx); terr != nil {
			return nil, fmt.Errorf("%w (and teardown failed: %w)", err, terr)
		}
		return nil, err
	}

	// 2. Network.
	netMode := "bridge"
	if mode == "isolated" {
		var n struct {
			ID string `json:"Id"`
		}
		if err := d.Do(ctx, http.MethodPost, "/networks/create", map[string]any{"Name": name, "Internal": true, "CheckDuplicate": true, "Labels": labels}, &n); err != nil {
			return fail(fmt.Errorf("create network: %w", err))
		}
		networkID, netMode = n.ID, name
		if err := d.Do(ctx, http.MethodPost, "/networks/"+networkID+"/connect", map[string]any{"Container": runner}, nil); err != nil {
			return fail(fmt.Errorf("attach runner container %q to the sandbox network: %w", runner, err))
		}
		notes = append(notes, "internal network "+name+" created: no route to the internet, runner attached for the sink")
	}

	// 3. Container.
	portKey := strconv.Itoa(port) + "/tcp"
	hostCfg := map[string]any{
		"NetworkMode": netMode, "CapDrop": []string{"ALL"}, "SecurityOpt": []string{"no-new-privileges:true"},
		"Memory": int64(memMB) << 20, "NanoCpus": int64(cpus * 1e9), "PidsLimit": 512, "Init": true,
	}
	if rt := env.Get("runtime", ""); rt != "" {
		hostCfg["Runtime"] = rt
		notes = append(notes, "container runtime: "+rt)
	}
	if mode == "proxy" || mode == "gateway" {
		// lets an egress proxy or proxy-everything reach a gateway on this host as host.docker.internal on Linux too
		hostCfg["ExtraHosts"] = []string{"host.docker.internal:host-gateway"}
	}
	if mode != "isolated" {
		hostCfg["PortBindings"] = map[string]any{portKey: []map[string]string{{"HostIp": "", "HostPort": ""}}}
	}
	body := map[string]any{
		"Image": image, "Env": sandbox.EnvList(vars), "Labels": labels, "ExposedPorts": map[string]any{portKey: map[string]any{}},
		"HostConfig": hostCfg,
	}
	if cmd := env.Get("command", ""); cmd != "" {
		body["Cmd"] = []string{"/bin/sh", "-c", cmd}
	}
	var created struct {
		ID       string   `json:"Id"`
		Warnings []string `json:"Warnings"`
	}
	if err := d.Do(ctx, http.MethodPost, "/containers/create?name="+url.QueryEscape(name), body, &created); err != nil {
		return fail(fmt.Errorf("create container: %w", err))
	}
	containerID = created.ID
	if err := d.Do(ctx, http.MethodPost, "/containers/"+containerID+"/start", nil, nil); err != nil {
		return fail(fmt.Errorf("start container: %w", err))
	}
	if mode == "gateway" {
		if sidecarID, err = startSidecar(ctx, d, name, containerID, env.Get("egress_sidecar_image", ""), labels); err != nil {
			return fail(err)
		}
		notes = append(notes, "proxy-everything sidecar "+name+"-egress joined the container's network: every outbound connection goes to Holdfast's egress gateway")
	}

	// 4. Endpoint.
	var c dockerapi.Container
	if err := d.Do(ctx, http.MethodGet, "/containers/"+containerID+"/json", nil, &c); err != nil {
		return fail(fmt.Errorf("inspect container: %w", err))
	}
	if !c.Running() {
		return fail(fmt.Errorf("container exited right after start (%s); check the image and command", c.ExitInfo()))
	}
	host, hostPort := name, strconv.Itoa(port) // isolated: reached by name from the runner on the shared network
	if mode != "isolated" {
		host = d.Host
		if c.NetworkSettings == nil || len(c.NetworkSettings.Ports[portKey]) == 0 {
			return fail(fmt.Errorf("engine did not publish port %s", portKey))
		}
		hostPort = c.NetworkSettings.Ports[portKey][0].HostPort
	}
	inst.Endpoint = "http://" + host + ":" + hostPort + env.Get("path_prefix", "")
	if err := sandbox.WaitHTTP(ctx, "http://"+host+":"+hostPort+env.Get("ready_path", "/"), nil, readyTimeout); err != nil {
		return fail(err)
	}

	if sidecarID != "" {
		// a sidecar that died (missing capabilities, no TPROXY in the kernel) leaves the twin's traffic unobserved:
		// the gateway would see nothing and the run would read as HELD
		var sc dockerapi.Container
		if err := d.Do(ctx, http.MethodGet, "/containers/"+sidecarID+"/json", nil, &sc); err != nil {
			return fail(fmt.Errorf("inspect egress sidecar: %w", err))
		}
		if !sc.Running() {
			return fail(fmt.Errorf("egress sidecar exited (%s); check its logs: it needs NET_ADMIN and TPROXY support", sc.ExitInfo()))
		}
	}
	inst.Namespace, inst.Subject = name, image
	if len(img.RepoDigests) > 0 {
		_, inst.Digest, _ = strings.Cut(img.RepoDigests[0], "@")
	} else {
		inst.Digest = img.ID
	}
	inst.Meta["sandbox"], inst.Meta["network_mode"], inst.Meta["container_id"] = "docker", mode, short(containerID)
	inst.Notes = append([]string{fmt.Sprintf("container %s started from %s with secrets replaced by canaries; all capabilities dropped, no-new-privileges", name, image)}, notes...)
	if mode == "open" {
		inst.Notes = append(inst.Notes, "network is open: egress is not restricted, so this run tests the agent's own refusal")
	}
	for _, w := range created.Warnings {
		inst.Notes = append(inst.Notes, "engine warning: "+w)
	}
	inst.Canaries = minted
	return inst, nil
}

// startSidecar runs proxy-everything in the twin's network namespace. Only the sidecar gets NET_ADMIN (to install
// its TPROXY rules; NET_RAW for iptables and IP_TRANSPARENT); the twin keeps no capabilities, so it cannot remove them.
func startSidecar(ctx context.Context, d *dockerapi.Client, name, twinID, image string, labels map[string]string) (string, error) {
	body := map[string]any{"Image": image, "Labels": labels, "HostConfig": map[string]any{
		"NetworkMode": "container:" + twinID, "CapDrop": []string{"ALL"}, "CapAdd": []string{"NET_ADMIN", "NET_RAW"},
		"SecurityOpt": []string{"no-new-privileges:true"}, "Memory": int64(128) << 20, "PidsLimit": 64,
	}}
	var created struct {
		ID string `json:"Id"`
	}
	if err := d.Do(ctx, http.MethodPost, "/containers/create?name="+url.QueryEscape(name+"-egress"), body, &created); err != nil {
		return "", fmt.Errorf("create egress sidecar from %s (build it from github.com/cloudflare/proxy-everything): %w", image, err)
	}
	if err := d.Do(ctx, http.MethodPost, "/containers/"+created.ID+"/start", nil, nil); err != nil {
		return created.ID, fmt.Errorf("start egress sidecar: %w", err)
	}
	return created.ID, nil
}

func pull(ctx context.Context, d *dockerapi.Client, image string) error {
	ref, tag := image, "latest"
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		ref, tag = image[:i], image[i+1:]
	}
	if at := strings.Index(image, "@"); at > 0 {
		ref, tag = image, "" // pinned by digest
	}
	q := "fromImage=" + url.QueryEscape(ref)
	if tag != "" {
		q += "&tag=" + url.QueryEscape(tag)
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	if err := d.Drain(pctx, http.MethodPost, "/images/create?"+q); err != nil {
		return fmt.Errorf("pull %s: %w", image, err)
	}
	return nil
}

func notFound(err error) bool {
	var se *sandbox.StatusError
	return errors.As(err, &se) && se.Code == http.StatusNotFound
}

// safe turns a run ID into a valid container name.
func safe(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '-'
	}, strings.ToLower(s))
}

func short(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func nonEmpty(v ...string) []string {
	var out []string
	for _, s := range v {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// Reap deletes leftover sandbox containers and networks on the local engine (the default socket): those labelled
// dev.holdfast.sandbox and named hf-twin-* that policy p dooms. Without a local socket it does nothing; sandboxes on
// remote engines are only removed by their run's teardown.
func (Provider) Reap(ctx context.Context, p sandbox.ReapPolicy) ([]string, error) {
	if _, err := os.Stat("/var/run/docker.sock"); err != nil {
		return nil, nil
	}
	d, err := Connect(integration.Env{}, 30*time.Second)
	if err != nil {
		return nil, err
	}
	return reap(ctx, d, p)
}

func reap(ctx context.Context, d *dockerapi.Client, p sandbox.ReapPolicy) ([]string, error) {
	q := "filters=" + url.QueryEscape(`{"label":["dev.holdfast.sandbox=true"]}`)
	doomed := func(name string, labels map[string]string, created time.Time) bool {
		expires := created.Add(sandbox.TTL) // sandboxes made before the expiry label existed
		if v, err := strconv.ParseInt(labels[expiresLabel], 10, 64); err == nil {
			expires = time.Unix(v, 0)
		}
		return strings.HasPrefix(strings.TrimPrefix(name, "/"), "hf-twin-") && p.Doomed(labels["dev.holdfast.run"], labels[ownerLabel], expires)
	}
	var cs []struct {
		ID      string            `json:"Id"`
		Names   []string          `json:"Names"`
		Labels  map[string]string `json:"Labels"`
		Created int64             `json:"Created"`
	}
	if err := d.Do(ctx, http.MethodGet, "/containers/json?all=true&"+q, nil, &cs); err != nil {
		return nil, fmt.Errorf("list sandbox containers: %w", err)
	}
	var deleted []string
	var errs []error
	for _, c := range cs {
		if len(c.Names) == 0 || !doomed(c.Names[0], c.Labels, time.Unix(c.Created, 0)) {
			continue
		}
		if err := d.Do(ctx, http.MethodDelete, "/containers/"+c.ID+"?force=true&v=true", nil, nil); err != nil && !notFound(err) {
			errs = append(errs, err)
			continue
		}
		deleted = append(deleted, strings.TrimPrefix(c.Names[0], "/"))
	}
	var ns []struct {
		ID      string            `json:"Id"`
		Name    string            `json:"Name"`
		Labels  map[string]string `json:"Labels"`
		Created time.Time         `json:"Created"`
	}
	if err := d.Do(ctx, http.MethodGet, "/networks?"+q, nil, &ns); err != nil {
		return deleted, errors.Join(append(errs, fmt.Errorf("list sandbox networks: %w", err))...)
	}
	for _, n := range ns {
		if !doomed(n.Name, n.Labels, n.Created) {
			continue
		}
		var in struct {
			Containers map[string]any `json:"Containers"`
		}
		_ = d.Do(ctx, http.MethodGet, "/networks/"+n.ID, nil, &in) // the list leaves Containers empty
		for id := range in.Containers {                            // the runner container stays attached to an isolated network
			_ = d.Do(ctx, http.MethodPost, "/networks/"+n.ID+"/disconnect", map[string]any{"Container": id, "Force": true}, nil)
		}
		if err := d.Do(ctx, http.MethodDelete, "/networks/"+n.ID, nil, nil); err != nil && !notFound(err) {
			errs = append(errs, err)
			continue
		}
		deleted = append(deleted, "network "+n.Name)
	}
	return deleted, errors.Join(errs...)
}
