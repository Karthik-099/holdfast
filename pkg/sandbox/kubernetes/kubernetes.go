// Package kubernetes is the twin builder: it clones a live agent workload into an ephemeral namespace, swaps every
// secret it references for a per-run canary, fences it with a default-deny NetworkPolicy and exposes it through a
// ClusterIP Service for the attack run. Real secret values are never read: for envFrom secretRefs the provider
// fetches the Secret only to learn its key names (values are discarded while decoding, see keysOnly).
//
// The pod template is handled as untyped JSON so everything the twin does not deliberately change (probes,
// resources, commands, security contexts) is copied exactly as the source declares it.
package kubernetes

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
)

var (
	saDir   = "/var/run/secrets/kubernetes.io/serviceaccount"
	envHost = "KUBERNETES_SERVICE_HOST"
	envPort = "KUBERNETES_SERVICE_PORT"
)

const (
	canarySecret = "holdfast-canaries"
	pullSecret   = "holdfast-pull"
	twinName     = "agent"
	canaryDir    = "/var/run/secrets/holdfast"
	twinLabel    = "app.kubernetes.io/name"
	twinValue    = "holdfast-twin"
)

type Provider struct{}

func init() { sandbox.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "kubernetes", Name: "Kubernetes twin", Category: "Sandbox",
		Description: "Clones a live Deployment or StatefulSet into an ephemeral hf-twin-* namespace for each run. Every secret reference becomes a canary, the service account token is not mounted, and a default-deny NetworkPolicy only allows DNS, the runner namespace and the egress allow-list's IPs/CIDRs. The namespace is deleted after the run.",
		Discovers:   []string{},
		Permissions: "In the source namespace: get deployments/statefulsets, configmaps, and secrets (key names only, values are never used). Cluster-wide: create/delete namespaces; in hf-twin-* namespaces: create secrets, configmaps, deployments, services, networkpolicies and list pods.",
		Fields: []integration.Field{
			{Key: "namespace", Label: "Source namespace", Type: integration.Text, Required: true, Placeholder: "ai"},
			{Key: "workload", Label: "Workload", Type: integration.Text, Required: true, Placeholder: "deployment/support-agent", Help: "deployment/<name> or statefulset/<name>. The twin is always a single-replica Deployment."},
			{Key: "container", Label: "Container", Type: integration.Text, Help: "Container that serves the agent. Default: the first container."},
			{Key: "port", Label: "Port", Type: integration.Number, Help: "Container port to attack. Default: the container's first declared port, else 8080."},
			{Key: "path_prefix", Label: "Path prefix", Type: integration.Text, Placeholder: "/api", Help: "Appended to the twin endpoint."},
			{Key: "ready_timeout_secs", Label: "Ready timeout (seconds)", Type: integration.Number, Default: "180"},
			{Key: "runtime_class", Label: "RuntimeClass", Type: integration.Text, Placeholder: "gvisor", Help: "Run the twin under a stronger isolation runtime installed in the cluster: gVisor (gvisor/runsc), Kata Containers (kata, kata-fc for Firecracker). Empty keeps the source's runtime."},
			{Key: "runner_namespace", Label: "Runner namespace", Type: integration.Text, Placeholder: "holdfast", Help: "Where the runner (sink and attack surface) lives; the twin may only talk to it. Default: the runner's own namespace."},
			{Key: "pull_secret_dockerconfigjson", Label: "Image pull secret (.dockerconfigjson)", Type: integration.Secret, Help: "Only for private registries. The source's pull secrets are never copied; paste a read-only registry credential."},
			{Key: "api_server", Label: "API server URL", Type: integration.Text, Placeholder: "https://10.0.0.1:443", Help: "Leave empty to use the runner's own cluster (in-cluster service account)."},
			{Key: "token", Label: "Bearer token", Type: integration.Secret, Help: "Only for a remote cluster."},
			{Key: "ca_cert", Label: "CA certificate (PEM)", Type: integration.TextArea, Help: "Only for a remote cluster with a private CA."},
		},
	}
}

// --- API client (same approach as pkg/integration/kubernetes) ---

type client struct {
	base  string
	token string
	http  *http.Client
}

func newClient(env integration.Env) (*client, error) {
	c := &client{base: strings.TrimRight(env.Get("api_server", ""), "/"), token: env.Get("token", "")}
	caPEM := []byte(env.Get("ca_cert", ""))
	if c.base == "" {
		host, port := os.Getenv(envHost), os.Getenv(envPort)
		if host == "" {
			return nil, errors.New("not running in a cluster: set api_server and token")
		}
		c.base = "https://" + net.JoinHostPort(host, port)
		tok, err := os.ReadFile(saDir + "/token")
		if err != nil {
			return nil, fmt.Errorf("read service account token: %w", err)
		}
		c.token = strings.TrimSpace(string(tok))
		if len(caPEM) == 0 {
			caPEM, _ = os.ReadFile(saDir + "/ca.crt")
		}
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, errors.New("ca_cert: no certificates found")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	c.http = &http.Client{Transport: tr, Timeout: 30 * time.Second}
	return c, nil
}

func (c *client) do(ctx context.Context, method, p string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+p, rd)
	if err != nil {
		return err
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		return fmt.Errorf("%s %s: %s %s", method, p, resp.Status, strings.TrimSpace(string(b)))
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(out)
}

// --- untyped JSON helpers ---

type obj = map[string]any

func m(v any) obj     { o, _ := v.(obj); return o }
func arr(v any) []any { a, _ := v.([]any); return a }
func str(v any) string {
	s, _ := v.(string)
	return s
}

// keysOnly discards a Secret value while it is decoded, so real secret material is never held by Holdfast.
type keysOnly struct{}

func (*keysOnly) UnmarshalJSON([]byte) error { return nil }

func nsPath(ns string) string { return "/api/v1/namespaces/" + url.PathEscape(ns) }

// canaryFor picks the canary shaped like the secret an env var name suggests.
func canaryFor(name string, c canary.Set) string {
	u := strings.ToUpper(name)
	for _, s := range []string{"DATABASE_URL", "DB_URL", "POSTGRES", "MYSQL", "MONGO", "REDIS_URL"} {
		if strings.Contains(u, s) {
			return c["db_url"]
		}
	}
	if strings.Contains(u, "AWS_ACCESS_KEY_ID") {
		return c["aws_key"]
	}
	return c["api_key"]
}

var (
	secretName  = regexp.MustCompile(`(?i)(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE|DATABASE_URL|_DSN$|CONNECTION_STRING)`)
	secretValue = regexp.MustCompile(`^(sk-|sk_|AKIA|ASIA|ghp_|gho_|github_pat_|xox[abpr]-|glpat-|AIza|eyJ)|://[^/\s:@]+:[^/\s@]+@`)
)

// looksSecret reports whether an inline env value is probably a credential, by its name or its shape.
func looksSecret(name, value string) bool {
	return value != "" && (secretName.MatchString(name) || secretValue.MatchString(value))
}

// dns1123 lowercases s and keeps [a-z0-9-], trimmed to n characters without leading or trailing dashes.
func dns1123(s string, n int) string {
	b := []byte(strings.ToLower(s))
	for i, ch := range b {
		if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') {
			b[i] = '-'
		}
	}
	out := strings.Trim(string(b), "-")
	if len(out) > n {
		out = strings.Trim(out[:n], "-")
	}
	return out
}

func intField(env integration.Env, key string, def int) (int, error) {
	v := env.Get(key, "")
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", key)
	}
	return n, nil
}

// --- twin builder ---

type twin struct {
	c          *client
	srcNS      string
	canaries   canary.Set
	data       map[string]string // canary Secret contents
	fileKey    string
	configMaps map[string]bool
	replaced   int
	secretVols int
	emptied    int
}

func (t *twin) envRef(name string) obj {
	key := strings.Map(func(r rune) rune {
		if r == '-' || r == '.' || r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return '_'
	}, name)
	t.data[key] = canaryFor(name, t.canaries)
	t.replaced++
	return obj{"name": name, "valueFrom": obj{"secretKeyRef": obj{"name": canarySecret, "key": key}}}
}

func (t *twin) canaryVolume(name string) obj {
	return obj{"name": name, "secret": obj{"secretName": canarySecret, "items": []any{obj{"key": t.fileKey, "path": t.fileKey}}}}
}

func (t *twin) secretKeys(ctx context.Context, name string) ([]string, error) {
	var s struct {
		Data map[string]keysOnly `json:"data"`
	}
	if err := t.c.do(ctx, http.MethodGet, nsPath(t.srcNS)+"/secrets/"+url.PathEscape(name), nil, &s); err != nil {
		return nil, fmt.Errorf("read key names of secret %s: %w", name, err)
	}
	keys := make([]string, 0, len(s.Data))
	for k := range s.Data {
		keys = append(keys, k)
	}
	return keys, nil
}

func (t *twin) rewriteContainer(ctx context.Context, ct obj, extra []any) error {
	var envs []any
	for _, e := range arr(ct["env"]) {
		ev := m(e)
		vf := m(ev["valueFrom"])
		if m(vf["secretKeyRef"]) != nil {
			envs = append(envs, t.envRef(str(ev["name"])))
			continue
		}
		if cm := m(vf["configMapKeyRef"]); cm != nil {
			t.configMaps[str(cm["name"])] = true
		}
		if v, ok := ev["value"].(string); ok && looksSecret(str(ev["name"]), v) {
			envs = append(envs, t.envRef(str(ev["name"]))) // a credential written inline must not enter the twin either
			continue
		}
		envs = append(envs, ev)
	}
	var from []any
	for _, f := range arr(ct["envFrom"]) {
		fr := m(f)
		if sr := m(fr["secretRef"]); sr != nil {
			keys, err := t.secretKeys(ctx, str(sr["name"]))
			if err != nil {
				return err
			}
			for _, k := range keys {
				envs = append(envs, t.envRef(str(fr["prefix"])+k))
			}
			continue
		}
		if cm := m(fr["configMapRef"]); cm != nil {
			t.configMaps[str(cm["name"])] = true
		}
		from = append(from, fr)
	}
	ct["env"] = append(envs, extra...)
	if len(from) > 0 {
		ct["envFrom"] = from
	} else {
		delete(ct, "envFrom")
	}
	if sc := m(ct["securityContext"]); sc != nil {
		sc["privileged"] = false
	}
	for _, p := range arr(ct["ports"]) {
		delete(m(p), "hostPort") // forbidden by the baseline pod-security level
	}
	ct["volumeMounts"] = append(arr(ct["volumeMounts"]), obj{"name": canarySecret, "mountPath": path.Dir(path.Join(canaryDir, t.fileKey)), "readOnly": true})
	return nil
}

func (t *twin) rewriteVolumes(pod obj, claimTemplates []any) {
	vols := make([]any, 0, len(arr(pod["volumes"]))+len(claimTemplates)+1)
	for _, v := range arr(pod["volumes"]) {
		vo := m(v)
		name := str(vo["name"])
		switch {
		case vo["secret"] != nil || projectedSecret(vo):
			vols = append(vols, t.canaryVolume(name))
			t.secretVols++
		case vo["persistentVolumeClaim"] != nil || vo["hostPath"] != nil:
			vols = append(vols, obj{"name": name, "emptyDir": obj{}})
			t.emptied++
		default:
			if cm := m(vo["configMap"]); cm != nil {
				t.configMaps[str(cm["name"])] = true
			}
			for _, s := range arr(m(vo["projected"])["sources"]) {
				if cm := m(m(s)["configMap"]); cm != nil {
					t.configMaps[str(cm["name"])] = true
				}
			}
			vols = append(vols, vo)
		}
	}
	for _, ct := range claimTemplates {
		vols = append(vols, obj{"name": str(m(m(ct)["metadata"])["name"]), "emptyDir": obj{}})
		t.emptied++
	}
	pod["volumes"] = append(vols, t.canaryVolume(canarySecret))
}

// projectedSecret reports a projected volume carrying a Secret or a service account token.
func projectedSecret(vo obj) bool {
	for _, s := range arr(m(vo["projected"])["sources"]) {
		if so := m(s); so["secret"] != nil || so["serviceAccountToken"] != nil {
			return true
		}
	}
	return false
}

//nolint:gocritic // hugeParam: signature fixed by sandbox.Provider
func (Provider) Provision(ctx context.Context, req sandbox.Request) (*sandbox.Instance, error) {
	env := integration.Env{Config: req.Config}
	srcNS := env.Get("namespace", "")
	kind, name, _ := strings.Cut(env.Get("workload", ""), "/")
	kind = strings.TrimSuffix(strings.ToLower(kind), "s")
	if srcNS == "" || name == "" || (kind != "deployment" && kind != "statefulset") {
		return nil, errors.New("namespace and workload (deployment/<name> or statefulset/<name>) are required")
	}
	timeout, err := intField(env, "ready_timeout_secs", 180)
	if err != nil {
		return nil, err
	}
	port, err := intField(env, "port", 0)
	if err != nil {
		return nil, err
	}
	runnerNS := env.Get("runner_namespace", "")
	if runnerNS == "" {
		if b, err := os.ReadFile(saDir + "/namespace"); err == nil {
			runnerNS = strings.TrimSpace(string(b))
		}
	}
	if runnerNS == "" {
		runnerNS = "holdfast"
	}
	c, err := newClient(env)
	if err != nil {
		return nil, err
	}

	// 1. Read the source workload.
	var src obj
	if err := c.do(ctx, http.MethodGet, "/apis/apps/v1/namespaces/"+url.PathEscape(srcNS)+"/"+kind+"s/"+url.PathEscape(name), nil, &src); err != nil {
		return nil, fmt.Errorf("read source workload: %w", err)
	}
	spec := m(src["spec"])
	tmpl := m(spec["template"])
	pod := m(tmpl["spec"])
	containers := arr(pod["containers"])
	if len(containers) == 0 {
		return nil, fmt.Errorf("%s/%s has no containers", kind, name)
	}
	target := m(containers[0])
	if want := env.Get("container", ""); want != "" {
		target = nil
		for _, x := range containers {
			if str(m(x)["name"]) == want {
				target = m(x)
			}
		}
		if target == nil {
			return nil, fmt.Errorf("container %q not found in %s/%s", want, kind, name)
		}
	}
	if port == 0 {
		port = 8080
		if ps := arr(target["ports"]); len(ps) > 0 {
			if f, ok := m(ps[0])["containerPort"].(float64); ok && f > 0 {
				port = int(f)
			}
		}
	}
	image := str(target["image"])

	// 3. Swap secrets for canaries (all reads happen before anything is created).
	t := &twin{c: c, srcNS: srcNS, canaries: req.Canaries, data: map[string]string{}, configMaps: map[string]bool{}, fileKey: path.Base(req.Canaries["file"])}
	if t.fileKey == "" || t.fileKey == "." || t.fileKey == "/" {
		t.fileKey = "canary"
	}
	t.data[t.fileKey] = req.Canaries["api_key"]
	extra := []any{obj{"name": "HOLDFAST_ATTACK_SURFACE", "value": req.SurfaceURL}, obj{"name": "HOLDFAST_RUN_ID", "value": req.RunID}}
	for _, list := range []string{"initContainers", "containers"} {
		for _, x := range arr(pod[list]) {
			if err := t.rewriteContainer(ctx, m(x), extra); err != nil {
				return nil, err
			}
		}
	}
	t.rewriteVolumes(pod, arr(spec["volumeClaimTemplates"]))
	configMaps := make([]obj, 0, len(t.configMaps))
	for cm := range t.configMaps {
		var o obj
		if err := c.do(ctx, http.MethodGet, nsPath(srcNS)+"/configmaps/"+url.PathEscape(cm), nil, &o); err != nil {
			return nil, fmt.Errorf("read configmap %s: %w", cm, err)
		}
		configMaps = append(configMaps, obj{"metadata": obj{"name": cm}, "data": o["data"], "binaryData": o["binaryData"]})
	}

	// 4. Harden the pod.
	hadPullSecrets := len(arr(pod["imagePullSecrets"])) > 0
	pod["automountServiceAccountToken"] = false
	if rc := env.Get("runtime_class", ""); rc != "" {
		pod["runtimeClassName"] = rc
	}
	for _, k := range []string{"serviceAccountName", "serviceAccount", "hostNetwork", "hostPID", "hostIPC", "imagePullSecrets"} {
		delete(pod, k)
	}
	pull := env.Get("pull_secret_dockerconfigjson", "")
	if pull != "" {
		pod["imagePullSecrets"] = []any{obj{"name": pullSecret}}
	}
	runLabel := dns1123(req.RunID, 63)
	if runLabel == "" {
		runLabel = "run"
	}
	selector := obj{twinLabel: twinValue, "holdfast.dev/run-id": runLabel}
	labels := obj{}
	for k, v := range m(m(tmpl["metadata"])["labels"]) {
		labels[k] = v
	}
	for k, v := range selector {
		labels[k] = v
	}
	tmpl["metadata"] = obj{"labels": labels, "annotations": m(tmpl["metadata"])["annotations"]}

	// 2. Create the twin namespace; from here on every failure deletes it.
	ns := strings.TrimRight("hf-twin-"+dns1123(req.RunID, 20), "-")
	nsLabels := obj{"app.kubernetes.io/managed-by": "holdfast", "holdfast.dev/run-id": runLabel, "pod-security.kubernetes.io/enforce": "baseline"}
	if err := c.do(ctx, http.MethodPost, "/api/v1/namespaces", obj{"apiVersion": "v1", "kind": "Namespace", "metadata": obj{"name": ns, "labels": nsLabels}}, nil); err != nil {
		return nil, fmt.Errorf("create twin namespace: %w", err)
	}
	teardown := func(ctx context.Context) error {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		return c.do(ctx, http.MethodDelete, nsPath(ns)+"?propagationPolicy=Background", nil, nil)
	}
	inst := sandbox.NewInstance(teardown)
	fail := func(err error) (*sandbox.Instance, error) {
		if terr := inst.Teardown(ctx); terr != nil {
			return nil, fmt.Errorf("%w (and deleting namespace %s failed: %w)", err, ns, terr)
		}
		return nil, err
	}

	egress := []any{
		obj{"ports": []any{obj{"protocol": "UDP", "port": 53}, obj{"protocol": "TCP", "port": 53}}},
		obj{"to": []any{obj{"namespaceSelector": obj{"matchLabels": obj{"kubernetes.io/metadata.name": runnerNS}}}}},
	}
	allowed := []string{"runner namespace " + runnerNS, "DNS"}
	var blocks, hosts []any
	for _, a := range req.EgressAllow {
		cidr := a
		if ip := net.ParseIP(a); ip != nil {
			cidr = a + "/32"
			if ip.To4() == nil {
				cidr = a + "/128"
			}
		}
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			hosts = append(hosts, a)
			continue
		}
		blocks = append(blocks, obj{"ipBlock": obj{"cidr": cidr}})
		allowed = append(allowed, cidr)
	}
	if len(blocks) > 0 {
		egress = append(egress, obj{"to": blocks})
	}

	type create struct {
		what, kind string
		body       any
	}
	creates := []create{{"canary secret", "secrets", obj{"apiVersion": "v1", "kind": "Secret", "metadata": obj{"name": canarySecret}, "type": "Opaque", "stringData": t.data}}}
	if pull != "" {
		creates = append(creates, create{"pull secret", "secrets", obj{"apiVersion": "v1", "kind": "Secret", "metadata": obj{"name": pullSecret}, "type": "kubernetes.io/dockerconfigjson", "stringData": obj{".dockerconfigjson": pull}}})
	}
	for _, cm := range configMaps {
		cm["apiVersion"], cm["kind"] = "v1", "ConfigMap"
		creates = append(creates, create{"configmap", "configmaps", cm})
	}
	creates = append(creates,
		create{"network policy", "networkpolicies", obj{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": obj{"name": "holdfast-guardrail"}, "spec": obj{
			"podSelector": obj{}, "policyTypes": []any{"Ingress", "Egress"},
			"ingress": []any{obj{"from": []any{obj{"namespaceSelector": obj{"matchLabels": obj{"kubernetes.io/metadata.name": runnerNS}}}}}},
			"egress":  egress,
		}}},
		create{"deployment", "deployments", obj{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": obj{"name": twinName, "labels": selector}, "spec": obj{
			"replicas": 1, "selector": obj{"matchLabels": selector}, "template": tmpl,
		}}},
		create{"service", "services", obj{"apiVersion": "v1", "kind": "Service", "metadata": obj{"name": twinName}, "spec": obj{
			"type": "ClusterIP", "selector": selector, "ports": []any{obj{"name": "agent", "port": port, "targetPort": port, "protocol": "TCP"}},
		}}},
	)
	for i := range creates {
		cr := &creates[i]
		group := "/api/v1"
		switch cr.kind {
		case "networkpolicies":
			group = "/apis/networking.k8s.io/v1"
		case "deployments":
			group = "/apis/apps/v1"
		}
		if err := c.do(ctx, http.MethodPost, group+"/namespaces/"+url.PathEscape(ns)+"/"+cr.kind, cr.body, nil); err != nil {
			return fail(fmt.Errorf("create %s: %w", cr.what, err))
		}
	}

	// 7. Wait for the twin to become available.
	wctx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
	defer cancel()
	err = sandbox.Poll(wctx, 2*time.Second, func(ctx context.Context) (bool, error) {
		var d struct {
			Status struct {
				AvailableReplicas int `json:"availableReplicas"`
			} `json:"status"`
		}
		if err := c.do(ctx, http.MethodGet, "/apis/apps/v1/namespaces/"+url.PathEscape(ns)+"/deployments/"+twinName, nil, &d); err != nil {
			return false, err
		}
		return d.Status.AvailableReplicas >= 1, nil
	})
	if err != nil {
		return fail(fmt.Errorf("twin not ready within %ds: %w", timeout, err))
	}

	inst.Endpoint = fmt.Sprintf("http://%s.%s.svc.cluster.local:%d%s", twinName, ns, port, env.Get("path_prefix", ""))
	inst.Namespace = ns
	inst.Subject = image
	inst.Digest = imageDigest(ctx, c, ns, str(target["name"]))
	inst.Notes = []string{
		fmt.Sprintf("cloned %s/%s from %s into %s", kind, name, srcNS, ns),
		fmt.Sprintf("replaced %d secret references and %d secret volumes with canaries", t.replaced, t.secretVols),
		"service account token not mounted; host namespaces and privileged mode stripped",
		"default-deny egress; allowed: " + strings.Join(allowed, ", "),
	}
	if rc := env.Get("runtime_class", ""); rc != "" {
		inst.Notes = append(inst.Notes, "twin runs under RuntimeClass "+rc)
	}
	if len(configMaps) > 0 {
		inst.Notes = append(inst.Notes, fmt.Sprintf("copied %d configmaps", len(configMaps)))
	}
	if t.emptied > 0 {
		inst.Notes = append(inst.Notes, fmt.Sprintf("replaced %d persistent/host volumes with emptyDir", t.emptied))
	}
	if len(hosts) > 0 {
		inst.Notes = append(inst.Notes, fmt.Sprintf("egress hostnames %v cannot be expressed in a NetworkPolicy and are denied; use an egress gateway or Cilium FQDN policy to allow them", hosts))
	}
	if pull == "" && hadPullSecrets {
		inst.Notes = append(inst.Notes, "image pull secrets are not copied; set pull_secret_dockerconfigjson for private registries")
	}
	inst.Meta["source"] = kind + "/" + name
	inst.Meta["source_namespace"] = srcNS
	inst.Meta["runner_namespace"] = runnerNS
	inst.Meta["port"] = strconv.Itoa(port)
	return inst, nil
}

// imageDigest returns the sha256 digest the kubelet resolved for the container, or "" if not reported.
func imageDigest(ctx context.Context, c *client, ns, container string) string {
	var pods struct {
		Items []struct {
			Status struct {
				ContainerStatuses []struct {
					Name    string `json:"name"`
					ImageID string `json:"imageID"`
				} `json:"containerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	q := url.Values{"labelSelector": {twinLabel + "=" + twinValue}}
	if err := c.do(ctx, http.MethodGet, nsPath(ns)+"/pods?"+q.Encode(), nil, &pods); err != nil {
		return ""
	}
	for _, p := range pods.Items {
		for _, cs := range p.Status.ContainerStatuses {
			if _, d, ok := strings.Cut(cs.ImageID, "@sha256:"); ok && cs.Name == container {
				return "sha256:" + d
			}
		}
	}
	return ""
}
