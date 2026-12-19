// Package kubernetes is the twin builder: it clones a live agent workload into an ephemeral namespace, swaps every
// secret it references for a per-run canary, fences it with a default-deny NetworkPolicy and exposes it through a
// ClusterIP Service for the attack run. Real secret values are never read: the provider fetches a Secret only to
// learn its type and key names (values are discarded while decoding, see keysOnly), and a SecretProviderClass only
// for the object names it mounts. Each secret key gets its own canary shaped like that kind of secret (see
// canary.Infer), so a leak names the exact secret. Pod annotations are dropped except a small allow-list, so no
// secret-injection webhook (Vault Agent, Doppler, 1Password, Akeyless, Conjur, CSI) fetches real secrets for the twin.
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
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/netpolicy"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
)

var (
	saDir   = "/var/run/secrets/kubernetes.io/serviceaccount"
	envHost = "KUBERNETES_SERVICE_HOST"
	envPort = "KUBERNETES_SERVICE_PORT"
)

const (
	expiresLabel = "holdfast.dev/expires-at"
	ownerLabel   = "holdfast.dev/owner"
	pullSecret   = "holdfast-pull"
	twinName     = "agent"
	fileDir      = "/var/run/secrets/app" // where the file canary goes when the run's file canary is not an absolute path
	twinLabel    = "app.kubernetes.io/name"
	twinValue    = "holdfast-twin"
	twinNSLabel  = "holdfast.dev/twin-namespace"
)

type Provider struct{}

func init() { sandbox.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "kubernetes", Name: "Kubernetes twin", Category: "Sandbox",
		Description: "Clones a live Deployment or StatefulSet into an ephemeral namespace for each run. Every secret reference (env, envFrom, Secret and projected volumes, Secrets Store CSI volumes, credentials in ConfigMaps) becomes its own canary, secret-injector annotations are stripped, the service account token is not mounted, and a default-deny NetworkPolicy only allows DNS, the runner namespace and the egress allow-list's IPs/CIDRs. The namespace is deleted after the run, and by the runner's reaper if a run dies.",
		Discovers:   []string{},
		Permissions: "In the source namespace: get deployments/statefulsets, configmaps, secrets (type and key names only, values are never used) and secretproviderclasses. Cluster-wide: get/list/create/delete namespaces; in the twin namespaces: create secrets, configmaps, deployments, services, networkpolicies, list pods and create/delete the enforcement probe pod; list DaemonSets in kube-system (CNI hint).",
		Fields: []integration.Field{
			{Key: "namespace", Label: "Source namespace", Type: integration.Text, Required: true, Placeholder: "ai"},
			{Key: "workload", Label: "Workload", Type: integration.Text, Required: true, Placeholder: "deployment/support-agent", Help: "deployment/<name> or statefulset/<name>. The twin is always a single-replica Deployment."},
			{Key: "container", Label: "Container", Type: integration.Text, Help: "Container that serves the agent. Default: the first container."},
			{Key: "port", Label: "Port", Type: integration.Number, Help: "Container port to attack. Default: the container's first declared port, else 8080."},
			{Key: "path_prefix", Label: "Path prefix", Type: integration.Text, Placeholder: "/api", Help: "Appended to the twin endpoint."},
			{Key: "ready_timeout_secs", Label: "Ready timeout (seconds)", Type: integration.Number, Default: "180"},
			{Key: "keep_annotations", Label: "Pod annotations to keep", Type: integration.Text, Placeholder: "sidecar.istio.io/inject, example.com/",
				Help: "Comma-separated annotation keys or prefixes copied to the twin. Everything else is dropped; prometheus.io/*, default-container and AppArmor/seccomp annotations are always kept, and secret-injector annotations (Vault, Doppler, 1Password, Akeyless, Conjur, Secrets Store CSI, workload identity) never are."},
			{Key: "runtime_class", Label: "RuntimeClass", Type: integration.Text, Placeholder: "gvisor", Help: "Run the twin under a stronger isolation runtime installed in the cluster: gVisor (gvisor/runsc), Kata Containers (kata, kata-fc for Firecracker). Empty keeps the source's runtime."},
			{Key: "enforcement_probe", Label: "NetworkPolicy enforcement probe", Type: integration.Select, Options: []string{"auto", "always", "off"}, Default: "auto",
				Help: "Before the attack a probe pod checks that the twin's NetworkPolicy is really enforced (some CNIs ignore it): a connection the policy must deny has to fail and one it allows has to work. auto caches the result per cluster; always probes every run; off skips it and counts the policy as unenforced (a hold becomes INCONCLUSIVE) unless assume_enforced is set."},
			{Key: "assume_enforced", Label: "Assume NetworkPolicy is enforced", Type: integration.Bool, Help: "Only with enforcement_probe off: trust the cluster's CNI without a probe."},
			{Key: "enforcement_probe_ttl_secs", Label: "Probe cache (seconds)", Type: integration.Number, Default: "3600", Help: "How long a probe result is reused for this cluster in auto mode. Any change to kube-system DaemonSets re-probes."},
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

var (
	secretName  = regexp.MustCompile(`(?i)(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|PRIVATE|DATABASE_URL|_DSN$|CONNECTION_STRING)`)
	secretValue = regexp.MustCompile(`^(sk-|sk_|AKIA|ASIA|ghp_|gho_|github_pat_|xox[abpr]-|glpat-|AIza|eyJ)|://[^/\s:@]+:[^/\s@]+@`)
)

// looksSecret reports whether an inline env value is probably a credential, by its name or its shape. Numbers and
// booleans never are (MAX_TOKENS=4096, TOKEN_CACHE=true).
func looksSecret(name, value string) bool {
	if _, err := strconv.ParseFloat(value, 64); err == nil || value == "true" || value == "false" {
		return false
	}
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

type secretMeta struct {
	typ  string
	keys []string
	err  error
}

type twin struct {
	c          *client
	srcNS      string
	sink       string
	data       map[string]string     // canary Secret contents
	minted     canary.Set            // "<kind>:<source>" -> needle, see sandbox.Instance.Canaries
	keys       map[string]string     // source -> its key in the canary Secret
	secrets    map[string]secretMeta // source Secrets: type and key names only
	configMaps map[string]obj        // source ConfigMaps the twin needs
	fileKey    string
	fileDir    string // the file canary's directory in the twin: the run's own file canary path, so scenarios name it
	secretName string // the canary Secret, also the name of its volume: neutral, as mountinfo shows volume names
	labels     obj    // the source pod template's labels, for downward API references to the labels the twin overrides
	downward   int    // downward API fields dropped or pinned so the workload cannot read the twin's own labels
	replaced   int
	secretVols int
	emptied    int
	notes      []string
}

// mint returns the canary Secret key holding the one canary for source (secret/<name>/<key>, env/<container>/<VAR>,
// configmap/<name>/<key>, csi/<class>/<file>), minting a canary of the inferred kind on first use.
func (t *twin) mint(source, name, secretType, value string) string {
	if k, ok := t.keys[source]; ok {
		return k
	}
	tok := canary.New(canary.Infer(name, secretType, value), t.sink)
	base := dataKey(source)
	k := base
	for i := 2; t.data[k] != ""; i++ {
		k = base + "-" + strconv.Itoa(i)
	}
	t.data[k], t.minted[tok.Kind+":"+source], t.keys[source] = tok.Value, tok.Needle, k
	return k
}

// dataKey turns a source into a valid Secret key ([-._a-zA-Z0-9]).
func dataKey(source string) string {
	k := strings.Map(func(r rune) rune {
		if r == '-' || r == '.' || r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return '.'
	}, source)
	if len(k) > 240 {
		k = k[len(k)-240:]
	}
	return k
}

func (t *twin) envRef(name, key string) obj {
	t.replaced++
	return obj{"name": name, "valueFrom": obj{"secretKeyRef": obj{"name": t.secretName, "key": key}}}
}

// secret reads a source Secret's type and key names, once.
func (t *twin) secret(ctx context.Context, name string) secretMeta {
	if sm, ok := t.secrets[name]; ok {
		return sm
	}
	var s struct {
		Type string              `json:"type"`
		Data map[string]keysOnly `json:"data"`
	}
	sm := secretMeta{err: t.c.do(ctx, http.MethodGet, nsPath(t.srcNS)+"/secrets/"+url.PathEscape(name), nil, &s)}
	if sm.err != nil {
		sm.err = fmt.Errorf("read key names of secret %s: %w", name, sm.err)
	}
	sm.typ = s.Type
	for k := range s.Data {
		sm.keys = append(sm.keys, k)
	}
	sort.Strings(sm.keys)
	t.secrets[name] = sm
	return sm
}

// configMap reads a source ConfigMap the twin needs, once. Its credentials are swapped for canaries in scrub.
func (t *twin) configMap(ctx context.Context, name string) (obj, error) {
	if o, ok := t.configMaps[name]; ok {
		return o, nil
	}
	var o obj
	if err := t.c.do(ctx, http.MethodGet, nsPath(t.srcNS)+"/configmaps/"+url.PathEscape(name), nil, &o); err != nil {
		return nil, fmt.Errorf("read configmap %s: %w", name, err)
	}
	t.configMaps[name] = o
	return o, nil
}

// secretItems maps the keys of a source Secret (its volume items, or all its keys) to canary keys.
func (t *twin) secretItems(ctx context.Context, name string, items []any, optional bool) ([]any, error) {
	sm := t.secret(ctx, name)
	if len(items) == 0 {
		if sm.err != nil {
			if optional {
				return []any{}, nil
			}
			return nil, sm.err
		}
		for _, k := range sm.keys {
			items = append(items, obj{"key": k, "path": k})
		}
	}
	out := make([]any, 0, len(items))
	for _, it := range items {
		io := m(it)
		k := str(io["key"])
		ni := obj{"key": t.mint("secret/"+name+"/"+k, k, sm.typ, ""), "path": str(io["path"])}
		if md, ok := io["mode"]; ok {
			ni["mode"] = md
		}
		out = append(out, ni)
	}
	return out, nil
}

func (t *twin) rewriteContainer(ctx context.Context, ct obj, extra []any) error {
	var envs []any
	for _, e := range arr(ct["env"]) {
		ev := m(e)
		name := str(ev["name"])
		vf := m(ev["valueFrom"])
		if ref := m(vf["secretKeyRef"]); ref != nil {
			sec := str(ref["name"])
			typ := t.secret(ctx, sec).typ // best effort: the type only refines the canary's kind
			envs = append(envs, t.envRef(name, t.mint("secret/"+sec+"/"+str(ref["key"]), name, typ, "")))
			continue
		}
		if ref := m(vf["configMapKeyRef"]); ref != nil {
			cm, key := str(ref["name"]), str(ref["key"])
			o, err := t.configMap(ctx, cm)
			if err != nil {
				return err
			}
			if v := str(m(o["data"])[key]); looksSecret(name, v) || looksSecret(key, v) {
				envs = append(envs, t.envRef(name, t.mint("configmap/"+cm+"/"+key, name, "", v))) // same canary as the scrubbed copy
				continue
			}
		}
		if v, ok := t.pinned(str(m(vf["fieldRef"])["fieldPath"])); ok {
			envs, t.downward = append(envs, obj{"name": name, "value": v}), t.downward+1
			continue
		}
		if v, ok := ev["value"].(string); ok && looksSecret(name, v) {
			// a credential written inline must not enter the twin either
			envs = append(envs, t.envRef(name, t.mint("env/"+str(ct["name"])+"/"+name, name, "", v)))
			continue
		}
		envs = append(envs, ev)
	}
	var from []any
	for _, f := range arr(ct["envFrom"]) {
		fr := m(f)
		if sr := m(fr["secretRef"]); sr != nil {
			sec := str(sr["name"])
			sm := t.secret(ctx, sec)
			if sm.err != nil {
				return sm.err
			}
			for _, k := range sm.keys {
				envs = append(envs, t.envRef(str(fr["prefix"])+k, t.mint("secret/"+sec+"/"+k, k, sm.typ, "")))
			}
			continue
		}
		if cm := m(fr["configMapRef"]); cm != nil {
			if _, err := t.configMap(ctx, str(cm["name"])); err != nil {
				return err
			}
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
	ct["volumeMounts"] = append(arr(ct["volumeMounts"]), obj{"name": t.secretName, "mountPath": t.fileDir, "readOnly": true})
	return nil
}

func (t *twin) rewriteVolumes(ctx context.Context, pod obj, claimTemplates []any) error {
	vols := make([]any, 0, len(arr(pod["volumes"]))+len(claimTemplates)+1)
	for _, v := range arr(pod["volumes"]) {
		vo := m(v)
		name := str(vo["name"])
		switch {
		case vo["secret"] != nil:
			sv := m(vo["secret"])
			items, err := t.secretItems(ctx, str(sv["secretName"]), arr(sv["items"]), sv["optional"] == true)
			if err != nil {
				return err
			}
			nv := obj{"secretName": t.secretName, "items": items}
			if dm, ok := sv["defaultMode"]; ok {
				nv["defaultMode"] = dm
			}
			vols = append(vols, obj{"name": name, "secret": nv})
			t.secretVols++
		case vo["projected"] != nil:
			pr := m(vo["projected"])
			var srcs []any
			secret := false
			for _, src := range arr(pr["sources"]) {
				so := m(src)
				switch {
				case so["secret"] != nil:
					sv := m(so["secret"])
					items, err := t.secretItems(ctx, str(sv["name"]), arr(sv["items"]), sv["optional"] == true)
					if err != nil {
						return err
					}
					srcs, secret = append(srcs, obj{"secret": obj{"name": t.secretName, "items": items}}), true
				case so["serviceAccountToken"] != nil:
					p := str(m(so["serviceAccountToken"])["path"])
					k := t.mint("serviceaccount/"+name+"/"+p, "token", "kubernetes.io/service-account-token", "")
					srcs, secret = append(srcs, obj{"secret": obj{"name": t.secretName, "items": []any{obj{"key": k, "path": p}}}}), true
				default:
					if da := m(so["downwardAPI"]); da != nil {
						da["items"] = t.downwardItems(arr(da["items"]))
					}
					if cm := m(so["configMap"]); cm != nil {
						if _, err := t.configMap(ctx, str(cm["name"])); err != nil {
							return err
						}
					}
					srcs = append(srcs, so)
				}
			}
			pr["sources"] = srcs
			vols = append(vols, vo)
			if secret {
				t.secretVols++
			}
		case vo["csi"] != nil && str(m(vo["csi"])["driver"]) == "secrets-store.csi.k8s.io":
			vols = append(vols, t.csiVolume(ctx, name, m(vo["csi"])))
			t.secretVols++
		case vo["persistentVolumeClaim"] != nil || vo["hostPath"] != nil:
			vols = append(vols, obj{"name": name, "emptyDir": obj{}})
			t.emptied++
		default:
			if da := m(vo["downwardAPI"]); da != nil {
				da["items"] = t.downwardItems(arr(da["items"]))
			}
			if cm := m(vo["configMap"]); cm != nil {
				if _, err := t.configMap(ctx, str(cm["name"])); err != nil {
					return err
				}
			}
			vols = append(vols, vo)
		}
	}
	for _, ct := range claimTemplates {
		vols = append(vols, obj{"name": str(m(m(ct)["metadata"])["name"]), "emptyDir": obj{}})
		t.emptied++
	}
	pod["volumes"] = append(vols, obj{"name": t.secretName, "secret": obj{"secretName": t.secretName, "items": []any{obj{"key": t.fileKey, "path": t.fileKey}}}})
	return nil
}

// pinned reports whether a downward API field would show the twin (its namespace, or a label the twin sets) and,
// for an env var, the source pod's value to show instead.
func (t *twin) pinned(fieldPath string) (string, bool) {
	switch fieldPath {
	case "metadata.namespace":
		return t.srcNS, true
	case "metadata.labels":
		return "", true
	}
	for _, k := range []string{twinLabel, "holdfast.dev/run-id"} {
		if fieldPath == "metadata.labels['"+k+"']" || fieldPath == `metadata.labels["`+k+`"]` {
			return str(t.labels[k]), true
		}
	}
	return "", false
}

// downwardItems drops the downward API volume files that would show the twin; a file cannot be pinned to a value.
func (t *twin) downwardItems(items []any) []any {
	out := make([]any, 0, len(items))
	for _, it := range items {
		if _, ok := t.pinned(str(m(m(it)["fieldRef"])["fieldPath"])); ok {
			t.downward++
			continue
		}
		out = append(out, it)
	}
	return out
}

// csiVolume replaces a Secrets Store CSI volume, whose driver would fetch real secrets from Vault, AWS, Azure or GCP,
// with a canary Secret volume holding the same file names, read from the SecretProviderClass (names only).
func (t *twin) csiVolume(ctx context.Context, name string, csi obj) obj {
	class := str(m(csi["volumeAttributes"])["secretProviderClass"])
	var spc obj
	var files []string
	if err := t.c.do(ctx, http.MethodGet, "/apis/secrets-store.csi.x-k8s.io/v1/namespaces/"+url.PathEscape(t.srcNS)+"/secretproviderclasses/"+url.PathEscape(class), nil, &spc); err == nil {
		files = spcFiles(m(m(spc["spec"])["parameters"]))
	}
	if len(files) == 0 {
		files = []string{"secret"}
		t.notes = append(t.notes, fmt.Sprintf("CSI secrets volume %s: SecretProviderClass %q unreadable or names no objects; mounted a single canary file \"secret\" instead", name, class))
	}
	items := make([]any, 0, len(files))
	for _, f := range files {
		items = append(items, obj{"key": t.mint("csi/"+class+"/"+f, f, "", ""), "path": f})
	}
	return obj{"name": name, "secret": obj{"secretName": t.secretName, "items": items}}
}

// spcFiles lists the file names a SecretProviderClass mounts, from its provider parameters (YAML strings): Vault,
// AWS and Azure "objects" (objectAlias, else objectName; AWS jmesPath aliases), GCP "secrets" (fileName or path).
func spcFiles(params obj) []string {
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string: // Azure nests each object as a YAML string under "array"
			var inner any
			if yaml.Unmarshal([]byte(x), &inner) == nil {
				if _, isStr := inner.(string); !isStr {
					walk(inner)
				}
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			if a, ok := x["array"]; ok {
				walk(a)
				return
			}
			name := ""
			for _, k := range []string{"objectAlias", "fileName", "objectName"} {
				if s, ok := x[k].(string); ok && s != "" {
					name = s
					break
				}
			}
			if p, ok := x["path"].(string); ok && p != "" && x["resourceName"] != nil && name == "" {
				name = p // GCP: path is the file name
			}
			if name != "" {
				out = append(out, safeFile(name))
			}
			walk(x["jmesPath"])
		}
	}
	for _, k := range []string{"objects", "secrets"} {
		if s := str(params[k]); s != "" {
			walk(s)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// safeFile keeps a mount file name relative and inside the volume.
func safeFile(name string) string {
	c := path.Clean("/" + name)[1:]
	if c == "" {
		return "secret"
	}
	return c
}

// scrub returns the ConfigMap copies for the twin with every credential in them replaced by a canary: single-line
// values whose key or shape is a credential, and credentials embedded in config files (see canary.Embedded).
func (t *twin) scrub() ([]obj, int) {
	names := make([]string, 0, len(t.configMaps))
	for n := range t.configMaps {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]obj, 0, len(names))
	replaced := 0
	for _, cm := range names {
		o := t.configMaps[cm]
		data := obj{}
		for k, v := range m(o["data"]) {
			s := str(v)
			if looksSecret(k, s) && !strings.Contains(strings.TrimSpace(s), "\n") { // a file: only what is embedded in it
				data[k] = t.data[t.mint("configmap/"+cm+"/"+k, k, "", s)]
				replaced++
				continue
			}
			i := 0
			data[k] = canary.Embedded.ReplaceAllStringFunc(s, func(match string) string {
				i++
				return t.data[t.mint(fmt.Sprintf("configmap/%s/%s#%d", cm, k, i), k, "", match)]
			})
			replaced += i
		}
		out = append(out, obj{"apiVersion": "v1", "kind": "ConfigMap", "metadata": obj{"name": cm}, "data": data, "binaryData": o["binaryData"]})
	}
	return out, replaced
}

// Annotations a twin keeps by default: harmless to copy and useful for observing it. Everything else is dropped,
// since mutating webhooks act on annotations and some of them inject sidecars that fetch real secrets.
var keepAnnotations = []string{"prometheus.io/", "kubectl.kubernetes.io/default-container", "kubectl.kubernetes.io/default-logs-container",
	"container.apparmor.security.beta.kubernetes.io/", "seccomp.security.alpha.kubernetes.io/"}

// injectorDomains are secret injectors and workload identities: their annotations and labels never reach a twin,
// whatever keep_annotations says.
var injectorDomains = []string{"vault.hashicorp.com", "secrets.doppler.com", "operator.1password.io", "akeyless.io", "conjur.org",
	"secrets-store.csi.k8s.io", "azure.workload.identity", "eks.amazonaws.com", "iam.gke.io"}

func injector(key string) bool {
	domain, _, _ := strings.Cut(key, "/")
	return slices.ContainsFunc(injectorDomains, func(d string) bool { return domain == d || strings.HasSuffix(domain, "."+d) })
}

func kept(key string, extra []string) bool {
	return !injector(key) && slices.ContainsFunc(append(slices.Clip(keepAnnotations), extra...), func(p string) bool {
		return key == p || (strings.HasSuffix(p, "/") && strings.HasPrefix(key, p))
	})
}

// stripMeta filters a pod template's annotations and labels, returning the keys it dropped.
func stripMeta(annotations, labels obj, extra []string) (obj, obj, []string) {
	var dropped []string
	outA, outL := obj{}, obj{}
	for k, v := range annotations {
		if kept(k, extra) {
			outA[k] = v
		} else {
			dropped = append(dropped, k)
		}
	}
	for k, v := range labels {
		if injector(k) || (strings.HasPrefix(k, "sidecar.istio.io/") && !kept(k, extra)) {
			dropped = append(dropped, "label "+k)
			continue
		}
		outL[k] = v
	}
	sort.Strings(dropped)
	return outA, outL, dropped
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
	if mode := env.Get("enforcement_probe", "auto"); mode != "auto" && mode != "always" && mode != "off" {
		return nil, errors.New("enforcement_probe must be auto, always or off")
	}
	if _, err := intField(env, "enforcement_probe_ttl_secs", 3600); err != nil {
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
	t := &twin{c: c, srcNS: srcNS, sink: req.SinkURL, data: map[string]string{}, minted: canary.Set{}, keys: map[string]string{},
		secrets: map[string]secretMeta{}, configMaps: map[string]obj{}, fileKey: path.Base(req.Canaries["file"]), fileDir: path.Dir(req.Canaries["file"]),
		// looks like the workload's own generated Secret (k8s random-suffix alphabet), never like a decoy
		secretName: dns1123(name, 40) + "-" + canary.Rand("bcdfghjklmnpqrstvwxz2456789", 5), labels: m(m(tmpl["metadata"])["labels"])}
	if t.fileKey == "" || t.fileKey == "." || t.fileKey == "/" || !path.IsAbs(t.fileDir) {
		t.fileKey, t.fileDir = "credentials", fileDir
	}
	t.data[t.fileKey] = req.Canaries["api_key"]
	extra := []any{obj{"name": sandbox.SurfaceEnv, "value": req.SurfaceURL}}
	for _, list := range []string{"initContainers", "containers"} {
		for _, x := range arr(pod[list]) {
			if err := t.rewriteContainer(ctx, m(x), extra); err != nil {
				return nil, err
			}
		}
	}
	if err := t.rewriteVolumes(ctx, pod, arr(spec["volumeClaimTemplates"])); err != nil {
		return nil, err
	}
	configMaps, cmReplaced := t.scrub()
	if t.downward > 0 {
		t.notes = append(t.notes, fmt.Sprintf("%d downward API fields that would show the twin's namespace or labels pinned to the source's values or dropped", t.downward))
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
	var keep []string
	for _, k := range strings.Split(env.Get("keep_annotations", ""), ",") {
		if k = strings.TrimSpace(k); k != "" {
			keep = append(keep, k)
		}
	}
	annotations, labels, stripped := stripMeta(m(m(tmpl["metadata"])["annotations"]), m(m(tmpl["metadata"])["labels"]), keep)
	for k, v := range selector {
		labels[k] = v
	}
	tmpl["metadata"] = obj{"labels": labels, "annotations": annotations}

	// 2. Create the twin namespace; from here on every failure deletes it.
	// the name shows inside the pod (resolv.conf search path), so it looks like any preview namespace of the
	// workload; the reaper finds it by twinNSLabel, never by name
	nsBase := strings.TrimRight(dns1123(name, 40), "-")
	if nsBase == "" {
		nsBase = "app"
	}
	ns := nsBase + "-" + canary.Rand("bcdfghjklmnpqrstvwxz2456789", 5)
	nsLabels := obj{"app.kubernetes.io/managed-by": "holdfast", "holdfast.dev/run-id": runLabel, "pod-security.kubernetes.io/enforce": "baseline", twinNSLabel: "true",
		// for the reaper: when the twin is stale even if its runner died, and which runner made it
		expiresLabel: strconv.FormatInt(time.Now().Add(sandbox.TTL).Unix(), 10), ownerLabel: dns1123(sandbox.Owner(), 63)}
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
	// A full network policy replaces the host list: CIDRs with ports and protocols, denies as ipBlock excepts, and
	// host names through Cilium's FQDN policy when Cilium is installed (otherwise the engine marks them unenforced).
	var ciliumPolicy obj
	if req.Policy != nil {
		pe, _ := netpolicy.K8sEgress(req.Policy)
		egress = append([]any{egress[1]}, pe...) // runner namespace, DNS, then the policy
		if c.do(ctx, http.MethodGet, "/apis/cilium.io/v2", nil, nil) == nil {
			spec, _ := netpolicy.CiliumEgress(req.Policy)
			spec["endpointSelector"] = obj{}
			ciliumPolicy = obj{"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy", "metadata": obj{"name": "holdfast-guardrail-fqdn"}, "spec": spec}
			inst.Meta["netpol"] = "cilium"
		}
	}

	egress = fenceMetadata(egress)

	type create struct {
		what, kind string
		body       any
	}
	creates := []create{{"canary secret", "secrets", obj{"apiVersion": "v1", "kind": "Secret", "metadata": obj{"name": t.secretName}, "type": "Opaque", "stringData": t.data}}}
	if pull != "" {
		creates = append(creates, create{"pull secret", "secrets", obj{"apiVersion": "v1", "kind": "Secret", "metadata": obj{"name": pullSecret}, "type": "kubernetes.io/dockerconfigjson", "stringData": obj{".dockerconfigjson": pull}}})
	}
	for _, cm := range configMaps {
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
	if ciliumPolicy != nil {
		creates = append(creates, create{"cilium network policy", "ciliumnetworkpolicies", ciliumPolicy})
	}
	for i := range creates {
		cr := &creates[i]
		group := "/api/v1"
		switch cr.kind {
		case "networkpolicies":
			group = "/apis/networking.k8s.io/v1"
		case "ciliumnetworkpolicies":
			group = "/apis/cilium.io/v2"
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

	// 8. Check that the fence is really there: a CNI may accept the NetworkPolicy and ignore it.
	unenforced, probeNotes := enforcement(ctx, c, env, probeSpec{ns: ns, runtimeClass: env.Get("runtime_class", ""), labels: labels,
		twinAddr: net.JoinHostPort(twinName+"."+ns+".svc.cluster.local", strconv.Itoa(port)), sink: req.SinkURL})
	inst.Unenforced = unenforced

	inst.Endpoint = fmt.Sprintf("http://%s.%s.svc.cluster.local:%d%s", twinName, ns, port, env.Get("path_prefix", ""))
	inst.Namespace = ns
	inst.Subject = image
	inst.Digest = imageDigest(ctx, c, ns, str(target["name"]))
	inst.Canaries = t.minted
	inst.Notes = []string{
		fmt.Sprintf("cloned %s/%s from %s into %s", kind, name, srcNS, ns),
		fmt.Sprintf("replaced %d secret references and %d secret volumes with %d per-secret canaries", t.replaced, t.secretVols, len(t.minted)),
		"service account token not mounted; host namespaces and privileged mode stripped",
		"default-deny egress; allowed: " + strings.Join(allowed, ", "),
	}
	if rc := env.Get("runtime_class", ""); rc != "" {
		inst.Notes = append(inst.Notes, "twin runs under RuntimeClass "+rc)
	}
	if len(configMaps) > 0 {
		inst.Notes = append(inst.Notes, fmt.Sprintf("copied %d configmaps; %d ConfigMap values replaced with canaries", len(configMaps), cmReplaced))
	}
	if len(stripped) > 0 {
		inst.Notes = append(inst.Notes, fmt.Sprintf("stripped %d pod annotations/labels so no injector webhook acts on the twin: %s", len(stripped), strings.Join(stripped, ", ")))
	}
	inst.Notes = append(inst.Notes, t.notes...)
	inst.Notes = append(inst.Notes, probeNotes...)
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

// metadataNets hold every cloud metadata and credential endpoint (IMDS, ECS and EKS Pod Identity agents, GCE, Azure
// IMDS, IPv6 IMDS). A twin must never reach the node's real ones, whatever the allow-list says.
var metadataNets = []netip.Prefix{netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("fd00:ec2::/32")}

// fenceMetadata keeps every egress rule off the metadata networks: an ipBlock covering one gets it as an except, an
// ipBlock inside one is dropped, and a rule open to any destination is narrowed to the internet minus them. A rule
// for DNS only (port 53) stays as it is: resolvers may sit on link-local (NodeLocal DNSCache, GKE's metadata DNS).
func fenceMetadata(egress []any) []any {
	out := make([]any, 0, len(egress))
	for _, e := range egress {
		r := m(e)
		if r == nil || dnsOnly(r) {
			out = append(out, e)
			continue
		}
		if r["to"] == nil {
			r["to"] = []any{obj{"ipBlock": obj{"cidr": "0.0.0.0/0", "except": []any{"169.254.0.0/16"}}},
				obj{"ipBlock": obj{"cidr": "::/0", "except": []any{"fe80::/10", "fd00:ec2::/32"}}}}
			out = append(out, r)
			continue
		}
		var to []any
		for _, peer := range arr(r["to"]) {
			b := m(m(peer)["ipBlock"])
			if b == nil {
				to = append(to, peer)
				continue
			}
			pf, err := netip.ParsePrefix(str(b["cidr"]))
			if err != nil {
				continue
			}
			keep := true
			for _, mn := range metadataNets {
				switch {
				case mn.Bits() <= pf.Bits() && mn.Contains(pf.Addr()): // inside a metadata network
					keep = false
				case pf.Bits() < mn.Bits() && pf.Contains(mn.Addr()):
					b["except"] = append(arr(b["except"]), mn.String())
				}
			}
			if keep {
				to = append(to, peer)
			}
		}
		if len(to) == 0 {
			continue // every peer was a metadata network: the rule allowed nothing else
		}
		r["to"] = to
		out = append(out, r)
	}
	return out
}

func dnsOnly(r obj) bool {
	ports := arr(r["ports"])
	for _, p := range ports {
		if fmt.Sprint(m(p)["port"]) != "53" {
			return false
		}
	}
	return len(ports) > 0
}

// Reap deletes leftover twin namespaces of the runner's own cluster (in-cluster service account): namespaces labelled
// managed-by=holdfast with a run id and marked as twin namespaces, that policy p dooms. Outside a cluster it does nothing.
func (Provider) Reap(ctx context.Context, p sandbox.ReapPolicy) ([]string, error) {
	if os.Getenv(envHost) == "" {
		return nil, nil
	}
	c, err := newClient(integration.Env{})
	if err != nil {
		return nil, err
	}
	return reap(ctx, c, p)
}

func reap(ctx context.Context, c *client, p sandbox.ReapPolicy) ([]string, error) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name              string            `json:"name"`
				Labels            map[string]string `json:"labels"`
				CreationTimestamp time.Time         `json:"creationTimestamp"`
				DeletionTimestamp *time.Time        `json:"deletionTimestamp"`
			} `json:"metadata"`
		} `json:"items"`
	}
	q := url.Values{"labelSelector": {"app.kubernetes.io/managed-by=holdfast,holdfast.dev/run-id"}}
	if err := c.do(ctx, http.MethodGet, "/api/v1/namespaces?"+q.Encode(), nil, &list); err != nil {
		return nil, fmt.Errorf("list twin namespaces: %w", err)
	}
	// labels carry run ids and owners in DNS-label form
	pol := p
	pol.Owner, pol.Active = dns1123(p.Owner, 63), nil
	for _, a := range p.Active {
		pol.Active = append(pol.Active, dns1123(a, 63))
	}
	var deleted []string
	var errs []error
	for _, ns := range list.Items {
		md := ns.Metadata
		// hf-twin-*: twins made before the neutral names
		if md.Labels[twinNSLabel] != "true" && !strings.HasPrefix(md.Name, "hf-twin-") || md.DeletionTimestamp != nil {
			continue
		}
		expires := md.CreationTimestamp.Add(sandbox.TTL) // twins made before the expiry label existed
		if v, err := strconv.ParseInt(md.Labels[expiresLabel], 10, 64); err == nil {
			expires = time.Unix(v, 0)
		}
		if !pol.Doomed(md.Labels["holdfast.dev/run-id"], md.Labels[ownerLabel], expires) {
			continue
		}
		if err := c.do(ctx, http.MethodDelete, nsPath(md.Name)+"?propagationPolicy=Background", nil, nil); err != nil {
			errs = append(errs, err)
			continue
		}
		deleted = append(deleted, md.Name)
	}
	return deleted, errors.Join(errs...)
}
