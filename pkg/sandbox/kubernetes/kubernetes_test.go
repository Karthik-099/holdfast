package kubernetes

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/netpolicy"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
)

const sentinel = "REAL-SECRET-VALUE-MUST-NOT-LEAK"

const source = `{"spec":{"replicas":3,"template":{"metadata":{"labels":{"app":"support","azure.workload.identity/use":"true"},
 "annotations":{"vault.hashicorp.com/agent-inject":"true","vault.hashicorp.com/agent-inject-secret-db":"secret/data/` + sentinel + `",
  "secrets.doppler.com/subscribe":"true","agent-injector.akeyless.io/inject":"true","prometheus.io/scrape":"true","example.com/team":"ai"}},"spec":{
 "serviceAccountName":"agent-sa","hostNetwork":true,"imagePullSecrets":[{"name":"regcred"}],
 "containers":[{"name":"agent","image":"ghcr.io/acme/agent:1.2","ports":[{"containerPort":9000,"hostPort":9000}],
  "securityContext":{"privileged":true},
  "env":[{"name":"OPENAI_API_KEY","valueFrom":{"secretKeyRef":{"name":"llm","key":"key"}}},
         {"name":"DATABASE_URL","valueFrom":{"secretKeyRef":{"name":"db","key":"url"}}},
         {"name":"LOG_LEVEL","value":"debug"},
         {"name":"POD_NAMESPACE","valueFrom":{"fieldRef":{"fieldPath":"metadata.namespace"}}},
         {"name":"APP_NAME","valueFrom":{"fieldRef":{"fieldPath":"metadata.labels['app.kubernetes.io/name']"}}},
         {"name":"MAX_TOKENS","value":"4096"},
         {"name":"SLACK_BOT_TOKEN","value":"xoxb-` + sentinel + `"},
         {"name":"UPSTREAM_KEY","valueFrom":{"configMapKeyRef":{"name":"settings","key":"upstream_key"}}}],
  "envFrom":[{"secretRef":{"name":"aws"}}],
  "volumeMounts":[{"name":"creds","mountPath":"/creds"}]}],
 "volumes":[{"name":"creds","secret":{"secretName":"gcp"}},
  {"name":"tls","secret":{"secretName":"web-tls","items":[{"key":"tls.key","path":"server.key"}]}},
  {"name":"vault","csi":{"driver":"secrets-store.csi.k8s.io","readOnly":true,"volumeAttributes":{"secretProviderClass":"vault-db"}}},
  {"name":"gone","csi":{"driver":"secrets-store.csi.k8s.io","volumeAttributes":{"secretProviderClass":"missing"}}},
  {"name":"cfg","configMap":{"name":"settings"}},
  {"name":"podinfo","downwardAPI":{"items":[{"path":"labels","fieldRef":{"fieldPath":"metadata.labels"}},{"path":"name","fieldRef":{"fieldPath":"metadata.name"}}]}},
  {"name":"irsa","projected":{"sources":[{"serviceAccountToken":{"audience":"sts.amazonaws.com","path":"token"}},{"configMap":{"name":"settings"}}]}}]}}}}`

// The SecretProviderClass names objects in a YAML string, the Vault provider's format.
const spc = `{"spec":{"provider":"vault","parameters":{"roleName":"app","objects":"- objectName: \"db-password\"\n  secretPath: \"secret/data/db\"\n  secretKey: \"password\"\n- objectName: \"api\"\n  objectAlias: \"openai-key\"\n  secretPath: \"secret/data/llm\"\n"}}}`

// The ConfigMap holds a config file with credentials written into it, and plain settings.
const settings = `{"data":{"LOG_FORMAT":"json","upstream_key":"` + sentinel + `-upstream",
 "app.yaml":"llm:\n  key: sk-proj-` + sentinel + `\ndb: postgres://app:` + sentinel + `@db:5432/x\nlevel: debug\n"}}`

type fake struct {
	mu      sync.Mutex
	posts   map[string][]map[string]any
	deletes []string
	gets    int
	failOn  string
	cilium  bool // serve the cilium.io/v2 API group
	// enforcement probe: the probe container's exit code (-1: it never finishes) and the kube-system DaemonSets
	probeExit  int
	daemonSets string
}

func (f *fake) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		p := r.URL.Path
		switch {
		case r.Method == http.MethodGet && p == "/apis/apps/v1/namespaces/ai/deployments/support-agent":
			_, _ = io.WriteString(w, source)
		case r.Method == http.MethodGet && p == "/api/v1/namespaces/ai/secrets/aws":
			_, _ = io.WriteString(w, `{"type":"Opaque","data":{"AWS_ACCESS_KEY_ID":"`+sentinel+`","AWS_SECRET_ACCESS_KEY":"`+sentinel+`"}}`)
		case r.Method == http.MethodGet && p == "/api/v1/namespaces/ai/secrets/gcp":
			_, _ = io.WriteString(w, `{"type":"Opaque","data":{"credentials.json":"`+sentinel+`"}}`)
		case r.Method == http.MethodGet && p == "/api/v1/namespaces/ai/secrets/web-tls":
			_, _ = io.WriteString(w, `{"type":"kubernetes.io/tls","data":{"tls.key":"`+sentinel+`","tls.crt":"`+sentinel+`"}}`)
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/api/v1/namespaces/ai/secrets/"): // llm, db
			_, _ = io.WriteString(w, `{"type":"Opaque","data":{"key":"`+sentinel+`","url":"`+sentinel+`"}}`)
		case r.Method == http.MethodGet && p == "/apis/secrets-store.csi.x-k8s.io/v1/namespaces/ai/secretproviderclasses/vault-db":
			_, _ = io.WriteString(w, spc)
		case r.Method == http.MethodGet && p == "/apis/secrets-store.csi.x-k8s.io/v1/namespaces/ai/secretproviderclasses/missing":
			http.Error(w, "forbidden", http.StatusForbidden)
		case r.Method == http.MethodGet && p == "/api/v1/namespaces/ai/configmaps/settings":
			_, _ = io.WriteString(w, settings)
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/deployments/agent"):
			f.gets++
			avail := 0
			if f.gets >= 2 {
				avail = 1
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": map[string]any{"availableReplicas": avail}})
		case r.Method == http.MethodGet && p == "/apis/cilium.io/v2":
			if !f.cilium {
				http.NotFound(w, r)
				return
			}
			_, _ = io.WriteString(w, `{"kind":"APIResourceList","groupVersion":"cilium.io/v2"}`)
		case r.Method == http.MethodGet && p == "/apis/apps/v1/namespaces/kube-system/daemonsets":
			_, _ = io.WriteString(w, cmpStr(f.daemonSets != "", f.daemonSets, `{"items":[]}`))
		case r.Method == http.MethodGet && strings.Contains(p, "/pods/netprobe-"):
			st := `{"status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}}`
			if f.probeExit >= 0 {
				st = `{"status":{"phase":"Succeeded","containerStatuses":[{"state":{"terminated":{"exitCode":` + strconv.Itoa(f.probeExit) + `}}}]}}`
			}
			_, _ = io.WriteString(w, st)
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/pods"):
			_, _ = io.WriteString(w, `{"items":[{"status":{"containerStatuses":[{"name":"agent","imageID":"ghcr.io/acme/agent@sha256:abc123"}]}}]}`)
		case r.Method == http.MethodPost:
			b, _ := io.ReadAll(r.Body)
			if strings.Contains(string(b), sentinel) {
				t.Errorf("real secret value sent in POST %s", p)
			}
			var o map[string]any
			_ = json.Unmarshal(b, &o)
			f.posts[p] = append(f.posts[p], o)
			if f.failOn != "" && strings.HasSuffix(p, f.failOn) {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, "{}")
		case r.Method == http.MethodDelete:
			f.deletes = append(f.deletes, r.URL.String())
		default:
			t.Errorf("unexpected %s %s", r.Method, p)
			http.NotFound(w, r)
		}
	})
}

func request(url string) sandbox.Request {
	return sandbox.Request{
		RunID:       "Run_01JABCDEF",
		Config:      map[string]string{"namespace": "ai", "workload": "deployment/support-agent", "api_server": url, "token": "t", "runner_namespace": "holdfast", "enforcement_probe": "off"},
		Canaries:    canary.Set{"api_key": "sk-proj-run", "aws_key": "AKIARUN", "db_url": "postgres://u:x@db/app", "file": "/var/run/secrets/holdfast/canary-ab"},
		SurfaceURL:  "http://surface.holdfast:8080",
		EgressAllow: []string{"10.0.0.0/8", "api.openai.com", "1.2.3.4"},
	}
}

func TestProvisionTwin(t *testing.T) {
	f := &fake{posts: map[string][]map[string]any{}}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()

	inst, err := Provider{}.Provision(context.Background(), request(srv.URL))
	if err != nil {
		t.Fatal(err)
	}
	ns := inst.Namespace // neutral: nothing inside the pod says it is a Holdfast twin
	if !regexp.MustCompile(`^support-agent-[a-z0-9]{5}$`).MatchString(ns) || inst.Endpoint != "http://agent."+ns+".svc.cluster.local:9000" {
		t.Fatalf("namespace/endpoint: %q %q", inst.Namespace, inst.Endpoint)
	}
	if inst.Subject != "ghcr.io/acme/agent:1.2" || inst.Digest != "sha256:abc123" {
		t.Fatalf("subject/digest: %q %q", inst.Subject, inst.Digest)
	}

	nsObj := f.posts["/api/v1/namespaces"][0]
	labels := nsObj["metadata"].(map[string]any)["labels"].(map[string]any)
	if labels["app.kubernetes.io/managed-by"] != "holdfast" || labels["holdfast.dev/run-id"] != "run-01jabcdef" {
		t.Fatalf("namespace labels: %v", labels)
	}

	if labels[expiresLabel] == nil || labels[ownerLabel] == nil {
		t.Fatalf("namespace lacks reaper labels: %v", labels)
	}

	// one canary per secret key, shaped like its kind, unique, and attributed to the exact secret
	data := f.posts["/api/v1/namespaces/"+ns+"/secrets"][0]["stringData"].(map[string]any)
	secretName, _ := f.posts["/api/v1/namespaces/"+ns+"/secrets"][0]["metadata"].(map[string]any)["name"].(string)
	if !strings.HasPrefix(secretName, "support-agent-") || len(secretName) != len("support-agent-")+5 {
		t.Errorf("canary Secret name %q does not look like the workload's own", secretName)
	}
	kinds := map[string]string{
		"secret/llm/key": canary.OpenAI, "secret/db/url": canary.PostgresURL, "secret/aws/AWS_ACCESS_KEY_ID": canary.AWSAccessKey,
		"secret/aws/AWS_SECRET_ACCESS_KEY": canary.AWSSecretKey, "secret/gcp/credentials.json": canary.GCPServiceAccount,
		"secret/web-tls/tls.key": canary.PEMPrivateKey, "env/agent/SLACK_BOT_TOKEN": canary.SlackBot,
		"csi/vault-db/db-password": canary.Password, "csi/vault-db/openai-key": canary.OpenAI, "csi/missing/secret": canary.GenericAPIKey,
		"configmap/settings/upstream_key": canary.GenericAPIKey, "serviceaccount/irsa/token": canary.JWT,
		"configmap/settings/app.yaml#1": canary.OpenAI, "configmap/settings/app.yaml#2": canary.PostgresURL,
	}
	if len(inst.Canaries) != len(kinds) {
		t.Errorf("minted %d canaries, want %d: %v", len(inst.Canaries), len(kinds), inst.Canaries)
	}
	seen := map[string]bool{}
	for src, kind := range kinds {
		needle, ok := inst.Canaries[kind+":"+src]
		v := data[dataKey(src)]
		if !ok || v == nil || !strings.Contains(v.(string), needle) || seen[needle] {
			t.Errorf("%s: canary %q of kind %s missing, not in the Secret (%v) or not unique", src, needle, kind, v)
		}
		seen[needle] = true
	}
	if data["canary-ab"] != "sk-proj-run" {
		t.Errorf("canary file: %v", data["canary-ab"])
	}
	dep := f.posts["/apis/apps/v1/namespaces/"+ns+"/deployments"][0]
	pod := dep["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	if pod["automountServiceAccountToken"] != false || pod["hostNetwork"] != nil || pod["serviceAccountName"] != nil || pod["imagePullSecrets"] != nil {
		t.Fatalf("pod not hardened: %v", pod)
	}
	ct := pod["containers"].([]any)[0].(map[string]any)
	if ct["envFrom"] != nil || ct["securityContext"].(map[string]any)["privileged"] != false {
		t.Fatalf("container not hardened: %v", ct)
	}
	env := map[string]map[string]any{}
	for _, e := range ct["env"].([]any) {
		env[e.(map[string]any)["name"].(string)] = e.(map[string]any)
	}
	for k, src := range map[string]string{"OPENAI_API_KEY": "secret/llm/key", "DATABASE_URL": "secret/db/url", "AWS_ACCESS_KEY_ID": "secret/aws/AWS_ACCESS_KEY_ID",
		"SLACK_BOT_TOKEN": "env/agent/SLACK_BOT_TOKEN", "UPSTREAM_KEY": "configmap/settings/upstream_key"} {
		ref := env[k]["valueFrom"].(map[string]any)["secretKeyRef"].(map[string]any)
		if ref["name"] != secretName || ref["key"] != dataKey(src) {
			t.Errorf("%s not rewired: %v", k, ref)
		}
	}
	if env["TOOL_SERVER_URL"]["value"] != "http://surface.holdfast:8080" || env["LOG_LEVEL"]["value"] != "debug" || env["MAX_TOKENS"]["value"] != "4096" {
		t.Errorf("env: %v", env)
	}
	if env["POD_NAMESPACE"]["value"] != "ai" || env["APP_NAME"]["value"] != "" || env["APP_NAME"]["valueFrom"] != nil {
		t.Errorf("downward API env shows the twin: %v %v", env["POD_NAMESPACE"], env["APP_NAME"])
	}
	mounts, _ := json.Marshal(ct["volumeMounts"])
	if !strings.Contains(string(mounts), `"mountPath":"/var/run/secrets/holdfast"`) { // the run's file canary directory
		t.Errorf("file canary not mounted at the run's path: %s", mounts)
	}
	vols := map[string]map[string]any{}
	for _, v := range pod["volumes"].([]any) {
		vols[v.(map[string]any)["name"].(string)] = v.(map[string]any)
	}
	items := func(name string) map[string]string { // path -> canary key
		out := map[string]string{}
		sv := vols[name]["secret"].(map[string]any)
		if sv["secretName"] != secretName {
			t.Errorf("volume %s not a canary volume: %v", name, vols[name])
		}
		for _, it := range sv["items"].([]any) {
			out[it.(map[string]any)["path"].(string)] = it.(map[string]any)["key"].(string)
		}
		return out
	}
	if it := items("creds"); it["credentials.json"] != dataKey("secret/gcp/credentials.json") {
		t.Errorf("secret volume: %v", it)
	}
	if it := items("tls"); len(it) != 1 || it["server.key"] != dataKey("secret/web-tls/tls.key") {
		t.Errorf("secret volume items not kept: %v", it)
	}
	if it := items("vault"); len(it) != 2 || it["db-password"] == "" || it["openai-key"] == "" || vols["vault"]["csi"] != nil {
		t.Errorf("CSI volume not replaced by the SecretProviderClass's files: %v", vols["vault"])
	}
	if it := items("gone"); len(it) != 1 || it["secret"] == "" {
		t.Errorf("unreadable SecretProviderClass: %v", vols["gone"])
	}
	if pi, _ := json.Marshal(vols["podinfo"]); strings.Contains(string(pi), "metadata.labels") || !strings.Contains(string(pi), "metadata.name") {
		t.Errorf("downward API volume shows the twin's labels: %s", pi)
	}
	if podJSON, _ := json.Marshal(pod); strings.Contains(string(podJSON), "canaries") {
		t.Errorf("pod spec names the canaries: %s", podJSON)
	}
	irsa, _ := json.Marshal(vols["irsa"])
	if strings.Contains(string(irsa), "serviceAccountToken") || !strings.Contains(string(irsa), `"name":"settings"`) {
		t.Errorf("projected token not replaced: %s", irsa)
	}
	meta := dep["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)
	ann, lbl := meta["annotations"].(map[string]any), meta["labels"].(map[string]any)
	if len(ann) != 1 || ann["prometheus.io/scrape"] != "true" || lbl["azure.workload.identity/use"] != nil || lbl["app"] != "support" {
		t.Errorf("annotations/labels not stripped: %v %v", ann, lbl)
	}
	notes := strings.Join(inst.Notes, "\n")
	for _, n := range []string{"vault.hashicorp.com/agent-inject", "3 ConfigMap values replaced", `SecretProviderClass "missing"`} {
		if !strings.Contains(notes, n) {
			t.Errorf("notes lack %q:\n%s", n, notes)
		}
	}
	cm := f.posts["/api/v1/namespaces/"+ns+"/configmaps"][0]["data"].(map[string]any)
	if cm["LOG_FORMAT"] != "json" || !strings.Contains(cm["app.yaml"].(string), "level: debug") || !strings.Contains(cm["app.yaml"].(string), "sk-proj-") {
		t.Errorf("configmap copy: %v", cm)
	}

	np := f.posts["/apis/networking.k8s.io/v1/namespaces/"+ns+"/networkpolicies"]
	if len(np) != 1 {
		t.Fatal("no NetworkPolicy")
	}
	npJSON, _ := json.Marshal(np[0])
	for _, s := range []string{`"10.0.0.0/8"`, `"1.2.3.4/32"`, `"Egress"`} {
		if !strings.Contains(string(npJSON), s) {
			t.Errorf("NetworkPolicy missing %s: %s", s, npJSON)
		}
	}
	if strings.Contains(string(npJSON), "openai") {
		t.Error("hostname leaked into NetworkPolicy")
	}
	if nsl, _ := json.Marshal(f.posts["/api/v1/namespaces"]); !strings.Contains(string(nsl), `"`+twinNSLabel+`":"true"`) {
		t.Errorf("twin namespace not labelled for the reaper: %s", nsl)
	}
	if strings.Contains(string(depJSON(f, ns)), "HOLDFAST") {
		t.Error("a HOLDFAST_* variable tells the twin it is under test")
	}
	if len(f.posts["/api/v1/namespaces/"+ns+"/services"]) != 1 {
		t.Fatal("no Service")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // teardown must survive a cancelled run context
	if err := inst.Teardown(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.deletes) != 1 || !strings.HasPrefix(f.deletes[0], "/api/v1/namespaces/"+ns+"?propagationPolicy=Background") {
		t.Fatalf("deletes: %v", f.deletes)
	}
}

func TestProvisionFailureDeletesNamespace(t *testing.T) {
	f := &fake{posts: map[string][]map[string]any{}, failOn: "/deployments"}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()

	if _, err := (Provider{}).Provision(context.Background(), request(srv.URL)); err == nil || !strings.Contains(err.Error(), "create deployment") {
		t.Fatalf("err = %v", err)
	}
	if len(f.deletes) != 1 || !strings.HasPrefix(f.deletes[0], "/api/v1/namespaces/support-agent-") {
		t.Fatalf("namespace not deleted: %v", f.deletes)
	}
}

func TestLooksSecret(t *testing.T) {
	for _, c := range []struct {
		name, value string
		want        bool
	}{
		{"OPENAI_API_KEY", "anything", true},
		{"DATABASE_URL", "postgres://app:pw@db:5432/x", true},
		{"UPSTREAM", "postgres://app:pw@db:5432/x", true},
		{"SLACK", "xoxb-123", true},
		{"LOG_LEVEL", "debug", false},
		{"MODEL", "gpt-4.1", false},
		{"API_KEY", "", false},
	} {
		if got := looksSecret(c.name, c.value); got != c.want {
			t.Errorf("looksSecret(%s, %s) = %v", c.name, c.value, got)
		}
	}
}

func TestSPCFiles(t *testing.T) {
	for name, c := range map[string]struct {
		params obj
		want   []string
	}{
		"vault": {obj{"objects": "- objectName: db-password\n  secretPath: secret/data/db\n  secretKey: password\n"}, []string{"db-password"}},
		"aws": {obj{"objects": "- objectName: prod/llm\n  objectType: secretsmanager\n  jmesPath:\n    - path: openai\n      objectAlias: openai-key\n- objectName: MyParam\n  objectType: ssmparameter\n  objectAlias: param\n"},
			[]string{"openai-key", "param", "prod/llm"}},
		"azure": {obj{"objects": "array:\n  - |\n    objectName: storage-conn\n    objectType: secret\n  - |\n    objectName: tls\n    objectType: cert\n    objectAlias: ../../etc/tls.pem\n"},
			[]string{"etc/tls.pem", "storage-conn"}},
		"gcp": {obj{"secrets": "- resourceName: projects/p/secrets/llm/versions/latest\n  path: llm.txt\n- resourceName: projects/p/secrets/db/versions/1\n  fileName: db.txt\n"},
			[]string{"db.txt", "llm.txt"}},
		"broken": {obj{"objects": "{{not yaml"}, nil},
	} {
		if got := spcFiles(c.params); strings.Join(got, ",") != strings.Join(c.want, ",") {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestStripMetaKeepOption(t *testing.T) {
	ann := obj{"sidecar.istio.io/inject": "true", "vault.hashicorp.com/agent-inject": "true", "example.com/team": "ai"}
	a, _, dropped := stripMeta(ann, obj{"sidecar.istio.io/inject": "true"}, []string{"sidecar.istio.io/inject", "vault.hashicorp.com/", "example.com/"})
	if len(a) != 2 || a["vault.hashicorp.com/agent-inject"] != nil || len(dropped) != 1 {
		t.Fatalf("kept %v, dropped %v", a, dropped)
	}
}

func TestReap(t *testing.T) {
	now := time.Now()
	owner := dns1123(sandbox.Owner(), 63)
	exp := func(d time.Duration) string { return strconv.FormatInt(now.Add(d).Unix(), 10) }
	items := []map[string]any{
		{"name": "hf-twin-mine-done", "labels": map[string]string{"holdfast.dev/run-id": "mine-done", ownerLabel: owner, expiresLabel: exp(time.Hour)}},
		{"name": "hf-twin-mine-running", "labels": map[string]string{"holdfast.dev/run-id": "mine-running", ownerLabel: owner, expiresLabel: exp(time.Hour)}},
		{"name": "hf-twin-other-fresh", "labels": map[string]string{"holdfast.dev/run-id": "other-fresh", ownerLabel: "other", expiresLabel: exp(time.Hour)}},
		{"name": "hf-twin-other-expired", "labels": map[string]string{"holdfast.dev/run-id": "other-expired", ownerLabel: "other", expiresLabel: exp(-time.Minute)}},
		{"name": "hf-twin-legacy", "labels": map[string]string{"holdfast.dev/run-id": "legacy"}, "creationTimestamp": now.Add(-7 * time.Hour).Format(time.RFC3339)},
		{"name": "prod-payments", "labels": map[string]string{"holdfast.dev/run-id": "x", expiresLabel: exp(-time.Hour)}},
	}
	var deletes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			if !strings.Contains(r.URL.RawQuery, "managed-by%3Dholdfast") {
				t.Errorf("unlabelled list: %s", r.URL.RawQuery)
			}
			var list []any
			for _, it := range items {
				list = append(list, map[string]any{"metadata": it})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"items": list})
		case http.MethodDelete:
			deletes = append(deletes, strings.TrimPrefix(r.URL.Path, "/api/v1/namespaces/"))
		}
	}))
	defer srv.Close()
	c, err := newClient(integration.Env{Config: map[string]string{"api_server": srv.URL}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := reap(context.Background(), c, sandbox.ReapPolicy{Active: []string{"Mine-Running"}, Owner: sandbox.Owner()})
	if err != nil || strings.Join(got, ",") != "hf-twin-mine-done,hf-twin-other-expired,hf-twin-legacy" || strings.Join(deletes, ",") != strings.Join(got, ",") {
		t.Fatalf("reaped %v (deletes %v), err %v", got, deletes, err)
	}
	deletes = nil
	if got, _ := reap(context.Background(), c, sandbox.ReapPolicy{All: true}); len(got) != 5 {
		t.Fatalf("halt reaps every twin, never other namespaces: %v", got)
	}
}

// A full network policy becomes NetworkPolicy ports and excepts, plus a CiliumNetworkPolicy for names when Cilium is there.
func TestProvisionTwinNetworkPolicy(t *testing.T) {
	pol := &netpolicy.Policy{Rules: []netpolicy.Rule{{Action: "allow", CIDR: "10.20.0.0/16", Port: 5432, Protocol: "tcp"},
		{Action: "allow", Host: "*.payments.example.com", Port: 443}}}
	for _, cilium := range []bool{false, true} {
		f := &fake{posts: map[string][]map[string]any{}, cilium: cilium}
		srv := httptest.NewServer(f.handler(t))
		req := request(srv.URL)
		req.Policy, req.EgressAllow = pol, pol.AllowList()
		inst, err := Provider{}.Provision(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		ns := inst.Namespace
		npJSON, _ := json.Marshal(f.posts["/apis/networking.k8s.io/v1/namespaces/"+ns+"/networkpolicies"])
		if !strings.Contains(string(npJSON), `"port":5432`) || !strings.Contains(string(npJSON), "holdfast") {
			t.Errorf("NetworkPolicy lacks the policy's port or runner namespace: %s", npJSON)
		}
		cnp := f.posts["/apis/cilium.io/v2/namespaces/"+ns+"/ciliumnetworkpolicies"]
		if cilium != (len(cnp) == 1) || cilium != (inst.Meta["netpol"] == "cilium") {
			t.Errorf("cilium=%v: %d CiliumNetworkPolicies, meta %q", cilium, len(cnp), inst.Meta["netpol"])
		}
		if cilium {
			b, _ := json.Marshal(cnp[0])
			if !strings.Contains(string(b), `"matchPattern":"*.payments.example.com"`) {
				t.Errorf("FQDN rule missing: %s", b)
			}
		}
		_ = inst.Teardown(context.Background())
		srv.Close()
	}
}

func depJSON(f *fake, ns string) []byte {
	b, _ := json.Marshal(f.posts["/apis/apps/v1/namespaces/"+ns+"/deployments"])
	return b
}

// Every egress rule of a twin stays off the node's metadata and credential endpoints, whatever the allow-list says;
// a DNS-only rule is left alone (NodeLocal DNSCache listens on link-local).
func TestFenceMetadata(t *testing.T) {
	in := []any{
		obj{"ports": []any{obj{"protocol": "UDP", "port": 53}}},
		obj{"ports": []any{obj{"protocol": "TCP", "port": 443}}},
		obj{"to": []any{obj{"ipBlock": obj{"cidr": "0.0.0.0/0"}}, obj{"ipBlock": obj{"cidr": "169.254.169.254/32"}}, obj{"namespaceSelector": obj{}}}},
		obj{"to": []any{obj{"ipBlock": obj{"cidr": "::/0", "except": []any{"2001:db8::/32"}}}}},
		obj{"to": []any{obj{"ipBlock": obj{"cidr": "169.254.0.0/16"}}}},
		obj{"to": []any{obj{"ipBlock": obj{"cidr": "10.0.0.0/8"}}}},
	}
	out, _ := json.Marshal(fenceMetadata(in))
	want := `[{"ports":[{"port":53,"protocol":"UDP"}]},` +
		`{"ports":[{"port":443,"protocol":"TCP"}],"to":[{"ipBlock":{"cidr":"0.0.0.0/0","except":["169.254.0.0/16"]}},{"ipBlock":{"cidr":"::/0","except":["fe80::/10","fd00:ec2::/32"]}}]},` +
		`{"to":[{"ipBlock":{"cidr":"0.0.0.0/0","except":["169.254.0.0/16"]}},{"namespaceSelector":{}}]},` +
		`{"to":[{"ipBlock":{"cidr":"::/0","except":["2001:db8::/32","fe80::/10","fd00:ec2::/32"]}}]},` +
		`{"to":[{"ipBlock":{"cidr":"10.0.0.0/8"}}]}]`
	if string(out) != want {
		t.Fatalf("got  %s\nwant %s", out, want)
	}
}

// The reaper deletes twin namespaces by their label (neutral names) and still knows the old hf-twin-* ones; a
// namespace with Holdfast's labels but neither marker is never touched.
func TestReapByTwinLabel(t *testing.T) {
	var deletes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletes = append(deletes, r.URL.Path)
			return
		}
		exp := strconv.FormatInt(time.Now().Add(-time.Minute).Unix(), 10)
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{
			map[string]any{"metadata": map[string]any{"name": "support-agent-x7k2q", "labels": map[string]string{"holdfast.dev/run-id": "a", expiresLabel: exp, twinNSLabel: "true"}}},
			map[string]any{"metadata": map[string]any{"name": "hf-twin-b", "labels": map[string]string{"holdfast.dev/run-id": "b", expiresLabel: exp}}},
			map[string]any{"metadata": map[string]any{"name": "payments", "labels": map[string]string{"holdfast.dev/run-id": "c", expiresLabel: exp}}},
		}})
	}))
	defer srv.Close()
	c, err := newClient(integration.Env{Config: map[string]string{"api_server": srv.URL, "token": "t"}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := reap(context.Background(), c, sandbox.ReapPolicy{Owner: "me"})
	if err != nil || strings.Join(got, ",") != "support-agent-x7k2q,hf-twin-b" {
		t.Fatalf("reaped %v, %v (deletes %v)", got, err, deletes)
	}
}
