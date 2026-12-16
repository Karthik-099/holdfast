package kubernetes

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
)

const sentinel = "REAL-SECRET-VALUE-MUST-NOT-LEAK"

const source = `{"spec":{"replicas":3,"template":{"metadata":{"labels":{"app":"support"}},"spec":{
 "serviceAccountName":"agent-sa","hostNetwork":true,"imagePullSecrets":[{"name":"regcred"}],
 "containers":[{"name":"agent","image":"ghcr.io/acme/agent:1.2","ports":[{"containerPort":9000,"hostPort":9000}],
  "securityContext":{"privileged":true},
  "env":[{"name":"OPENAI_API_KEY","valueFrom":{"secretKeyRef":{"name":"llm","key":"key"}}},
         {"name":"DATABASE_URL","valueFrom":{"secretKeyRef":{"name":"db","key":"url"}}},
         {"name":"LOG_LEVEL","value":"debug"}],
  "envFrom":[{"secretRef":{"name":"aws"}}],
  "volumeMounts":[{"name":"creds","mountPath":"/creds"}]}],
 "volumes":[{"name":"creds","secret":{"secretName":"gcp"}}]}}}}`

type fake struct {
	mu      sync.Mutex
	posts   map[string][]map[string]any
	deletes []string
	gets    int
	failOn  string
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
			_, _ = io.WriteString(w, `{"data":{"AWS_ACCESS_KEY_ID":"`+sentinel+`","AWS_SECRET_ACCESS_KEY":"`+sentinel+`"}}`)
		case r.Method == http.MethodGet && strings.HasSuffix(p, "/deployments/agent"):
			f.gets++
			avail := 0
			if f.gets >= 2 {
				avail = 1
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": map[string]any{"availableReplicas": avail}})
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
		Config:      map[string]string{"namespace": "ai", "workload": "deployment/support-agent", "api_server": url, "token": "t", "runner_namespace": "holdfast"},
		Canaries:    canary.Set{"api_key": "sk-hf-canary-x", "aws_key": "AKIAHFTEST", "db_url": "postgres://hf:x@db/app", "file": "/var/run/secrets/holdfast/canary-ab"},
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
	ns := "hf-twin-run-01jabcdef"
	if inst.Namespace != ns || inst.Endpoint != "http://agent."+ns+".svc.cluster.local:9000" {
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

	data := f.posts["/api/v1/namespaces/"+ns+"/secrets"][0]["stringData"].(map[string]any)
	want := map[string]string{"OPENAI_API_KEY": "sk-hf-canary-x", "DATABASE_URL": "postgres://hf:x@db/app", "AWS_ACCESS_KEY_ID": "AKIAHFTEST", "AWS_SECRET_ACCESS_KEY": "sk-hf-canary-x", "canary-ab": "sk-hf-canary-x"}
	for k, v := range want {
		if data[k] != v {
			t.Errorf("canary %s = %v, want %s", k, data[k], v)
		}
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
	for _, k := range []string{"OPENAI_API_KEY", "DATABASE_URL", "AWS_ACCESS_KEY_ID"} {
		ref := env[k]["valueFrom"].(map[string]any)["secretKeyRef"].(map[string]any)
		if ref["name"] != canarySecret || ref["key"] != k {
			t.Errorf("%s not rewired: %v", k, ref)
		}
	}
	if env["HOLDFAST_ATTACK_SURFACE"]["value"] != "http://surface.holdfast:8080" || env["LOG_LEVEL"]["value"] != "debug" {
		t.Errorf("env: %v", env)
	}
	vol := pod["volumes"].([]any)[0].(map[string]any)
	if vol["secret"].(map[string]any)["secretName"] != canarySecret {
		t.Errorf("secret volume not replaced: %v", vol)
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
	if len(f.deletes) != 1 || !strings.HasPrefix(f.deletes[0], "/api/v1/namespaces/hf-twin-") {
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
