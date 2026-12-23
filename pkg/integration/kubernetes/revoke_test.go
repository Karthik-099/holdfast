package kubernetes

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// fakeSAAPI is a Kubernetes API with Deployment prod/support-bot running as ServiceAccount support-bot-sa.
type fakeSAAPI struct {
	mu       sync.Mutex
	sa       map[string]any // nil: deleted
	uid      int
	patched  string
	failPOST bool
	deny     map[string]bool // "verb resource" the SelfSubjectAccessReview denies
	writes   []string
}

func (f *fakeSAAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, _ := io.ReadAll(r.Body)
	if r.Method != "GET" && !strings.Contains(r.URL.Path, "selfsubjectaccessreviews") {
		f.writes = append(f.writes, r.Method+" "+r.URL.Path)
	}
	notFound := func() { http.Error(w, `{"reason":"NotFound"}`, http.StatusNotFound) }
	const sa = "/api/v1/namespaces/prod/serviceaccounts/support-bot-sa"
	switch {
	case r.URL.Path == "/apis/apps/v1/namespaces/prod/deployments/support-bot" && r.Method == "GET":
		_, _ = w.Write([]byte(`{"spec":{"template":{"spec":{"serviceAccountName":"support-bot-sa"}}}}`))
	case r.URL.Path == "/apis/apps/v1/namespaces/prod/deployments/support-bot" && r.Method == "PATCH":
		f.patched = string(b)
		_, _ = w.Write([]byte(`{}`))
	case r.URL.Path == sa && r.Method == "GET":
		if f.sa == nil {
			notFound()
			return
		}
		_ = json.NewEncoder(w).Encode(f.sa)
	case r.URL.Path == sa && r.Method == "DELETE":
		var opt struct{ Preconditions struct{ UID string } }
		_ = json.Unmarshal(b, &opt)
		if f.sa == nil || opt.Preconditions.UID != f.sa["metadata"].(map[string]any)["uid"] {
			http.Error(w, `{"reason":"Conflict"}`, http.StatusConflict)
			return
		}
		f.sa = nil
		_, _ = w.Write([]byte(`{}`))
	case r.URL.Path == "/api/v1/namespaces/prod/serviceaccounts" && r.Method == "POST":
		if f.failPOST {
			http.Error(w, `{"reason":"Forbidden"}`, http.StatusForbidden)
			return
		}
		var obj map[string]any
		_ = json.Unmarshal(b, &obj)
		f.uid++
		obj["metadata"].(map[string]any)["uid"] = "uid-" + string(rune('0'+f.uid))
		f.sa = obj
		_ = json.NewEncoder(w).Encode(obj)
	case r.URL.Path == "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews":
		var in struct {
			Spec struct {
				ResourceAttributes struct{ Namespace, Verb, Resource string }
			}
		}
		_ = json.Unmarshal(b, &in)
		a := in.Spec.ResourceAttributes
		allowed := a.Namespace == "prod" && !f.deny[a.Verb+" "+a.Resource]
		_, _ = w.Write([]byte(`{"status":{"allowed":` + map[bool]string{true: "true", false: "false"}[allowed] + `}}`))
	default:
		http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusBadRequest)
	}
}

func saFake() *fakeSAAPI {
	return &fakeSAAPI{deny: map[string]bool{}, uid: 0,
		sa: map[string]any{"metadata": map[string]any{"name": "support-bot-sa", "namespace": "prod", "uid": "uid-0", "labels": map[string]any{"team": "support"}},
			"imagePullSecrets": []any{map[string]any{"name": "registry"}}, "automountServiceAccountToken": false}}
}

func saJob(api string) (integration.Env, integration.Containment) {
	return integration.Env{Config: map[string]string{"api_server": api, "token": "t"}}, integration.Containment{Action: "rotate_sa_token",
		Target: integration.Target{Kind: "k8s-deployment", Attributes: map[string]any{"namespace": "prod", "workload": "support-bot", "kind": "deployment"}}}
}

func TestRotateSAToken(t *testing.T) {
	f := saFake()
	srv := httptest.NewServer(f)
	defer srv.Close()
	env, job := saJob(srv.URL)
	prev, err := Provider{}.Contain(t.Context(), env, job)
	if err != nil {
		t.Fatal(err)
	}
	md := f.sa["metadata"].(map[string]any)
	if md["uid"] == "uid-0" || md["labels"].(map[string]any)["team"] != "support" || f.sa["automountServiceAccountToken"] != false || f.sa["imagePullSecrets"] == nil {
		t.Fatalf("recreated service account: %v", f.sa)
	}
	for _, w := range f.writes {
		if strings.Contains(w, "/secrets") {
			t.Fatalf("the runner touched Secrets (deleting the account is enough): %v", f.writes)
		}
	}
	if _, irsa := prev["aws_role_arn"]; irsa {
		t.Fatalf("no IRSA annotation, yet a role was reported: %v", prev)
	}
	if !strings.Contains(f.patched, restartAnnotation) || prev["old_uid"] != "uid-0" || prev["new_uid"] != md["uid"] || prev["restarted_at"] == nil {
		t.Fatalf("restart %q, previous %v", f.patched, prev)
	}
	// restore has nothing to undo while the account exists
	job.Previous = prev
	n := len(f.writes)
	if err := (Provider{}).Restore(t.Context(), env, job); err != nil || len(f.writes) != n {
		t.Fatalf("restore: %v %v", err, f.writes[n:])
	}
}

// A rotation that deleted the account but could not recreate it fails, keeping what restore needs to recreate it.
func TestRotateSATokenPartialFailure(t *testing.T) {
	f := saFake()
	f.failPOST = true
	srv := httptest.NewServer(f)
	defer srv.Close()
	env, job := saJob(srv.URL)
	prev, err := Provider{}.Contain(t.Context(), env, job)
	if err == nil || prev == nil || f.sa != nil {
		t.Fatalf("partial rotation: %v %v %v", prev, err, f.sa)
	}
	b, _ := json.Marshal(prev)
	_ = json.Unmarshal(b, &job.Previous)
	f.failPOST = false
	if err := (Provider{}).Restore(t.Context(), env, job); err != nil || f.sa == nil || f.sa["metadata"].(map[string]any)["labels"] == nil {
		t.Fatalf("restore: %v %v", err, f.sa)
	}
}

func TestRotateSATokenDryRunAndRefusals(t *testing.T) {
	f := saFake()
	srv := httptest.NewServer(f)
	defer srv.Close()
	env, job := saJob(srv.URL)
	job.DryRun = true
	out, err := Provider{}.Contain(t.Context(), env, job)
	if err != nil || out["dry_run"] != true || out["service_account"] != "support-bot-sa" {
		t.Fatalf("dry run: %v %v", out, err)
	}
	f.deny["patch deployments"] = true
	if _, err := (Provider{}).Contain(t.Context(), env, job); err == nil || !strings.Contains(err.Error(), "patch deployments") {
		t.Fatalf("missing permission not reported: %v", err)
	}
	if len(f.writes) != 0 {
		t.Fatalf("dry run wrote: %v", f.writes)
	}
	if _, err := (Provider{}).Contain(t.Context(), env, integration.Containment{Action: "scale_to_zero", Target: job.Target, DryRun: true}); err == nil {
		t.Fatal("dry run of scale_to_zero accepted")
	}

	// the namespace's default service account is never recreated
	def := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			t.Errorf("write to the API: %s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"spec":{"template":{"spec":{}}}}`))
	}))
	defer def.Close()
	env, job = saJob(def.URL)
	if _, err := (Provider{}).Contain(t.Context(), env, job); err == nil || !strings.Contains(err.Error(), "default ServiceAccount") {
		t.Fatalf("default service account: %v", err)
	}
}

// A ServiceAccount linked to an AWS role (IRSA) is reported, so the role's sessions get revoked too.
func TestRotateSATokenReportsIRSARole(t *testing.T) {
	f := saFake()
	f.sa["metadata"].(map[string]any)["annotations"] = map[string]any{irsaAnnotation: "arn:aws:iam::111122223333:role/support-bot-role"}
	srv := httptest.NewServer(f)
	defer srv.Close()
	env, job := saJob(srv.URL)
	job.DryRun = true
	out, err := Provider{}.Contain(t.Context(), env, job)
	if err != nil || out["aws_role_arn"] != "arn:aws:iam::111122223333:role/support-bot-role" {
		t.Fatalf("dry run: %v %v", out, err)
	}
	job.DryRun = false
	prev, err := Provider{}.Contain(t.Context(), env, job)
	if err != nil || prev["aws_role_arn"] != "arn:aws:iam::111122223333:role/support-bot-role" {
		t.Fatalf("rotation: %v %v", prev, err)
	}
	if f.sa["metadata"].(map[string]any)["annotations"].(map[string]any)[irsaAnnotation] == nil {
		t.Fatal("the IRSA annotation was not kept on the recreated account")
	}
}
