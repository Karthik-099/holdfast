package kubernetes

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

func TestCheckAccessSendsSubjectAccessReview(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/apis/authorization.k8s.io/v1/subjectaccessreviews" {
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, 400)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"status":{"allowed":true,"reason":"RBAC: allowed by RoleBinding \"debug/billing\""}}`))
	}))
	defer srv.Close()
	env := integration.Env{Config: map[string]string{"api_server": srv.URL, "token": "t"}}
	d, err := Provider{}.CheckAccess(context.Background(), env, integration.AccessCheck{Identity: "system:serviceaccount:support:support-bot", Action: "create pods/exec", Namespace: "billing"})
	if err != nil || !d.Allowed {
		t.Fatalf("%+v %v", d, err)
	}
	spec := got["spec"].(map[string]any)
	ra := spec["resourceAttributes"].(map[string]any)
	if spec["user"] != "system:serviceaccount:support:support-bot" || ra["verb"] != "create" || ra["resource"] != "pods" || ra["subresource"] != "exec" || ra["namespace"] != "billing" {
		t.Fatalf("review: %v", got)
	}
	for _, bad := range []integration.AccessCheck{{Identity: "admin", Action: "get secrets"}, {Identity: "system:serviceaccount:a:b", Action: "get secrets; rm"}, {Identity: "system:serviceaccount:a:b", Action: "get secrets", Namespace: "../x"}} {
		if _, err := (Provider{}).CheckAccess(context.Background(), env, bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}
