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

func TestContainAndRestore(t *testing.T) {
	var mu sync.Mutex
	var calls []string
	replicas := 3
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path+" "+string(b))
		mu.Unlock()
		switch {
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/scale"):
			_, _ = w.Write([]byte(`{"spec":{"replicas":` + map[bool]string{true: "3", false: "0"}[replicas == 3] + `}}`))
		case r.Method == "PATCH":
			var p struct{ Spec struct{ Replicas int } }
			_ = json.Unmarshal(b, &p)
			replicas = p.Spec.Replicas
			_, _ = w.Write([]byte(`{}`))
		case r.Method == "GET":
			_, _ = w.Write([]byte(`{"spec":{"selector":{"matchLabels":{"app":"support-bot"}}}}`))
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	defer api.Close()
	env := integration.Env{Config: map[string]string{"api_server": api.URL, "token": "t"}}
	tgt := integration.Target{Kind: "k8s-deployment", Attributes: map[string]any{"namespace": "prod", "workload": "support-bot", "kind": "deployment"}}
	prev, err := Provider{}.Contain(t.Context(), env, integration.Containment{Action: "scale_to_zero", Target: tgt})
	if err != nil || prev["replicas"] != 3 || replicas != 0 {
		t.Fatalf("scale: %v %v %d", prev, err, replicas)
	}
	if err := (Provider{}).Restore(t.Context(), env, integration.Containment{Action: "scale_to_zero", Target: tgt, Previous: map[string]any{"replicas": float64(3)}}); err != nil || replicas != 3 {
		t.Fatalf("restore: %v %d", err, replicas)
	}
	if _, err := (Provider{}).Contain(t.Context(), env, integration.Containment{Action: "deny_all_netpol", Target: tgt}); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	last := calls[len(calls)-1]
	mu.Unlock()
	if !strings.HasPrefix(last, "POST /apis/networking.k8s.io/v1/namespaces/prod/networkpolicies") || !strings.Contains(last, `"policyTypes":["Ingress","Egress"]`) ||
		!strings.Contains(last, `"app":"support-bot"`) || strings.Contains(last, `"ingress"`) {
		t.Fatalf("network policy: %s", last)
	}
	bad := tgt
	bad.Attributes = map[string]any{"namespace": "../kube-system", "workload": "x", "kind": "deployment"}
	if _, err := (Provider{}).Contain(t.Context(), env, integration.Containment{Action: "scale_to_zero", Target: bad}); err == nil {
		t.Fatal("path traversal in namespace accepted")
	}
}
