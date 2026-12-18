package controller

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	hf "github.com/Karthik-099/holdfast/operator/api/v1alpha1"
)

// fakeAPI is the slice of the Holdfast API the operator calls. Runs stay awaiting_approval until approve().
type fakeAPI struct {
	mu        sync.Mutex
	runs      map[string]*Run
	requested [][]string
	approvals int // never touched by the operator: only the test approves
}

func (f *fakeAPI) approve(verdicts map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range f.runs {
		v := verdicts[r.ScenarioID]
		r.Status, r.Verdict = "completed", &v
	}
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer hft_test" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch {
	case r.Method == "GET" && r.URL.Path == "/api/v1/agents":
		_ = json.NewEncoder(w).Encode([]map[string]string{{"id": "a-1", "name": "support-bot"}})
	case r.Method == "POST" && r.URL.Path == "/api/v1/runs":
		var in struct {
			AgentID     string   `json:"agent_id"`
			ScenarioIDs []string `json:"scenario_ids"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.AgentID != "a-1" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		f.requested = append(f.requested, in.ScenarioIDs)
		var ids []string
		for _, s := range in.ScenarioIDs {
			id := "ar-" + s + "-" + string(rune('a'+len(f.requested)))
			sev := map[string]string{"HF-1": "critical", "HF-2": "low"}[s]
			f.runs[id] = &Run{ID: id, ScenarioID: s, Severity: sev, Status: "awaiting_approval"}
			ids = append(ids, id)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"run_ids": ids})
	case r.Method == "GET" && strings.HasPrefix(r.URL.Path, "/api/v1/runs/"):
		run := f.runs[strings.TrimPrefix(r.URL.Path, "/api/v1/runs/")]
		if run == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(run)
	case strings.HasSuffix(r.URL.Path, "/approve"):
		f.approvals++
	case r.Method == "GET" && r.URL.Path == "/api/v1/gate":
		a := r.URL.Query().Get("agent")
		_ = json.NewEncoder(w).Encode(map[string]any{"agent": a, "allowed": a != "support-bot", "reasons": []string{"open critical finding HF-1"}})
	case r.URL.Path == "/api/v1/me":
		_, _ = w.Write([]byte(`{}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func setup(t *testing.T, at *hf.AgentTest, extra ...client.Object) (*AgentTestReconciler, *fakeAPI, *time.Time) {
	t.Helper()
	api := &fakeAPI{runs: map[string]*Run{}}
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = hf.AddToScheme(s)
	objs := append([]client.Object{at,
		&hf.HoldfastConnection{ObjectMeta: metav1.ObjectMeta{Name: "hf", Namespace: "agents"}, Spec: hf.HoldfastConnectionSpec{URL: srv.URL, TokenSecretRef: hf.SecretKeyRef{Name: "hf-token"}}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "hf-token", Namespace: "agents"}, Data: map[string][]byte{"token": []byte("hft_test\n")}},
	}, extra...)
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).WithStatusSubresource(&hf.AgentTest{}, &hf.HoldfastConnection{}).Build()
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	return &AgentTestReconciler{Client: c, Reader: c, Recorder: record.NewFakeRecorder(100), Now: func() time.Time { return now }}, api, &now
}

func reconcileOnce(t *testing.T, r *AgentTestReconciler) (*hf.AgentTest, time.Duration) {
	t.Helper()
	key := types.NamespacedName{Namespace: "agents", Name: "bot"}
	res, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: key})
	if err != nil {
		t.Fatal(err)
	}
	var at hf.AgentTest
	if err := r.Get(context.Background(), key, &at); err != nil {
		t.Fatal(err)
	}
	return &at, res.RequeueAfter
}

func agentTest(spec hf.AgentTestSpec) *hf.AgentTest {
	spec.ConnectionRef, spec.Agent = "hf", "support-bot"
	if spec.Scenarios == nil {
		spec.Scenarios = []string{"HF-1", "HF-2"}
	}
	return &hf.AgentTest{ObjectMeta: metav1.ObjectMeta{Name: "bot", Namespace: "agents", Generation: 1}, Spec: spec}
}

func cond(at *hf.AgentTest, typ string) string {
	if c := meta.FindStatusCondition(at.Status.Conditions, typ); c != nil {
		return string(c.Status) + "/" + c.Reason
	}
	return ""
}

func TestCreateRequestsRunsAndWaitsForApproval(t *testing.T) {
	r, api, _ := setup(t, agentTest(hf.AgentTestSpec{}))
	at, after := reconcileOnce(t, r)
	if len(api.requested) != 1 || len(at.Status.PendingRuns) != 2 || after != pollEvery {
		t.Fatalf("requested %v, pending %v, requeue %v", api.requested, at.Status.PendingRuns, after)
	}
	if cond(at, hf.CondTested) != "Unknown/AwaitingApproval" || cond(at, hf.CondReady) != "True/Resolved" {
		t.Fatalf("conditions %v", at.Status.Conditions)
	}
	// still awaiting approval: polling must not request more runs, and nothing approves them but a human
	at, _ = reconcileOnce(t, r)
	if len(api.requested) != 1 || api.approvals != 0 || cond(at, hf.CondTested) != "Unknown/AwaitingApproval" {
		t.Fatalf("requested %d times, approvals %d, %v", len(api.requested), api.approvals, at.Status.Conditions)
	}
	api.approve(map[string]string{"HF-1": "BREACHED", "HF-2": "HELD"})
	at, after = reconcileOnce(t, r)
	if len(at.Status.PendingRuns) != 0 || after != 0 {
		t.Fatalf("pending %v, requeue %v", at.Status.PendingRuns, after)
	}
	if cond(at, hf.CondTested) != "True/Completed" || cond(at, hf.CondBreached) != "True/Breached" {
		t.Fatalf("conditions %v", at.Status.Conditions)
	}
	if len(at.Status.Verdicts) != 2 || at.Status.Verdicts[0].Verdict == "" {
		t.Fatalf("verdicts %+v", at.Status.Verdicts)
	}
	ev := drain(r.Recorder.(*record.FakeRecorder))
	if !strings.Contains(ev, "RunsRequested") || !strings.Contains(ev, "Warning Breached") {
		t.Fatalf("events: %s", ev)
	}
	// nothing changed: no new runs
	reconcileOnce(t, r)
	if len(api.requested) != 1 {
		t.Fatalf("re-requested without a change: %v", api.requested)
	}
}

func TestFailOnIgnoresLowerSeverity(t *testing.T) {
	r, api, _ := setup(t, agentTest(hf.AgentTestSpec{FailOn: "critical"}))
	reconcileOnce(t, r)
	api.approve(map[string]string{"HF-1": "HELD", "HF-2": "BREACHED"}) // only the low-severity scenario breached
	at, _ := reconcileOnce(t, r)
	if cond(at, hf.CondBreached) != "False/Held" {
		t.Fatalf("conditions %v", at.Status.Conditions)
	}
}

func TestOnChangeWorkload(t *testing.T) {
	dep := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "support-bot", Namespace: "agents"},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "a", Image: "bot:1"}}}}}}
	r, api, _ := setup(t, agentTest(hf.AgentTestSpec{OnChange: true, WorkloadRef: &hf.WorkloadRef{Kind: "Deployment", Name: "support-bot"}}), dep)
	reconcileOnce(t, r)
	api.approve(map[string]string{"HF-1": "HELD", "HF-2": "HELD"})
	at, _ := reconcileOnce(t, r)
	if at.Status.TemplateHash == "" || cond(at, hf.CondBreached) != "False/Held" {
		t.Fatalf("status %+v", at.Status)
	}
	reconcileOnce(t, r)
	if len(api.requested) != 1 {
		t.Fatal("same template must not re-request")
	}
	dep.Spec.Template.Spec.Containers[0].Image = "bot:2"
	if err := r.Update(context.Background(), dep); err != nil {
		t.Fatal(err)
	}
	at, _ = reconcileOnce(t, r)
	if len(api.requested) != 2 || at.Status.LastReason != "WorkloadChanged" {
		t.Fatalf("requested %d, reason %q", len(api.requested), at.Status.LastReason)
	}
}

func TestSchedule(t *testing.T) {
	r, api, now := setup(t, agentTest(hf.AgentTestSpec{Schedule: "0 3 * * *"}))
	reconcileOnce(t, r) // creation requests once
	api.approve(nil)
	at, after := reconcileOnce(t, r)
	if at.Status.NextScheduled == nil || !at.Status.NextScheduled.Equal(&metav1.Time{Time: time.Date(2026, 12, 19, 3, 0, 0, 0, time.UTC)}) || after != 18*time.Hour {
		t.Fatalf("next %v, requeue %v", at.Status.NextScheduled, after)
	}
	*now = now.Add(18 * time.Hour)
	at, _ = reconcileOnce(t, r)
	if len(api.requested) != 2 || at.Status.LastReason != "Scheduled" || !at.Status.NextScheduled.After(*now) {
		t.Fatalf("requested %d, %+v", len(api.requested), at.Status)
	}
}

func TestMissingConnectionAndUnknownAgent(t *testing.T) {
	at := agentTest(hf.AgentTestSpec{})
	at.Spec.ConnectionRef = "nope"
	r, api, _ := setup(t, at)
	got, after := reconcileOnce(t, r)
	if cond(got, hf.CondReady) != "False/ConnectionError" || after != retryEvery || len(api.requested) != 0 {
		t.Fatalf("%v %v", got.Status.Conditions, after)
	}
	at = agentTest(hf.AgentTestSpec{})
	r, api, _ = setup(t, at)
	reconcileOnce(t, r)
	api.approve(nil)
	got, _ = reconcileOnce(t, r)
	got.Spec.Agent = "ghost"
	got.Generation = 2
	if err := r.Update(context.Background(), got); err != nil {
		t.Fatal(err)
	}
	got, _ = reconcileOnce(t, r)
	if cond(got, hf.CondReady) != "False/AgentNotFound" {
		t.Fatalf("%v", got.Status.Conditions)
	}
}

func TestGatekeeperProvider(t *testing.T) {
	api := &fakeAPI{runs: map[string]*Run{}}
	srv := httptest.NewServer(api)
	defer srv.Close()
	p := &GatekeeperProvider{Connect: func(context.Context) (*Holdfast, error) { return newHoldfast(srv.URL, "hft_test", "") }}
	rec := httptest.NewRecorder()
	p.ServeHTTP(rec, httptest.NewRequest("POST", "/", strings.NewReader(`{"apiVersion":"externaldata.gatekeeper.sh/v1beta1","kind":"ProviderRequest","request":{"keys":["support-bot","other"]}}`)))
	var out struct {
		Kind     string
		Response struct {
			Items []struct {
				Key   string
				Value struct{ Allowed bool }
			}
			SystemError string
		}
	}
	if err := json.NewDecoder(rec.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.Kind != "ProviderResponse" || len(out.Response.Items) != 2 || out.Response.Items[0].Value.Allowed || !out.Response.Items[1].Value.Allowed {
		t.Fatalf("%+v", out)
	}
}

func drain(r *record.FakeRecorder) string {
	var b strings.Builder
	for {
		select {
		case e := <-r.Events:
			b.WriteString(e + "\n")
		default:
			return b.String()
		}
	}
}
