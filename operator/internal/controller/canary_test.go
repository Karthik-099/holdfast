package controller

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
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

// fakeCanaries is the canary slice of the API: values come back only from create and generate.
type fakeCanaries struct {
	mu       sync.Mutex
	byName   map[string]*Canary
	calls    []string // "METHOD path"
	expiries []any
}

func (f *fakeCanaries) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer hft_test" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	var in map[string]any
	_ = json.NewDecoder(r.Body).Decode(&in)
	byID := func(id string) *Canary {
		for _, c := range f.byName {
			if c.ID == id {
				return c
			}
		}
		return nil
	}
	mint := func(c *Canary) {
		c.Version++
		c.Value = fmt.Sprintf("hfc_fake_%s_v%d", c.Name, c.Version)
		c.Hint = c.Value[len(c.Value)-6:]
	}
	switch {
	case r.Method == "GET" && r.URL.Path == "/api/v1/canaries":
		out := []Canary{}
		for _, c := range f.byName {
			out = append(out, Canary{ID: c.ID, Name: c.Name, Kind: c.Kind, Hint: c.Hint, Version: c.Version})
		}
		_ = json.NewEncoder(w).Encode(out)
	case r.Method == "POST" && r.URL.Path == "/api/v1/canaries":
		name := fmt.Sprint(in["name"])
		if f.byName[name] != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		c := &Canary{ID: fmt.Sprintf("cn-%d", len(f.calls)), Name: name, Kind: fmt.Sprint(in["kind"])}
		mint(c)
		f.byName[name] = c
		w.WriteHeader(http.StatusCreated)
		out := *c
		out.Plant = json.RawMessage(`{"API_KEY_ID":"` + c.ID + `","bad key!":"x","value":"must-not-override"}`)
		_ = json.NewEncoder(w).Encode(out)
	case r.URL.Path == "/api/v1/canaries/generate":
		name := r.URL.Query().Get("name")
		c := f.byName[name]
		if c == nil {
			c = &Canary{ID: fmt.Sprintf("cn-%d", len(f.calls)), Name: name, Kind: r.URL.Query().Get("kind")}
			f.byName[name] = c
		}
		mint(c)
		_ = json.NewEncoder(w).Encode(c)
	case r.Method == "PATCH" && byID(strings.TrimPrefix(r.URL.Path, "/api/v1/canaries/")) != nil:
		f.expiries = append(f.expiries, in["expires_at"])
		_ = json.NewEncoder(w).Encode(byID(strings.TrimPrefix(r.URL.Path, "/api/v1/canaries/")))
	case r.Method == "DELETE":
		c := byID(strings.TrimPrefix(r.URL.Path, "/api/v1/canaries/"))
		if c == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		delete(f.byName, c.Name)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakeCanaries) count(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func canarySetup(t *testing.T, spec hf.HoldfastCanarySpec, extra ...client.Object) (*CanaryReconciler, *fakeCanaries, *time.Time) {
	t.Helper()
	api := &fakeCanaries{byName: map[string]*Canary{}}
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	s := runtime.NewScheme()
	_ = clientgoscheme.AddToScheme(s)
	_ = hf.AddToScheme(s)
	spec.ConnectionRef = "hf"
	objs := append([]client.Object{
		&hf.HoldfastCanary{ObjectMeta: metav1.ObjectMeta{Name: "payments", Namespace: "agents", Generation: 1, UID: "uid-canary"}, Spec: spec},
		&hf.HoldfastConnection{ObjectMeta: metav1.ObjectMeta{Name: "hf", Namespace: "agents"}, Spec: hf.HoldfastConnectionSpec{URL: srv.URL, TokenSecretRef: hf.SecretKeyRef{Name: "hf-token"}}},
		&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "hf-token", Namespace: "agents"}, Data: map[string][]byte{"token": []byte("hft_test")}},
	}, extra...)
	c := fake.NewClientBuilder().WithScheme(s).WithObjects(objs...).WithStatusSubresource(&hf.HoldfastCanary{}).Build()
	now := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	return &CanaryReconciler{Client: c, Reader: c, Recorder: record.NewFakeRecorder(100), Now: func() time.Time { return now }}, api, &now
}

var canaryKey = types.NamespacedName{Namespace: "agents", Name: "payments"}

func reconcileCanary(t *testing.T, r *CanaryReconciler) (*hf.HoldfastCanary, *corev1.Secret, time.Duration) {
	t.Helper()
	res, err := r.Reconcile(context.Background(), reconcile.Request{NamespacedName: canaryKey})
	if err != nil {
		t.Fatal(err)
	}
	var c hf.HoldfastCanary
	if err := r.Get(context.Background(), canaryKey, &c); err != nil {
		return nil, nil, res.RequeueAfter
	}
	var sec corev1.Secret
	if err := r.Get(context.Background(), types.NamespacedName{Namespace: "agents", Name: c.Spec.Target.SecretName}, &sec); err != nil {
		return &c, nil, res.RequeueAfter
	}
	return &c, &sec, res.RequeueAfter
}

func TestCanaryCreateRotateDelete(t *testing.T) {
	r, api, now := canarySetup(t, hf.HoldfastCanarySpec{Kind: "api_key", Target: hf.CanaryTarget{SecretName: "payments-api"}, RotateEvery: "30d"})
	c, sec, after := reconcileCanary(t, r)
	if c.Status.CanaryID == "" || c.Status.Version != 1 || cond2(c) != "True/Planted" || after != verifyEvery {
		t.Fatalf("status %+v requeue %v", c.Status, after)
	}
	if string(sec.Data["value"]) != "hfc_fake_agents-payments_v1" || string(sec.Data["API_KEY_ID"]) != c.Status.CanaryID {
		t.Fatalf("secret %v", sec.Data)
	}
	if _, bad := sec.Data["bad key!"]; bad || sec.Labels[CanaryLabel] != "true" || !metav1.IsControlledBy(sec, c) || len(c.Finalizers) != 1 {
		t.Fatalf("secret %v labels %v owners %v finalizers %v", sec.Data, sec.Labels, sec.OwnerReferences, c.Finalizers)
	}

	// steady state: no new value
	reconcileCanary(t, r)
	if n := api.count("POST"); n != 1 {
		t.Fatalf("%d POSTs, want 1: %v", n, api.calls)
	}

	// due: rotate through generate and rewrite the Secret
	*now = now.Add(30 * 24 * time.Hour)
	c, sec, after = reconcileCanary(t, r)
	if c.Status.Version != 2 || string(sec.Data["value"]) != "hfc_fake_agents-payments_v2" || after != verifyEvery {
		t.Fatalf("status %+v data %v requeue %v", c.Status, sec.Data, after)
	}

	// the Secret was deleted: the value is never returned again, so rotate to refill it
	if err := r.Delete(context.Background(), sec); err != nil {
		t.Fatal(err)
	}
	c, sec, _ = reconcileCanary(t, r)
	if c.Status.Version != 3 || sec == nil || string(sec.Data["value"]) != "hfc_fake_agents-payments_v3" {
		t.Fatalf("status %+v secret %v", c.Status, sec)
	}

	// deletion removes the canary from Holdfast, then the finalizer
	id := c.Status.CanaryID
	if err := r.Delete(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if c, _, _ = reconcileCanary(t, r); c != nil {
		t.Fatalf("still there: %+v", c.ObjectMeta)
	}
	if api.count("DELETE /api/v1/canaries/"+id) != 1 || len(api.byName) != 0 {
		t.Fatalf("calls %v", api.calls)
	}
}

func TestCanaryRefusesForeignSecret(t *testing.T) {
	real := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "db-creds", Namespace: "agents"}, Data: map[string][]byte{"password": []byte("not-a-canary")}}
	r, api, _ := canarySetup(t, hf.HoldfastCanarySpec{Kind: "db_password", Target: hf.CanaryTarget{SecretName: "db-creds"}}, real)
	c, sec, after := reconcileCanary(t, r)
	if cond2(c) != "False/SecretConflict" || after != retryEvery || len(api.calls) != 0 || string(sec.Data["password"]) != "not-a-canary" {
		t.Fatalf("cond %v calls %v data %v", c.Status.Conditions, api.calls, sec.Data)
	}
}

func TestCanaryAdoptsAfterLostStatusAndPatchesExpiry(t *testing.T) {
	r, api, _ := canarySetup(t, hf.HoldfastCanarySpec{Kind: "api_key", Name: "pay-eso", Target: hf.CanaryTarget{SecretName: "s", Key: "token"}})
	api.byName["pay-eso"] = &Canary{ID: "cn-old", Name: "pay-eso", Kind: "api_key", Version: 4}
	c, sec, _ := reconcileCanary(t, r)
	if c.Status.CanaryID != "cn-old" || c.Status.Version != 5 || string(sec.Data["token"]) != "hfc_fake_pay-eso_v5" {
		t.Fatalf("status %+v data %v", c.Status, sec.Data)
	}
	exp := metav1.NewTime(time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC))
	c.Spec.ExpiresAt, c.Generation = &exp, 2
	if err := r.Update(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	reconcileCanary(t, r)
	if len(api.expiries) != 1 || api.expiries[0] != "2027-06-30T00:00:00Z" {
		t.Fatalf("expiries %v", api.expiries)
	}
}

func TestCanaryDeletionWithoutConnectionDoesNotBlock(t *testing.T) {
	r, _, _ := canarySetup(t, hf.HoldfastCanarySpec{Kind: "api_key", Target: hf.CanaryTarget{SecretName: "s"}})
	c, _, _ := reconcileCanary(t, r)
	var conn hf.HoldfastConnection
	_ = r.Get(context.Background(), types.NamespacedName{Namespace: "agents", Name: "hf"}, &conn)
	_ = r.Delete(context.Background(), &conn)
	_ = r.Delete(context.Background(), c)
	reconcileCanary(t, r)
	if err := r.Get(context.Background(), canaryKey, c); !apierrors.IsNotFound(err) {
		t.Fatalf("finalizer blocked deletion: %v", err)
	}
	if ev := drain(r.Recorder.(*record.FakeRecorder)); !strings.Contains(ev, "CanaryLeft") {
		t.Fatalf("events %s", ev)
	}
}

func TestParseEvery(t *testing.T) {
	for in, want := range map[string]time.Duration{"": 0, "30d": 720 * time.Hour, "12h": 12 * time.Hour} {
		if got, err := parseEvery(in); err != nil || got != want {
			t.Errorf("%q: %v %v", in, got, err)
		}
	}
	for _, bad := range []string{"0d", "d", "5m", "-1h", "1.5d"} {
		if _, err := parseEvery(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func cond2(c *hf.HoldfastCanary) string {
	for _, x := range c.Status.Conditions {
		if x.Type == hf.CondReady {
			return string(x.Status) + "/" + x.Reason
		}
	}
	return ""
}

// Canaries returns what the API listed (the result used to be read before the call filled it).
func TestCanariesListed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":"c1"},{"id":"c2"}]`))
	}))
	defer srv.Close()
	h, err := newHoldfast(srv.URL, "t", "")
	if err != nil {
		t.Fatal(err)
	}
	cs, err := h.Canaries(context.Background())
	if err != nil || len(cs) != 2 {
		t.Fatalf("got %d canaries, %v", len(cs), err)
	}
}
