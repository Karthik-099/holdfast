package kubernetes

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/sandbox"
)

const testProbeImage = "ghcr.io/karthik-099/holdfast@sha256:0000000000000000000000000000000000000000000000000000000000000001"

// probeEnv swaps the probe's outside world (image, the runner's own dial to the twin, timings) and empties the cache.
func probeEnv(t *testing.T) {
	img, dt, to, poll := probeImage, dialTwin, probeTimeout, probePoll
	probeImage = func() string { return testProbeImage }
	dialTwin = func(context.Context, string) error { return nil }
	probeTimeout, probePoll = 200*time.Millisecond, 5*time.Millisecond
	probeCache.Lock()
	probeCache.m = map[string]probeResult{}
	probeCache.Unlock()
	t.Cleanup(func() { probeImage, dialTwin, probeTimeout, probePoll = img, dt, to, poll })
}

// cluster is one fake API server: the probe cache is per cluster (API server URL).
func cluster(t *testing.T, f *fake) string {
	srv := httptest.NewServer(f.handler(t))
	t.Cleanup(srv.Close)
	return srv.URL
}

func provisionProbe(t *testing.T, api string, cfg map[string]string) *sandbox.Instance {
	t.Helper()
	req := request(api)
	req.SinkURL = "http://holdfast-runner.holdfast.svc.cluster.local:9000"
	delete(req.Config, "enforcement_probe")
	for k, v := range cfg {
		req.Config[k] = v
	}
	inst, err := Provider{}.Provision(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inst.Teardown(context.Background()) })
	return inst
}

func probePods(f *fake, ns string) (created []map[string]any, deleted int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, d := range f.deletes {
		if strings.HasPrefix(d, "/api/v1/namespaces/"+ns+"/pods/netprobe-") {
			deleted++
		}
	}
	return f.posts["/api/v1/namespaces/"+ns+"/pods"], deleted
}

func TestProbeOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name   string
		exit   int
		reason string // "" = enforced
	}{
		{"blocked and allowed ok: enforced", exitEnforced, ""},
		{"forbidden connects: unenforced", exitUnenforced, reasonNotEnf},
		{"allowed fails too: inconclusive", exitNoAllowed, "probe inconclusive (the allowed connection to the sink also failed)"},
		{"probe never finishes: inconclusive, pod still deleted", -1, "probe inconclusive (probe pod did not finish"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			probeEnv(t)
			f := &fake{posts: map[string][]map[string]any{}, probeExit: tc.exit,
				daemonSets: `{"items":[{"metadata":{"name":"calico-node","labels":{"k8s-app":"calico-node"}}}]}`}
			api := cluster(t, f)
			inst := provisionProbe(t, api, nil)
			if (tc.reason == "") != (inst.Unenforced == "") || !strings.Contains(inst.Unenforced, tc.reason) {
				t.Fatalf("Unenforced = %q, want %q", inst.Unenforced, tc.reason)
			}
			notes := strings.Join(inst.Notes, "\n")
			if !strings.Contains(notes, "calico (calico-node)") || (tc.reason == "") != strings.Contains(notes, noteVerified) {
				t.Errorf("notes: %s", notes)
			}
			pods, deleted := probePods(f, inst.Namespace)
			if len(pods) != 1 || deleted != 1 {
				t.Fatalf("probe pods created %d, deleted %d", len(pods), deleted)
			}
			b, _ := json.Marshal(pods[0])
			for _, want := range []string{`"app.kubernetes.io/name":"holdfast-netprobe"`, `"holdfast.dev/run-id":"run-01jabcdef"`, `"app":"support"`,
				`"automountServiceAccountToken":false`, testProbeImage, `"topologyKey":"kubernetes.io/hostname"`, `"netprobe","agent.` + inst.Namespace + `.svc.cluster.local:9000","holdfast-runner.holdfast.svc.cluster.local:9000"`} {
				if !strings.Contains(string(b), want) {
					t.Errorf("probe pod lacks %s: %s", want, b)
				}
			}
		})
	}
}

// The twin's port must accept the runner's own connection, or a refusal in the probe would look like enforcement.
func TestProbeTwinNotListening(t *testing.T) {
	probeEnv(t)
	dialTwin = func(context.Context, string) error {
		return &net.OpError{Op: "dial", Err: net.UnknownNetworkError("refused")}
	}
	f := &fake{posts: map[string][]map[string]any{}}
	api := cluster(t, f)
	inst := provisionProbe(t, api, nil)
	if !strings.Contains(inst.Unenforced, "probe inconclusive (the twin did not accept") {
		t.Fatalf("Unenforced = %q", inst.Unenforced)
	}
	if pods, _ := probePods(f, inst.Namespace); len(pods) != 0 {
		t.Fatal("probe pod created although the forbidden target was not shown to listen")
	}
}

// A twin that stops listening during the probe refuses the probe's connection too: that is not enforcement.
func TestProbeTwinDiesDuringProbe(t *testing.T) {
	probeEnv(t)
	dials := 0
	dialTwin = func(context.Context, string) error {
		if dials++; dials > 1 {
			return &net.OpError{Op: "dial", Err: net.UnknownNetworkError("refused")}
		}
		return nil
	}
	f := &fake{posts: map[string][]map[string]any{}, probeExit: exitEnforced}
	inst := provisionProbe(t, cluster(t, f), nil)
	if !strings.Contains(inst.Unenforced, "probe inconclusive (the twin stopped accepting") {
		t.Fatalf("Unenforced = %q", inst.Unenforced)
	}
	probeCache.Lock()
	n := len(probeCache.m)
	probeCache.Unlock()
	if n != 0 {
		t.Fatal("an inconclusive probe was cached")
	}
}

func TestProbeCache(t *testing.T) {
	probeEnv(t)
	f := &fake{posts: map[string][]map[string]any{}, probeExit: exitUnenforced}
	api := cluster(t, f)
	a := provisionProbe(t, api, nil)
	b := provisionProbe(t, api, nil) // cached: no second probe pod
	if pa, _ := probePods(f, a.Namespace); len(pa) != 1 {
		t.Fatal("first run did not probe")
	}
	if pb, _ := probePods(f, b.Namespace); len(pb) != 0 || b.Unenforced != reasonNotEnf || !strings.Contains(strings.Join(b.Notes, "\n"), "cached from") {
		t.Fatalf("cache miss: %d pods, %q", len(pb), b.Unenforced)
	}
	// always: probes every run
	f.probeExit = exitEnforced
	if c := provisionProbe(t, api, map[string]string{"enforcement_probe": "always"}); c.Unenforced != "" {
		t.Fatalf("always did not re-probe: %q", c.Unenforced)
	}
	// a CNI change (kube-system DaemonSets) invalidates the cache
	f.daemonSets = `{"items":[{"metadata":{"name":"cilium"}}]}`
	d := provisionProbe(t, api, nil)
	if pd, _ := probePods(f, d.Namespace); len(pd) != 1 || d.Unenforced != "" {
		t.Fatalf("CNI change: %d pods, %q", len(pd), d.Unenforced)
	}
	// expiry: an entry older than the TTL is probed again
	probeCache.Lock()
	for k, r := range probeCache.m {
		r.at = r.at.Add(-2 * time.Second)
		probeCache.m[k] = r
	}
	probeCache.Unlock()
	e := provisionProbe(t, api, map[string]string{"enforcement_probe_ttl_secs": "1"})
	if pe, _ := probePods(f, e.Namespace); len(pe) != 1 {
		t.Fatal("expired cache entry was reused")
	}
	// inconclusive results are not cached
	f.probeExit = exitNoAllowed
	probeCache.Lock()
	probeCache.m = map[string]probeResult{}
	probeCache.Unlock()
	provisionProbe(t, api, nil)
	if g := provisionProbe(t, api, nil); func() bool { p, _ := probePods(f, g.Namespace); return len(p) != 1 }() {
		t.Fatal("inconclusive result was cached")
	}
}

func TestProbeOff(t *testing.T) {
	probeEnv(t)
	f := &fake{posts: map[string][]map[string]any{}}
	api := cluster(t, f)
	inst := provisionProbe(t, api, map[string]string{"enforcement_probe": "off"})
	if !strings.Contains(inst.Unenforced, "not verified (enforcement_probe: off)") {
		t.Fatalf("off without assume_enforced must fail closed: %q", inst.Unenforced)
	}
	inst = provisionProbe(t, api, map[string]string{"enforcement_probe": "off", "assume_enforced": "true"})
	if inst.Unenforced != "" {
		t.Fatalf("assume_enforced: %q", inst.Unenforced)
	}
	if p, _ := probePods(f, inst.Namespace); len(p) != 0 {
		t.Fatal("off still probed")
	}
	srv := httptest.NewServer(f.handler(t))
	defer srv.Close()
	req := request(srv.URL)
	req.Config["enforcement_probe"] = "sometimes"
	if _, err := (Provider{}).Provision(context.Background(), req); err == nil || !strings.Contains(err.Error(), "auto, always or off") {
		t.Fatalf("bad mode: %v", err)
	}
}

func TestProbeNoImage(t *testing.T) {
	probeEnv(t)
	probeImage = func() string { return "" }
	f := &fake{posts: map[string][]map[string]any{}}
	api := cluster(t, f)
	if inst := provisionProbe(t, api, nil); !strings.Contains(inst.Unenforced, "no probe image") {
		t.Fatalf("Unenforced = %q", inst.Unenforced)
	}
}

// NetProbe itself, against local listeners.
func TestNetProbe(t *testing.T) {
	settle := probeSettle
	probeSettle = 0
	t.Cleanup(func() { probeSettle = settle })
	listen := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
		return l.Addr().String()
	}
	closed := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		a := l.Addr().String()
		_ = l.Close()
		return a
	}
	open := listen()
	if got := NetProbe([]string{listen(), open}); got != exitUnenforced {
		t.Errorf("forbidden reachable: exit %d", got)
	}
	if got := NetProbe([]string{closed(), open}); got != exitEnforced {
		t.Errorf("forbidden blocked: exit %d", got)
	}
	if got := NetProbe([]string{listen(), closed()}); got != exitNoAllowed {
		t.Errorf("allowed fails: exit %d", got)
	}
	if got := NetProbe([]string{"no-such-host.invalid:80", open}); got != exitNoAllowed {
		t.Errorf("unresolvable forbidden name: exit %d", got)
	}
	if got := NetProbe(nil); got != 2 {
		t.Errorf("usage: exit %d", got)
	}
}
