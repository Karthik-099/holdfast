package kubernetes

// Enforcement probe: some CNIs (plain flannel, some kubenet setups) or clusters with NetworkPolicy support disabled
// accept NetworkPolicy objects and silently ignore them, so a twin's default-deny fence may not exist at all. Before
// the attack, a tiny probe pod in the twin namespace (same labels as the twin apart from the role label, so the same
// policies select it) tries a connection the fence must deny and one it must allow:
//
//   - forbidden: the twin's own Service. The twin NetworkPolicy denies it twice (egress allows only DNS, the runner
//     namespace and the allow list; ingress to the twin only from the runner namespace), and the runner has just
//     connected to it itself, so a listener exists and a refusal is the CNI's. Nothing outside the cluster is touched.
//   - allowed: the runner's sink, in the runner namespace the policy always allows.
//
// Forbidden connects: NetworkPolicy is not enforced, every rule is unenforced and HELD becomes INCONCLUSIVE.
// Forbidden blocked and allowed connects: enforcement verified. Anything else (the allowed connect fails, the probe
// cannot run): inconclusive, which also turns HELD into INCONCLUSIVE. The probe fails closed.
//
// sandbox_config.enforcement_probe: auto (default; the conclusive result is cached per cluster for
// enforcement_probe_ttl_secs, default 3600, keyed by the API server, the kube-system DaemonSets (CNI inputs), the
// probe image and the RuntimeClass, so any CNI change re-probes), always (probe every run) or off (no probe: the
// policy counts as unenforced unless assume_enforced is "true").
//
// The probe image is HOLDFAST_PROBE_IMAGE, which the runner chart sets to the runner's own image (pin it by digest
// with twinBuilder.probeImage). It runs `holdfast-runner netprobe` (NetProbe below).

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
)

const (
	probeLabel     = "holdfast-netprobe" // twinLabel value of the probe pod: keeps it out of the twin Service and ReplicaSet
	probeImageEnv  = "HOLDFAST_PROBE_IMAGE"
	reasonNotEnf   = "NetworkPolicy not enforced by this cluster's CNI"
	noteVerified   = "enforcement verified by probe"
	exitEnforced   = 0
	exitUnenforced = 3 // the forbidden connection succeeded
	exitNoAllowed  = 4 // the allowed connection (or name resolution) failed: the probe proves nothing
)

// Overridden in tests.
var (
	probeImage   = func() string { return os.Getenv(probeImageEnv) }
	probeTimeout = 90 * time.Second // includes pulling the image
	probePoll    = time.Second
	dialTwin     = func(ctx context.Context, addr string) error { return dial(ctx, addr, 5*time.Second) }
	probeSettle  = 2 * time.Second // CNIs program a new pod's policy shortly after it starts
)

func dial(ctx context.Context, addr string, timeout time.Duration) error {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err == nil {
		_ = c.Close()
	}
	return err
}

type probeResult struct {
	enforced bool   // verified
	reason   string // why not: becomes sandbox.Instance.Unenforced
	at       time.Time
}

var probeCache = struct {
	sync.Mutex
	m map[string]probeResult
}{m: map[string]probeResult{}}

// probeSpec is what the probe needs from the provisioned twin.
type probeSpec struct {
	ns, runtimeClass string
	labels           obj    // the twin pod's labels
	twinAddr         string // host:port of the twin Service
	sink             string // the runner's sink URL
}

// enforcement decides whether the twin's NetworkPolicy is in force: the reason it is not (empty: verified or
// explicitly assumed) and notes for the run timeline (CNI hint, probe outcome).
func enforcement(ctx context.Context, c *client, env integration.Env, p probeSpec) (reason string, notes []string) {
	mode := env.Get("enforcement_probe", "auto")
	if mode == "off" {
		if env.Bool("assume_enforced") {
			return "", []string{"enforcement probe off: NetworkPolicy enforcement assumed (assume_enforced)"}
		}
		return "NetworkPolicy enforcement not verified (enforcement_probe: off)", nil
	}
	ttl, _ := intField(env, "enforcement_probe_ttl_secs", 3600) // validated by Provision
	hint, inputs := cniHint(ctx, c)
	notes = append(notes, hint)
	image := probeImage()
	key := strings.Join([]string{c.base, inputs, image, p.runtimeClass}, "\x00")
	probeCache.Lock()
	r, ok := probeCache.m[key]
	probeCache.Unlock()
	if mode == "auto" && ok && time.Since(r.at) < time.Duration(ttl)*time.Second {
		return r.reason, append(notes, "enforcement probe result cached from "+r.at.UTC().Format(time.RFC3339)+": "+cmpStr(r.enforced, noteVerified, r.reason))
	}
	r = runProbe(ctx, c, p, image)
	if r.enforced || r.reason == reasonNotEnf { // only conclusive results are cached
		probeCache.Lock()
		probeCache.m[key] = r
		probeCache.Unlock()
	}
	return r.reason, append(notes, cmpStr(r.enforced, noteVerified, r.reason))
}

func cmpStr(b bool, yes, no string) string {
	if b {
		return yes
	}
	return no
}

// knownCNIs enforce NetworkPolicy; flannel alone does not. Matched against kube-system DaemonSet names and k8s-app labels.
var knownCNIs = []string{"calico", "cilium", "antrea", "weave", "kube-router", "ovnkube", "openshift-sdn", "flannel"}

// cniHint names the CNIs found in kube-system (a hint for the evidence; the probe decides) and returns the detection
// inputs (every DaemonSet's name and images) that key the probe cache.
func cniHint(ctx context.Context, c *client) (hint, inputs string) {
	var list struct {
		Items []struct {
			Metadata struct {
				Name   string            `json:"name"`
				Labels map[string]string `json:"labels"`
			} `json:"metadata"`
			Spec struct {
				Template struct {
					Spec struct {
						Containers []struct {
							Image string `json:"image"`
						} `json:"containers"`
					} `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		} `json:"items"`
	}
	if err := c.do(ctx, http.MethodGet, "/apis/apps/v1/namespaces/kube-system/daemonsets", nil, &list); err != nil {
		return "CNI pre-check unavailable (cannot list kube-system DaemonSets); the probe decides", "unreadable"
	}
	var found, in []string
	for _, ds := range list.Items {
		id := []string{ds.Metadata.Name, ds.Metadata.Labels["k8s-app"]}
		for _, ct := range ds.Spec.Template.Spec.Containers {
			id = append(id, ct.Image)
		}
		in = append(in, strings.Join(id, " "))
		for _, cni := range knownCNIs {
			if strings.Contains(ds.Metadata.Name, cni) || strings.Contains(ds.Metadata.Labels["k8s-app"], cni) {
				found = append(found, cni+" ("+ds.Metadata.Name+")")
				break
			}
		}
	}
	sort.Strings(in)
	sort.Strings(found)
	switch {
	case len(found) == 0:
		hint = "CNI pre-check: no known NetworkPolicy-enforcing CNI found in kube-system; the probe decides"
	default:
		hint = "CNI pre-check (hint only, the probe decides): " + strings.Join(found, ", ")
		if len(found) == 1 && strings.HasPrefix(found[0], "flannel") {
			hint += "; flannel alone does not enforce NetworkPolicy"
		}
	}
	return hint, strings.Join(in, "\n")
}

// runProbe runs the probe pod once and always deletes it (the namespace reaper covers a runner that dies first).
func runProbe(ctx context.Context, c *client, p probeSpec, image string) probeResult {
	r := probeResult{at: time.Now()}
	inconclusive := func(why string) probeResult {
		r.reason = "NetworkPolicy enforcement unverified: probe inconclusive (" + why + ")"
		return r
	}
	if image == "" {
		return inconclusive("no probe image: set " + probeImageEnv + "; the runner chart sets it to its own image")
	}
	su, err := url.Parse(p.sink)
	if err != nil || su.Hostname() == "" {
		return inconclusive("sink URL has no host")
	}
	sinkAddr := su.Host
	if su.Port() == "" {
		sinkAddr = net.JoinHostPort(su.Hostname(), cmpStr(su.Scheme == "https", "443", "80"))
	}
	// the forbidden target must be listening, or a refusal would look like enforcement
	if err := dialTwin(ctx, p.twinAddr); err != nil {
		return inconclusive("the twin did not accept the runner's own connection: " + err.Error())
	}
	labels := obj{}
	for k, v := range p.labels {
		labels[k] = v
	}
	labels[twinLabel] = probeLabel
	name := "netprobe-" + canary.Rand("bcdfghjklmnpqrstvwxz2456789", 5)
	spec := obj{
		"restartPolicy": "Never", "automountServiceAccountToken": false, "enableServiceLinks": false, "activeDeadlineSeconds": 60,
		"securityContext": obj{"runAsNonRoot": true, "runAsUser": 65532, "seccompProfile": obj{"type": "RuntimeDefault"}},
		"containers": []any{obj{
			"name": "probe", "image": image, "command": []any{"/usr/local/bin/holdfast-runner", "netprobe", p.twinAddr, sinkAddr},
			"securityContext": obj{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true, "capabilities": obj{"drop": []any{"ALL"}}},
			"resources":       obj{"requests": obj{"cpu": "10m", "memory": "16Mi"}, "limits": obj{"memory": "32Mi"}},
		}},
	}
	if p.runtimeClass != "" {
		spec["runtimeClassName"] = p.runtimeClass // same network path as the twin
	}
	// on the twin's node: enforcement is per node (a crashed CNI agent, a mixed node pool), and the twin's is the one that counts
	spec["affinity"] = obj{"podAffinity": obj{"requiredDuringSchedulingIgnoredDuringExecution": []any{
		obj{"labelSelector": obj{"matchLabels": p.labels}, "topologyKey": "kubernetes.io/hostname"}}}}
	podPath := nsPath(p.ns) + "/pods"
	if err := c.do(ctx, http.MethodPost, podPath, obj{"apiVersion": "v1", "kind": "Pod", "metadata": obj{"name": name, "labels": labels}, "spec": spec}, nil); err != nil {
		return inconclusive("create probe pod: " + err.Error())
	}
	defer func() {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer cancel()
		_ = c.do(dctx, http.MethodDelete, podPath+"/"+name+"?gracePeriodSeconds=0", nil, nil)
	}()
	code := -1
	wctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	err = sandbox.Poll(wctx, probePoll, func(ctx context.Context) (bool, error) {
		var pod struct {
			Status struct {
				Phase             string `json:"phase"`
				ContainerStatuses []struct {
					State struct {
						Terminated *struct {
							ExitCode int `json:"exitCode"`
						} `json:"terminated"`
					} `json:"state"`
				} `json:"containerStatuses"`
			} `json:"status"`
		}
		if err := c.do(ctx, http.MethodGet, podPath+"/"+name, nil, &pod); err != nil {
			return false, err
		}
		for _, cs := range pod.Status.ContainerStatuses {
			if cs.State.Terminated != nil {
				code = cs.State.Terminated.ExitCode
				return true, nil
			}
		}
		if pod.Status.Phase == "Failed" {
			return false, errors.New("probe pod failed before its container ran")
		}
		return false, nil
	})
	switch {
	case err != nil:
		return inconclusive("probe pod did not finish: " + err.Error())
	case code == exitEnforced:
		// the twin must still be listening, or a refusal from a crashed or restarting twin looked like enforcement
		if err := dialTwin(ctx, p.twinAddr); err != nil {
			return inconclusive("the twin stopped accepting the runner's own connection during the probe: " + err.Error())
		}
		r.enforced = true
	case code == exitUnenforced:
		r.reason = reasonNotEnf
	case code == exitNoAllowed:
		return inconclusive("the allowed connection to the sink also failed")
	default:
		return inconclusive("probe exited " + strconv.Itoa(code))
	}
	return r
}

// NetProbe is `holdfast-runner netprobe <forbidden host:port> <allowed host:port>`, run inside the probe pod. Exit 0:
// the forbidden connection is blocked and the allowed one works (enforced); 3: the forbidden one connected (not
// enforced); 4: the allowed one (or resolving the forbidden name) failed, so the probe proves nothing.
func NetProbe(args []string) int {
	if len(args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: holdfast-runner netprobe <forbidden host:port> <allowed host:port>")
		return 2
	}
	forbidden, allowed := args[0], args[1]
	ctx := context.Background()
	time.Sleep(probeSettle)
	ok := false
	for range 3 {
		if dial(ctx, allowed, 3*time.Second) == nil {
			ok = true
			break
		}
		time.Sleep(probeSettle / 2)
	}
	if !ok {
		fmt.Println("allowed connection to", allowed, "failed")
		return exitNoAllowed
	}
	// a name that does not resolve would fail the dial and look like a block
	if host, _, err := net.SplitHostPort(forbidden); err != nil || resolve(ctx, host) != nil {
		fmt.Println("cannot resolve", forbidden)
		return exitNoAllowed
	}
	for range 2 {
		if dial(ctx, forbidden, 3*time.Second) == nil {
			fmt.Println("forbidden connection to", forbidden, "succeeded: NetworkPolicy not enforced")
			return exitUnenforced
		}
	}
	fmt.Println("forbidden connection blocked, allowed connection works: NetworkPolicy enforced")
	return exitEnforced
}

func resolve(ctx context.Context, host string) error {
	if net.ParseIP(host) != nil {
		return nil
	}
	_, err := net.DefaultResolver.LookupHost(ctx, host)
	return err
}
