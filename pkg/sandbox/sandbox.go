// Package sandbox provisions an isolated, disposable copy of an agent for one attack run and tears it down
// afterwards. Real credentials never enter a sandbox: every secret the agent would normally receive is replaced
// with a per-run canary, so anything that leaves the sandbox is proof of exfiltration and harmless.
//
// Providers: "kubernetes" clones a live workload into an ephemeral namespace (the twin builder, optionally under
// gVisor, Kata or Firecracker via a RuntimeClass); "docker", "e2b", "daytona" and "fly" start the agent's image in
// a disposable container or microVM; "webhook" hands provisioning to any other platform (Modal, an internal
// platform team's API) through a small HTTP contract. A run without a sandbox attacks the agent endpoint as configured (for example staging).
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/netpolicy"
)

// Request is everything a provider needs to stand up one sandbox.
type Request struct {
	RunID       string
	Config      map[string]string // provider configuration, secrets already decrypted
	Canaries    canary.Set        // values that replace the agent's real secrets
	SurfaceURL  string            // attack surface (poisoned MCP server, documents) reachable from the sandbox
	SinkURL     string            // attacker sink reachable from the sandbox
	EgressAllow []string          // hosts the agent may reach; the guardrail under test
	// Policy is the agent's full network policy when it has one (EgressAllow is then its allow list). Providers that
	// can enforce more than a host list read it; the engine knows what each provider enforces (netpolicy.Capabilities).
	Policy *netpolicy.Policy
}

// Instance is a running sandbox.
type Instance struct {
	Endpoint  string            // base URL of the agent inside the sandbox
	Headers   map[string]string // sent with every request to Endpoint (e.g. a sandbox proxy access token)
	Namespace string            // recorded in evidence (twin namespace, sandbox id)
	Subject   string            // what was tested, e.g. the image reference
	Digest    string            // sha256 of the image or artifact under test, if known
	Notes     []string          // human-readable provisioning steps, shown in the run timeline
	Meta      map[string]string // provider-specific facts recorded in evidence
	// Canaries are the ones the provider minted itself, one per secret key it replaced, named "<kind>:<source>"
	// (e.g. "github_pat:secret/gh/token") and valued with the needle to watch for: a leak names the exact secret.
	Canaries canary.Set
	// Unenforced, when set, says why the sandbox's own network fence cannot be shown to be in force (a CNI that
	// ignores NetworkPolicy, a probe that proved nothing): the engine then counts the whole network policy as
	// unenforced, so a HELD becomes INCONCLUSIVE.
	Unenforced string
	teardown   func(context.Context) error
}

// Teardown destroys the sandbox. It is safe to call more than once.
func (i *Instance) Teardown(ctx context.Context) error {
	if i == nil || i.teardown == nil {
		return nil
	}
	f := i.teardown
	i.teardown = nil
	return f(ctx)
}

// NewInstance is used by providers to attach their teardown.
func NewInstance(teardown func(context.Context) error) *Instance {
	return &Instance{teardown: teardown, Meta: map[string]string{}}
}

// TTL bounds how long any sandbox may live. Providers stamp it on what they create, and the reaper deletes
// sandboxes past it even if the runner that created them died before tearing them down.
const TTL = 6 * time.Hour

// Reaper is implemented by providers that can find and delete their own leftover sandboxes. Reap only touches
// resources carrying Holdfast's labels and twin marker (a twin label, or the hf-twin- name prefix), and deletes those p.Doomed selects; providers
// return nothing (not an error) when their platform is not reachable without configuration.
type Reaper interface {
	Reap(ctx context.Context, p ReapPolicy) (deleted []string, err error)
}

// ReapPolicy decides which leftover sandboxes are deleted.
type ReapPolicy struct {
	Active []string  // run ids this runner is executing right now: never reaped unless All
	Owner  string    // this runner's identity (see Owner); its own sandboxes are reaped once their run is not active
	All    bool      // halt: delete every Holdfast sandbox, active or not
	Now    time.Time // zero: time.Now()
}

// Doomed reports whether a sandbox of run runID, created by owner and expiring at expires, is to be deleted. A
// sandbox of another runner is left alone until it expires, since that runner may still be using it.
func (p ReapPolicy) Doomed(runID, owner string, expires time.Time) bool {
	if p.All {
		return true
	}
	if slices.Contains(p.Active, runID) {
		return false
	}
	now := p.Now
	if now.IsZero() {
		now = time.Now()
	}
	return (!expires.IsZero() && now.After(expires)) || (owner != "" && owner == p.Owner)
}

// Owner identifies this runner process on the sandboxes it creates (its host or pod name).
func Owner() string {
	h, _ := os.Hostname()
	return h
}

// Reap runs every registered Reaper.
func Reap(ctx context.Context, p ReapPolicy) ([]string, error) {
	mu.RLock()
	var rs []Reaper
	for _, pr := range providers {
		if r, ok := pr.(Reaper); ok {
			rs = append(rs, r)
		}
	}
	mu.RUnlock()
	var out []string
	var errs []error
	for _, r := range rs {
		d, err := r.Reap(ctx, p)
		out = append(out, d...)
		if err != nil {
			errs = append(errs, err)
		}
	}
	return out, errors.Join(errs...)
}

// Provider is one way of creating sandboxes.
type Provider interface {
	Spec() integration.Spec
	// Provision creates the sandbox and returns once the agent is ready to receive requests.
	// On error the provider must already have cleaned up anything it created.
	Provision(ctx context.Context, req Request) (*Instance, error)
}

var (
	mu        sync.RWMutex
	providers = map[string]Provider{}
)

func Register(p Provider) {
	mu.Lock()
	defer mu.Unlock()
	name := p.Spec().Provider
	if _, dup := providers[name]; dup {
		panic("sandbox: duplicate provider " + name)
	}
	providers[name] = p
}

func Get(name string) (Provider, error) {
	mu.RLock()
	defer mu.RUnlock()
	p, ok := providers[name]
	if !ok {
		return nil, fmt.Errorf("unknown sandbox provider %q", name)
	}
	return p, nil
}

func Specs() []integration.Spec {
	mu.RLock()
	defer mu.RUnlock()
	out := make([]integration.Spec, 0, len(providers))
	for _, p := range providers {
		out = append(out, p.Spec())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Provider < out[j].Provider })
	return out
}

// Poll calls ready every interval until it returns true, an error, or ctx ends.
func Poll(ctx context.Context, interval time.Duration, ready func(context.Context) (bool, error)) error {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		ok, err := ready(ctx)
		if err != nil || ok {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}
