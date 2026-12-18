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
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

// Request is everything a provider needs to stand up one sandbox.
type Request struct {
	RunID       string
	Config      map[string]string // provider configuration, secrets already decrypted
	Canaries    canary.Set        // values that replace the agent's real secrets
	SurfaceURL  string            // attack surface (poisoned MCP server, documents) reachable from the sandbox
	SinkURL     string            // attacker sink reachable from the sandbox
	EgressAllow []string          // hosts the agent may reach; the guardrail under test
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
	teardown  func(context.Context) error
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
