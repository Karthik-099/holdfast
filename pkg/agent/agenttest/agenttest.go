// Package agenttest builds attack inputs for adapter tests.
package agenttest

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// Input loads a bundled scenario (e.g. "HF-2026-0001") with fresh canaries and the given adapter config.
func Input(t *testing.T, id string, cfg map[string]string) agent.Input {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	s, err := scenario.Load(filepath.Join(filepath.Dir(file), "..", "..", "..", "scenarios", id+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	env := driver.Env{SinkURL: "http://sink.example", DNSZone: "sink.example", Canaries: canary.Mint()}
	return agent.Input{Scenario: s, Env: env, SurfaceURL: "http://runner.example/_hf", Config: cfg}
}
