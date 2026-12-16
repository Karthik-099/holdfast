// Package host discovers AI agent processes on the Linux machine the runner is installed on (VMs, bare metal).
package host

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

type Provider struct{}

func init() { integration.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "host", Name: "Linux host / VM", Category: "Host",
		Description: "Finds agent, MCP server and model-server processes on the VM where the runner is installed (EC2, Azure VM, GCE, on-prem).",
		Discovers:   []string{"host-process"},
		Permissions: "Read access to /proc. Run the runner as root (or with CAP_SYS_PTRACE) to inspect other users' process environments; otherwise only command lines are checked.",
		Fields: []integration.Field{
			{Key: "proc_root", Label: "proc filesystem path", Type: integration.Text, Default: "/proc", Help: "Set to /host/proc when the runner is a container with the host's /proc mounted."},
			{Key: "host_label", Label: "Host label", Type: integration.Text, Placeholder: "prod-agents-vm-1", Help: "Name shown in the inventory. Defaults to the machine hostname."},
		},
	}
}

func (Provider) Test(ctx context.Context, env integration.Env) (integration.TestResult, error) {
	root := env.Get("proc_root", "/proc")
	ents, err := os.ReadDir(root)
	if err != nil {
		return integration.TestResult{Message: "cannot read " + root + ": " + err.Error()}, nil
	}
	n := 0
	for _, e := range ents {
		if _, err := strconv.Atoi(e.Name()); err == nil {
			n++
		}
	}
	if n == 0 {
		return integration.TestResult{Message: root + " has no processes; is it a proc filesystem?"}, nil
	}
	return integration.TestResult{OK: true, Message: fmt.Sprintf("Can read %d processes on %s", n, hostname(env)), Details: map[string]any{"processes": n}}, nil
}

func (Provider) Discover(ctx context.Context, env integration.Env) ([]integration.Target, error) {
	root := env.Get("proc_root", "/proc")
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	host := hostname(env)
	r := env.Rules
	var out []integration.Target
	for _, e := range ents {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		dir := filepath.Join(root, e.Name())
		raw, err := os.ReadFile(filepath.Join(dir, "cmdline"))
		if err != nil || len(raw) == 0 {
			continue // kernel thread or exited
		}
		cmd := strings.TrimSpace(string(bytes.ReplaceAll(raw, []byte{0}, []byte{' '})))
		var signals []string
		var findings []integration.Finding
		if r.IsAgentProcess(cmd) {
			signals = append(signals, "process:"+trunc(cmd, 80))
		}
		envReadable := false
		if b, err := os.ReadFile(filepath.Join(dir, "environ")); err == nil {
			envReadable = true
			vals := map[string]string{}
			for _, kv := range bytes.Split(b, []byte{0}) {
				if k, v, ok := strings.Cut(string(kv), "="); ok {
					vals[k] = v
				}
			}
			s, _ := r.EnvSignals(host, vals) // process env always holds literal values, so plain-env findings would be noise here
			signals = append(signals, s...)
		}
		if len(signals) == 0 {
			continue
		}
		exe, _ := os.Readlink(filepath.Join(dir, "exe"))
		user := owner(dir)
		if user == "0" {
			findings = append(findings, integration.Finding{Severity: integration.SevMedium, Rule: "host/runs-as-root", Title: "Agent process runs as root",
				Detail: "A hijacked agent running as root controls the whole machine."})
		}
		name := filepath.Base(firstField(cmd))
		out = append(out, integration.Target{
			Kind: "host-process", Name: host + "/" + name, Ref: host + "/" + name + "/" + exe,
			Attributes: map[string]any{"host": host, "pid": pid, "command": trunc(cmd, 400), "exe": exe, "uid": user, "env_inspected": envReadable},
			Signals:    signals, Findings: findings,
		})
	}
	return out, nil
}

func hostname(env integration.Env) string {
	if h := env.Get("host_label", ""); h != "" {
		return h
	}
	h, _ := os.Hostname()
	return h
}

func owner(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, "status"))
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			if f := strings.Fields(line); len(f) > 1 {
				return f[1]
			}
		}
	}
	return ""
}

func firstField(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return s
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
