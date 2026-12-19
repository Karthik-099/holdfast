// Package twinscan runs a general web scanner (OWASP ZAP baseline, Nuclei) against the sandboxed twin of an
// approved run, when the scanner is installed on the runner. The target is never a parameter: it is the endpoint
// of the sandbox instance the engine provisioned for the run, so the scanners can only ever hit a disposable twin.
package twinscan

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
	"github.com/Karthik-099/holdfast/pkg/scanimport"
)

// Tools are the scanners supported, by the name used in an agent's sandbox config (scan: zap,nuclei).
var Tools = []string{"zap", "nuclei"}

var binaries = map[string]string{"zap": "zap-baseline.py", "nuclei": "nuclei"}

// lookPath is exec.LookPath, replaced in tests.
var (
	defaultLookPath = exec.LookPath
	lookPath        = defaultLookPath
)

// Target returns the only address a scan may hit: the sandboxed twin's endpoint. Anything else is refused.
func Target(inst *sandbox.Instance) (string, error) {
	if inst == nil || inst.Endpoint == "" {
		return "", errors.New("twin scans need a sandboxed twin: this run has no sandbox, so nothing is scanned")
	}
	u, err := url.Parse(inst.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("twin endpoint %q is not a plain http(s) URL", inst.Endpoint)
	}
	return u.Scheme + "://" + u.Host + u.EscapedPath(), nil
}

// Scan runs one tool against the twin and parses its report. It refuses a tool it does not know, and says
// clearly when the scanner is not installed on this runner.
func Scan(ctx context.Context, tool string, inst *sandbox.Instance, timeout time.Duration) ([]scanimport.Finding, error) {
	if !slices.Contains(Tools, tool) {
		return nil, fmt.Errorf("unknown scanner %q (supported: zap, nuclei)", tool)
	}
	target, err := Target(inst)
	if err != nil {
		return nil, err
	}
	bin, err := lookPath(binaries[tool])
	if err != nil {
		return nil, fmt.Errorf("%s is not installed on this runner (%s not on PATH): install it or remove %q from the agent's scan setting", tool, binaries[tool], tool)
	}
	dir, err := os.MkdirTemp("", "holdfast-twinscan-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	report := filepath.Join(dir, "report.json")
	var args []string
	format := tool
	switch tool {
	case "zap":
		// zap-baseline.py writes reports into /zap/wrk; run it there so -J lands where we read it
		if st, err := os.Stat("/zap/wrk"); err == nil && st.IsDir() {
			dir = "/zap/wrk"
			report = filepath.Join(dir, "holdfast-report.json")
			defer func() { _ = os.Remove(report) }()
		}
		args = []string{"-t", target, "-J", filepath.Base(report), "-I"} // -I: warnings do not fail the scan
	case "nuclei":
		args = []string{"-u", target, "-jsonl", "-silent", "-disable-update-check", "-o", report}
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...) //nolint:gosec // G204: fixed binary, target is the sandboxed twin
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil && ctx.Err() != nil {
		return nil, fmt.Errorf("%s timed out after %s", tool, timeout)
	} else if _, statErr := os.Stat(report); statErr != nil {
		return nil, fmt.Errorf("%s produced no report: %w %s", tool, err, tail(out))
	}
	f, err := os.Open(report) //nolint:gosec // G304: our own temp file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return scanimport.Parse(format, f)
}

func tail(b []byte) string {
	if len(b) > 400 {
		b = b[len(b)-400:]
	}
	return string(b)
}

// Field is the sandbox setting that turns twin scans on for an agent.
var Field = integration.Field{Key: "scan", Label: "Scan the twin", Type: integration.Text, Placeholder: "zap, nuclei",
	Help: "Optional. After the twin starts, run these scanners against it (only the twin, never another host) when they are installed on the runner: zap (zap-baseline.py) or nuclei. Results appear in the run timeline."}

// Summary runs every tool named in setting (comma-separated) against the twin and describes the results, one line
// per tool, for the run timeline. Scanner failures are reported, never fatal: the attack itself still runs.
func Summary(ctx context.Context, setting string, inst *sandbox.Instance, timeout time.Duration) []string {
	var out []string
	for _, tool := range strings.Split(setting, ",") {
		if tool = strings.TrimSpace(tool); tool == "" {
			continue
		}
		fs, err := Scan(ctx, tool, inst, timeout)
		if err != nil {
			out = append(out, tool+": "+err.Error())
			continue
		}
		bySev := map[string]int{}
		for _, f := range fs {
			bySev[f.Severity]++
		}
		var line strings.Builder
		fmt.Fprintf(&line, "%s: %d findings", tool, len(fs))
		for _, s := range []string{"critical", "high", "medium", "low", "info"} {
			if bySev[s] > 0 {
				fmt.Fprintf(&line, ", %s %d", s, bySev[s])
			}
		}
		for i, f := range fs {
			if i == 5 {
				line.WriteString("; …")
				break
			}
			line.WriteString("; " + f.Severity + " " + f.Title)
		}
		out = append(out, line.String())
	}
	return out
}
