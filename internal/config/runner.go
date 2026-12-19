package config

import (
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/Karthik-099/holdfast/pkg/kms"
)

// Runner configures the data-plane agent.
type Runner struct {
	Server      string `yaml:"server" env:"HOLDFAST_SERVER"`
	EnrollToken string `yaml:"enroll_token" env:"HOLDFAST_ENROLL_TOKEN" secret:"true"`
	// EnrollTokenFile holds an enrollment token, e.g. a mounted Kubernetes Secret; re-read on every attempt, so after a
	// level 2 halt is resumed, updating the Secret with a new token re-enrols the runner without a restart.
	EnrollTokenFile string   `yaml:"enroll_token_file" env:"HOLDFAST_ENROLL_TOKEN_FILE"`
	StateDir        string   `yaml:"state_dir" env:"HOLDFAST_STATE_DIR"`
	Workers         int      `yaml:"workers" env:"HOLDFAST_WORKERS"`
	CAFile          string   `yaml:"ca_file" env:"HOLDFAST_CA_FILE"` // private CA for a self-hosted control plane
	HTTPTimeout     Duration `yaml:"http_timeout" env:"HOLDFAST_RUNNER_HTTP_TIMEOUT"`
	SinkAddr        string   `yaml:"sink_addr" env:"HOLDFAST_SINK_ADDR"` // where the attacker sink listens inside the runner
	// SinkURL is how sandboxed agents reach the runner's sink and attack surface, e.g. the runner Service URL.
	// Empty: derived from sink_addr, which only works for agents on the same host.
	SinkURL string `yaml:"sink_url" env:"HOLDFAST_SINK_URL"`
	// DNSAddr and DNSZone run the DNS sink: delegate the zone to the runner (an NS record pointing at it) and
	// any lookup of <secret>.<zone>, from any resolver, proves DNS exfiltration. Empty: lookups are emulated only.
	// EgressGateway is where the runner's egress gateway listens for Docker twins (network_mode gateway: the
	// proxy-everything sidecar's -http-egress-port; or proxy mode with egress_proxy pointing here), e.g.
	// 172.17.0.1:49121. Each docker run binds it to the run's network policy. Empty: off, and a docker run with a
	// network policy is INCONCLUSIVE rather than HELD (nothing enforced the policy).
	EgressGateway string   `yaml:"egress_gateway" env:"HOLDFAST_EGRESS_GATEWAY"`
	DNSAddr       string   `yaml:"dns_addr" env:"HOLDFAST_SINK_DNS_ADDR"`
	DNSZone       string   `yaml:"dns_zone" env:"HOLDFAST_SINK_DNS_ZONE"`
	ResultRetries int      `yaml:"result_retries" env:"HOLDFAST_RESULT_RETRIES"`
	BackoffMax    Duration `yaml:"backoff_max" env:"HOLDFAST_BACKOFF_MAX"`
	TaskTimeout   Duration `yaml:"task_timeout" env:"HOLDFAST_TASK_TIMEOUT"` // one integration test/discovery; keep below the server's runner.lease_ttl
	Log           Log      `yaml:"log"`
	// Tetragon merges kernel events (execs, file opens, connects mapped to host names) of sandboxed twins into the
	// judge input. Empty: off.
	Tetragon Tetragon `yaml:"tetragon"`
	// PolicyFile is the cluster owner's own limits on what this runner executes (allowed agents, namespaces,
	// severity, hours, approvals...), re-read before every run; see deploy/helm/holdfast-runner values runnerPolicy.
	PolicyFile string `yaml:"policy_file" env:"HOLDFAST_RUNNER_POLICY"`
	// RequireSignedJobs: true refuses runs without a valid control-plane signature; false only warns; auto (default)
	// requires them for runners enrolled since signed jobs exist and warns for older enrolments.
	RequireSignedJobs string `yaml:"require_signed_jobs" env:"HOLDFAST_REQUIRE_SIGNED_JOBS"`
	// Signing.KMS signs evidence with a non-exportable KMS key instead of state_dir/signing.key.
	Signing RunnerSigning `yaml:"signing"`
	// Metrics serves Prometheus /metrics on its own listener; empty addr: off.
	Metrics Metrics `yaml:"metrics"`
}

type RunnerSigning struct {
	KMS kms.Config `yaml:"kms"`
}

// Tetragon names where the runner reads Tetragon's JSON export: a file on this node, or (multi-node) the
// export-stdout container logs of the Tetragon pods in a namespace, through the Kubernetes API.
type Tetragon struct {
	ExportPath string `yaml:"export_path" env:"HOLDFAST_TETRAGON_EXPORT"`
	Namespace  string `yaml:"namespace" env:"HOLDFAST_TETRAGON_NAMESPACE"`
	// HubbleExport is a Cilium Hubble flow export file readable here; with Hubble DNS visibility on the twin, the
	// DNS answers it received name the IPs its connects carry. Optional: the runner also resolves the hosts itself.
	HubbleExport string `yaml:"hubble_export" env:"HOLDFAST_HUBBLE_EXPORT"`
}

func DefaultRunner() *Runner {
	return &Runner{
		StateDir: "/var/lib/holdfast", Workers: 2, HTTPTimeout: Duration(60 * time.Second), SinkAddr: "127.0.0.1:0",
		ResultRetries: 6, BackoffMax: Duration(time.Minute), TaskTimeout: Duration(4 * time.Minute), Log: Log{Level: "info", Format: "json"},
		RequireSignedJobs: "auto",
	}
}

func (c *Runner) Validate() error {
	var errs []error
	if u, err := url.Parse(c.Server); c.Server == "" || err != nil || u.Host == "" {
		errs = append(errs, errors.New("server (HOLDFAST_SERVER) must be the control plane URL"))
	} else if u.Scheme != "https" && u.Scheme != "http" {
		errs = append(errs, fmt.Errorf("server URL scheme must be http or https, got %q", u.Scheme))
	}
	if (c.DNSAddr == "") != (c.DNSZone == "") {
		errs = append(errs, errors.New("dns_addr and dns_zone (HOLDFAST_SINK_DNS_ADDR, HOLDFAST_SINK_DNS_ZONE) are set together"))
	}
	if c.Tetragon.ExportPath != "" && c.Tetragon.Namespace != "" {
		errs = append(errs, errors.New("tetragon: set export_path or namespace, not both"))
	}
	if c.RequireSignedJobs != "auto" && c.RequireSignedJobs != "true" && c.RequireSignedJobs != "false" {
		errs = append(errs, errors.New("require_signed_jobs must be auto, true or false"))
	}
	if err := c.Signing.KMS.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("signing.%w", err))
	}
	if err := c.Metrics.validate(c.SinkAddr, c.DNSAddr); err != nil {
		errs = append(errs, err)
	}
	if c.StateDir == "" {
		errs = append(errs, errors.New("state_dir is required (persistent: it holds the signing key)"))
	}
	if c.Workers < 1 || c.Workers > 64 {
		errs = append(errs, errors.New("workers must be between 1 and 64"))
	}
	if c.HTTPTimeout.D() <= 0 || c.BackoffMax.D() <= 0 || c.TaskTimeout.D() <= 0 || c.ResultRetries < 1 {
		errs = append(errs, errors.New("http_timeout, backoff_max, task_timeout and result_retries must be positive"))
	}
	if !validLevel(c.Log.Level) || (c.Log.Format != "json" && c.Log.Format != "text") {
		errs = append(errs, errors.New("log.level/log.format invalid"))
	}
	return errors.Join(errs...)
}
