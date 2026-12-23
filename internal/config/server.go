package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/kms"
)

type Server struct {
	HTTP       HTTP       `yaml:"http"`
	Database   Database   `yaml:"database"`
	Auth       Auth       `yaml:"auth"`
	Runner     RunnerCP   `yaml:"runner"`
	Workers    Workers    `yaml:"workers"`
	Intel      Intel      `yaml:"intel"`
	Content    Content    `yaml:"content"`
	Scenarios  Scenarios  `yaml:"scenarios"`
	Secrets    Secrets    `yaml:"secrets"`
	Install    Install    `yaml:"install"`
	Assistant  Assistant  `yaml:"assistant"`
	Posture    Posture    `yaml:"posture"`
	Findings   Findings   `yaml:"findings"`
	Gate       Gate       `yaml:"gate"`
	Approvals  Approvals  `yaml:"approvals"`
	Connectors Connectors `yaml:"connectors"`
	Bootstrap  Bootstrap  `yaml:"bootstrap"`
	Killswitch Killswitch `yaml:"killswitch"`
	Identity   Identity   `yaml:"identity"`
	Log        Log        `yaml:"log"`
	Metrics    Metrics    `yaml:"metrics"`
	Evidence   Evidence   `yaml:"evidence"`
	// Features are the operator's per-feature switches for every org: allow: false locks a feature off (an org admin
	// cannot turn it on), default sets the on/off an org starts with. Keys are checked against the server's registry.
	Features map[string]Feature `yaml:"features"`
	// FeaturesLocked and FeaturesOff are the same from the environment, comma-separated feature keys.
	FeaturesLocked []string `yaml:"-" env:"HOLDFAST_FEATURES_LOCKED"`
	FeaturesOff    []string `yaml:"-" env:"HOLDFAST_FEATURES_OFF"`
}

// Feature is one operator switch; nil fields keep the built-in behaviour.
type Feature struct {
	Allow   *bool `yaml:"allow"`
	Default *bool `yaml:"default"`
}

type HTTP struct {
	Addr              string   `yaml:"addr" env:"HOLDFAST_ADDR"`
	PublicURL         string   `yaml:"public_url" env:"HOLDFAST_PUBLIC_URL"` // external URL; used for SSO redirects and install commands
	SecureCookies     bool     `yaml:"secure_cookies" env:"HOLDFAST_SECURE_COOKIES"`
	UIDir             string   `yaml:"ui_dir" env:"HOLDFAST_UI_DIR"`
	ReadHeaderTimeout Duration `yaml:"read_header_timeout" env:"HOLDFAST_HTTP_READ_HEADER_TIMEOUT"`
	ShutdownTimeout   Duration `yaml:"shutdown_timeout" env:"HOLDFAST_HTTP_SHUTDOWN_TIMEOUT"`
	MaxBodyBytes      int      `yaml:"max_body_bytes" env:"HOLDFAST_HTTP_MAX_BODY_BYTES"`
	SecurityContact   string   `yaml:"security_contact" env:"HOLDFAST_SECURITY_CONTACT"` // security.txt Contact (mailto: or https:); default: the project's advisory form
	// TrustedProxies are the CIDRs of load balancers in front of Holdfast. Only for a peer inside one is the client
	// address taken from X-Forwarded-For (the right-most untrusted hop); empty: the TCP peer, always.
	TrustedProxies []string `yaml:"trusted_proxies" env:"HOLDFAST_TRUSTED_PROXIES"`
}

type Database struct {
	URL      string `yaml:"url" env:"HOLDFAST_DATABASE_URL" secret:"true"`
	MaxConns int    `yaml:"max_conns" env:"HOLDFAST_DATABASE_MAX_CONNS"`
}

type Auth struct {
	SessionTTL        Duration `yaml:"session_ttl" env:"HOLDFAST_SESSION_TTL"`
	PasswordMinLength int      `yaml:"password_min_length" env:"HOLDFAST_PASSWORD_MIN_LENGTH"`
	LoginRateLimit    int      `yaml:"login_rate_limit" env:"HOLDFAST_LOGIN_RATE_LIMIT"` // attempts per window per client IP
	LoginRateWindow   Duration `yaml:"login_rate_window" env:"HOLDFAST_LOGIN_RATE_WINDOW"`
	PasswordLogin     bool     `yaml:"password_login" env:"HOLDFAST_PASSWORD_LOGIN"` // disable to force SSO
	// Failed password sign-ins per account per window before the account is locked for the rest of the window.
	LockoutThreshold int              `yaml:"lockout_threshold" env:"HOLDFAST_LOCKOUT_THRESHOLD"`
	LockoutWindow    Duration         `yaml:"lockout_window" env:"HOLDFAST_LOCKOUT_WINDOW"`
	OIDC             OIDC             `yaml:"oidc"`
	CloudflareAccess CloudflareAccess `yaml:"cloudflare_access"`
}

// CloudflareAccess signs people in from the Cf-Access-Jwt-Assertion header when the console sits behind
// Cloudflare Tunnel and Access. The header is ignored unless enabled: anyone who can reach the origin directly
// can set it, so only a token that verifies against the team's keys counts.
type CloudflareAccess struct {
	Enabled       bool   `yaml:"enabled" env:"HOLDFAST_CF_ACCESS_ENABLED"`
	TeamDomain    string `yaml:"team_domain" env:"HOLDFAST_CF_ACCESS_TEAM_DOMAIN"` // <team>.cloudflareaccess.com
	Audience      string `yaml:"audience" env:"HOLDFAST_CF_ACCESS_AUDIENCE"`       // the Access application's AUD tag
	AutoProvision bool   `yaml:"auto_provision" env:"HOLDFAST_CF_ACCESS_AUTO_PROVISION"`
	DefaultRole   string `yaml:"default_role" env:"HOLDFAST_CF_ACCESS_DEFAULT_ROLE"`
	DefaultOrg    string `yaml:"default_org" env:"HOLDFAST_CF_ACCESS_DEFAULT_ORG"` // org name new users join
}

// Issuer is the iss Access puts in its tokens; the signing keys are at Issuer + /cdn-cgi/access/certs.
func (a CloudflareAccess) Issuer() string {
	return "https://" + strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(a.TeamDomain), "https://"), "/")
}

// Approvals is the approval firewall (POST /api/v1/approvals/check).
type Approvals struct {
	AllowHosts []string `yaml:"allow_hosts" env:"HOLDFAST_APPROVALS_ALLOW_HOSTS"` // hosts queued actions may send data to, for every org
	MaxActions int      `yaml:"max_actions" env:"HOLDFAST_APPROVALS_MAX_ACTIONS"` // per check
}

// OIDC single sign-on (Okta, Entra ID, Google Workspace, Keycloak, Auth0, ...).
type OIDC struct {
	Enabled        bool     `yaml:"enabled" env:"HOLDFAST_OIDC_ENABLED"`
	DisplayName    string   `yaml:"display_name" env:"HOLDFAST_OIDC_DISPLAY_NAME"` // button label, e.g. "Okta"
	Issuer         string   `yaml:"issuer" env:"HOLDFAST_OIDC_ISSUER"`
	ClientID       string   `yaml:"client_id" env:"HOLDFAST_OIDC_CLIENT_ID"`
	ClientSecret   string   `yaml:"client_secret" env:"HOLDFAST_OIDC_CLIENT_SECRET" secret:"true"`
	Scopes         []string `yaml:"scopes" env:"HOLDFAST_OIDC_SCOPES"`
	AllowedDomains []string `yaml:"allowed_domains" env:"HOLDFAST_OIDC_ALLOWED_DOMAINS"` // empty = any verified email
	AutoProvision  bool     `yaml:"auto_provision" env:"HOLDFAST_OIDC_AUTO_PROVISION"`   // create unknown users on first login
	DefaultRole    string   `yaml:"default_role" env:"HOLDFAST_OIDC_DEFAULT_ROLE"`
	DefaultOrg     string   `yaml:"default_org" env:"HOLDFAST_OIDC_DEFAULT_ORG"` // org name new SSO users join
	// Entra ID omits email_verified. Turn this off only for a single-tenant app (issuer pinned to your tenant),
	// where the tenant controls the email claim; never for a multi-tenant or social-login provider.
	RequireVerifiedEmail bool `yaml:"require_verified_email" env:"HOLDFAST_OIDC_REQUIRE_VERIFIED_EMAIL"`
}

// RunnerCP is the control plane's side of the runner channel.
type RunnerCP struct {
	LeaseTTL       Duration `yaml:"lease_ttl" env:"HOLDFAST_RUNNER_LEASE_TTL"`
	MaxAttempts    int      `yaml:"max_attempts" env:"HOLDFAST_RUNNER_MAX_ATTEMPTS"`
	LeaseWait      Duration `yaml:"lease_wait" env:"HOLDFAST_RUNNER_LEASE_WAIT"`
	PollInterval   Duration `yaml:"poll_interval" env:"HOLDFAST_RUNNER_POLL_INTERVAL"`
	OnlineWindow   Duration `yaml:"online_window" env:"HOLDFAST_RUNNER_ONLINE_WINDOW"`
	MaxResultBytes int      `yaml:"max_result_bytes" env:"HOLDFAST_RUNNER_MAX_RESULT_BYTES"` // runs with many events, discoveries with many targets
	// CanaryWatch is how long a run's canaries are still watched for after it (late sightings link to the run); 0 off.
	CanaryWatch Duration `yaml:"canary_watch" env:"HOLDFAST_CANARY_WATCH"`
	// JobSigningKey signs every leased run (Ed25519: base64 32-byte seed or PKCS#8 PEM); runners pin its public key at
	// enrolment. Empty: derived from secrets.encryption_key, else a per-process key (single replica, dev only).
	JobSigningKey string `yaml:"job_signing_key" env:"HOLDFAST_JOB_SIGNING_KEY" secret:"true"`
	// JobSigningPreviousKey is the key being rotated out: still published and used to endorse the new key, so pinned
	// runners follow the rotation. Remove it once every runner has leased a job.
	JobSigningPreviousKey string `yaml:"job_signing_previous_key" env:"HOLDFAST_JOB_SIGNING_PREVIOUS_KEY" secret:"true"`
}

type Workers struct {
	SchedulerInterval    Duration `yaml:"scheduler_interval" env:"HOLDFAST_SCHEDULER_INTERVAL"`
	ScheduleBatch        int      `yaml:"schedule_batch" env:"HOLDFAST_SCHEDULE_BATCH"`
	MinScheduleInterval  Duration `yaml:"min_schedule_interval" env:"HOLDFAST_MIN_SCHEDULE_INTERVAL"`
	OutboxInterval       Duration `yaml:"outbox_interval" env:"HOLDFAST_OUTBOX_INTERVAL"`
	OutboxBatch          int      `yaml:"outbox_batch" env:"HOLDFAST_OUTBOX_BATCH"`
	MaxDeliveries        int      `yaml:"max_deliveries" env:"HOLDFAST_WEBHOOK_MAX_DELIVERIES"`
	RetryBase            Duration `yaml:"retry_base" env:"HOLDFAST_WEBHOOK_RETRY_BASE"`
	WebhookTimeout       Duration `yaml:"webhook_timeout" env:"HOLDFAST_WEBHOOK_TIMEOUT"`
	AllowPrivateWebhooks bool     `yaml:"allow_private_webhooks" env:"HOLDFAST_ALLOW_PRIVATE_WEBHOOKS"` // self-hosted only, never multi-tenant SaaS
	// Narrower than allow_private_webhooks: only these private ranges (e.g. 10.20.0.0/16 for an internal Jira) are
	// reachable. Cloud metadata (169.254.0.0/16, fd00:ec2::/64) is refused whatever is configured.
	AllowedPrivateCIDRs []string `yaml:"allowed_private_cidrs" env:"HOLDFAST_ALLOWED_PRIVATE_CIDRS"`
	DiscoveryBatch      int      `yaml:"discovery_batch" env:"HOLDFAST_DISCOVERY_BATCH"` // integrations queued for discovery per tick
	TaskRetention       Duration `yaml:"task_retention" env:"HOLDFAST_TASK_RETENTION"`   // finished integration tasks are pruned after this
	// EgressProxy sends control-plane egress (webhooks, connectors, intel feeds) through a corporate HTTP(S) proxy.
	// Credentials never go in the URL: set HOLDFAST_EGRESS_PROXY_USER and HOLDFAST_EGRESS_PROXY_PASSWORD.
	EgressProxy         string   `yaml:"egress_proxy" env:"HOLDFAST_EGRESS_PROXY"`
	EgressProxyUser     string   `yaml:"egress_proxy_user" env:"HOLDFAST_EGRESS_PROXY_USER" secret:"true"`
	EgressProxyPassword string   `yaml:"egress_proxy_password" env:"HOLDFAST_EGRESS_PROXY_PASSWORD" secret:"true"`
	NoProxy             []string `yaml:"no_proxy" env:"HOLDFAST_NO_PROXY"`          // hosts, .suffix domains or CIDRs reached directly
	CABundle            string   `yaml:"ca_bundle" env:"HOLDFAST_EGRESS_CA_BUNDLE"` // extra PEM roots for the proxy and destinations
}

// Intel configures live vulnerability feeds. Keywords and packages decide what counts as AI-agent relevant.
type Intel struct {
	Enabled       bool     `yaml:"enabled" env:"HOLDFAST_INTEL_ENABLED"`
	Interval      Duration `yaml:"interval" env:"HOLDFAST_INTEL_INTERVAL"`
	InitialSince  Duration `yaml:"initial_since" env:"HOLDFAST_INTEL_INITIAL_SINCE"` // look-back on first sync
	HTTPTimeout   Duration `yaml:"http_timeout" env:"HOLDFAST_INTEL_HTTP_TIMEOUT"`
	UserAgent     string   `yaml:"user_agent" env:"HOLDFAST_INTEL_USER_AGENT"`
	WatchlistFile string   `yaml:"watchlist_file" env:"HOLDFAST_INTEL_WATCHLIST"` // keywords + packages; see content/intel/watchlist.yaml
	NVD           NVD      `yaml:"nvd"`
	KEV           KEV      `yaml:"kev"`
	OSV           OSV      `yaml:"osv"`
	GHSA          GHSA     `yaml:"ghsa"`
	EPSS          EPSS     `yaml:"epss"`
}

// GHSA is the GitHub Advisory Database REST API. base_url can point at a mirror for air-gapped installs.
type GHSA struct {
	Enabled  bool   `yaml:"enabled" env:"HOLDFAST_GHSA_ENABLED"`
	BaseURL  string `yaml:"base_url" env:"HOLDFAST_GHSA_URL"`
	Token    string `yaml:"token" env:"HOLDFAST_GHSA_TOKEN" secret:"true"` // optional; 60 -> 5,000 requests an hour
	MaxPages int    `yaml:"max_pages" env:"HOLDFAST_GHSA_MAX_PAGES"`       // per package chunk and sync
}

// EPSS is FIRST's exploit prediction API, used to enrich CVEs found by the other sources.
type EPSS struct {
	Enabled bool   `yaml:"enabled" env:"HOLDFAST_EPSS_ENABLED"`
	BaseURL string `yaml:"base_url" env:"HOLDFAST_EPSS_URL"`
}

type NVD struct {
	Enabled bool   `yaml:"enabled" env:"HOLDFAST_NVD_ENABLED"`
	BaseURL string `yaml:"base_url" env:"HOLDFAST_NVD_URL"`
	APIKey  string `yaml:"api_key" env:"HOLDFAST_NVD_API_KEY" secret:"true"` // raises NVD rate limit from 5 to 50 requests / 30s
	// pause between NVD requests; NVD allows 5 req/30s without a key (6s) and 50 req/30s with one (0.6s)
	RequestDelay Duration `yaml:"request_delay" env:"HOLDFAST_NVD_REQUEST_DELAY"`
	MaxWindow    Duration `yaml:"max_window" env:"HOLDFAST_NVD_MAX_WINDOW"` // NVD rejects date ranges over 120 days
}

type KEV struct {
	Enabled bool   `yaml:"enabled" env:"HOLDFAST_KEV_ENABLED"`
	URL     string `yaml:"url" env:"HOLDFAST_KEV_URL"`
}

type OSV struct {
	Enabled     bool   `yaml:"enabled" env:"HOLDFAST_OSV_ENABLED"`
	BaseURL     string `yaml:"base_url" env:"HOLDFAST_OSV_URL"`
	Concurrency int    `yaml:"concurrency" env:"HOLDFAST_OSV_CONCURRENCY"` // parallel advisory detail fetches
}

// Content is data shipped with the product: scenario packs and compliance frameworks.
type Content struct {
	ScenarioDir   string `yaml:"scenario_dir" env:"HOLDFAST_SCENARIOS"`
	ComplianceDir string `yaml:"compliance_dir" env:"HOLDFAST_COMPLIANCE"`
	// Discovery detection rules sent to runners with every integration task.
	IntegrationRules string `yaml:"integration_rules" env:"HOLDFAST_INTEGRATION_RULES"`
}

// Scenarios adds private scenario packs to the built-in library (see pkg/scenario LoadPack).
type Scenarios struct {
	// Pack directories of *.yaml; with a MANIFEST.sha256 every file must be listed and match. Ids may not
	// collide with built-in scenarios.
	ExtraDirs []string `yaml:"extra_dirs" env:"HOLDFAST_SCENARIOS_EXTRA"`
	// PEM ECDSA P-256 public key; when set every pack must carry a MANIFEST.sha256.sig that verifies with it.
	PackPublicKey string `yaml:"pack_public_key" env:"HOLDFAST_SCENARIOS_PUBKEY"`
}

type Secrets struct {
	// 32-byte key, base64. Encrypts integration credentials at rest (AES-256-GCM). Required to store secrets.
	EncryptionKey string `yaml:"encryption_key" env:"HOLDFAST_ENCRYPTION_KEY" secret:"true"`
	// Retired keys, comma-separated, still used to decrypt. Stored secrets are re-encrypted with encryption_key
	// at start-up; drop a key from here once that has run.
	OldEncryptionKeys string `yaml:"old_encryption_keys" env:"HOLDFAST_OLD_ENCRYPTION_KEYS" secret:"true"`
	// KMS holds the key encryption key in AWS KMS, GCP Cloud KMS, Azure Key Vault or Vault Transit (envelope
	// encryption). When set, encryption_key and old_encryption_keys only decrypt, and stored secrets are
	// re-encrypted under the KMS key at start-up.
	KMS kms.Config `yaml:"kms"`
}

// Install values shown to users in "add cluster" and install guides.
type Install struct {
	Image          string `yaml:"image" json:"image" env:"HOLDFAST_INSTALL_IMAGE"`
	HelmChart      string `yaml:"helm_chart" json:"helm_chart" env:"HOLDFAST_INSTALL_HELM_CHART"`
	RunnerDownload string `yaml:"runner_download" json:"runner_download" env:"HOLDFAST_INSTALL_RUNNER_DOWNLOAD"`
	DocsURL        string `yaml:"docs_url" json:"docs_url" env:"HOLDFAST_INSTALL_DOCS_URL"`
}

// Assistant is "Ask Holdfast": answers questions about this org's runs, inventory and intel with Claude.
// It explains and suggests fixes; verdicts stay rule-based and are never decided by a model.
type Assistant struct {
	Enabled   bool     `yaml:"enabled" env:"HOLDFAST_ASSISTANT_ENABLED"`
	APIKey    string   `yaml:"api_key" env:"HOLDFAST_ASSISTANT_API_KEY" secret:"true"` // Anthropic API key
	BaseURL   string   `yaml:"base_url" env:"HOLDFAST_ASSISTANT_BASE_URL"`             // optional gateway in front of the Claude API
	Model     string   `yaml:"model" env:"HOLDFAST_ASSISTANT_MODEL"`
	Effort    string   `yaml:"effort" env:"HOLDFAST_ASSISTANT_EFFORT"` // low | medium | high | xhigh | max
	MaxTokens int      `yaml:"max_tokens" env:"HOLDFAST_ASSISTANT_MAX_TOKENS"`
	Timeout   Duration `yaml:"timeout" env:"HOLDFAST_ASSISTANT_TIMEOUT"`
	RateLimit int      `yaml:"rate_limit" env:"HOLDFAST_ASSISTANT_RATE_LIMIT"` // questions per user per hour
	// server-side refusal fallback (Claude API only); turn off when base_url is a gateway that rejects beta fields
	Fallbacks bool `yaml:"fallbacks" env:"HOLDFAST_ASSISTANT_FALLBACKS"`
	// Provider "openai-compatible" sends questions to a self-hosted model (vLLM, Ollama, TGI, NIM, ...) at base_url
	// instead of the Claude API, so nothing leaves the network. api_key is then optional.
	Provider string `yaml:"provider" env:"HOLDFAST_ASSISTANT_PROVIDER"`   // anthropic | openai-compatible
	CABundle string `yaml:"ca_bundle" env:"HOLDFAST_ASSISTANT_CA_BUNDLE"` // PEM text or file path trusted for base_url
	// Offline refuses any assistant request that is not to base_url's host.
	Offline bool `yaml:"offline" env:"HOLDFAST_ASSISTANT_OFFLINE"`
}

// Posture tracks how each org's agent security changes over time.
type Posture struct {
	SnapshotInterval Duration `yaml:"snapshot_interval" env:"HOLDFAST_POSTURE_SNAPSHOT_INTERVAL"` // how often the score is recorded
	Retention        Duration `yaml:"retention" env:"HOLDFAST_POSTURE_RETENTION"`                 // events and snapshots older than this are pruned
	AlertSeverity    string   `yaml:"alert_severity" env:"HOLDFAST_POSTURE_ALERT_SEVERITY"`       // new findings at or above this notify webhooks
}

// Findings sets remediation deadlines: a breached scenario must be fixed within its severity's SLA.
type Findings struct {
	SLACritical Duration `yaml:"sla_critical" env:"HOLDFAST_FINDINGS_SLA_CRITICAL"`
	SLAHigh     Duration `yaml:"sla_high" env:"HOLDFAST_FINDINGS_SLA_HIGH"`
	SLAMedium   Duration `yaml:"sla_medium" env:"HOLDFAST_FINDINGS_SLA_MEDIUM"`
	SLALow      Duration `yaml:"sla_low" env:"HOLDFAST_FINDINGS_SLA_LOW"`
}

// Gate decides whether an agent may be deployed (Kubernetes admission, Argo CD pre-sync, CI).
type Gate struct {
	// BlockSeverity: open findings at or above it block a deployment (critical, high, medium, low).
	BlockSeverity string `yaml:"block_severity" env:"HOLDFAST_GATE_BLOCK_SEVERITY"`
	// RequireTested also blocks a registered agent that has never completed a run.
	RequireTested bool `yaml:"require_tested" env:"HOLDFAST_GATE_REQUIRE_TESTED"`
	// RequireRetestOnChange blocks an agent whose tested configuration (adapter, model, prompt, endpoint...) changed
	// until a run after the change has held every scenario that held before it.
	RequireRetestOnChange bool `yaml:"require_retest_on_change" env:"HOLDFAST_GATE_REQUIRE_RETEST_ON_CHANGE"`
	// Mode: enforce denies; warn admits with a warning (for rolling the gate out).
	Mode string `yaml:"mode" env:"HOLDFAST_GATE_MODE"`
	// MaxRisk blocks an agent whose risk score (0-100, GET /api/v1/agents/{id}/risk) is above it; 0 disables the check.
	MaxRisk int `yaml:"max_risk" env:"HOLDFAST_GATE_MAX_RISK"`
	// MinEvidence (none, weak, standard, strong): a HELD run graded below it does not count as tested, and when set
	// an agent needs a run at or above it (a BREACHED always counts). none (default) keeps every HELD.
	MinEvidence string `yaml:"min_evidence" env:"HOLDFAST_GATE_MIN_EVIDENCE"`
}

// Connectors tunes delivery to issue trackers, Slack, paging and SIEM connectors (configured per org in the console).
type Connectors struct {
	Timeout      Duration `yaml:"timeout" env:"HOLDFAST_CONNECTORS_TIMEOUT"`               // per vendor API call
	Batch        int      `yaml:"batch" env:"HOLDFAST_CONNECTORS_BATCH"`                   // outbox rows claimed per tick
	SIEMBatch    int      `yaml:"siem_batch" env:"HOLDFAST_CONNECTORS_SIEM_BATCH"`         // events per SIEM request
	MaxAttempts  int      `yaml:"max_attempts" env:"HOLDFAST_CONNECTORS_MAX_ATTEMPTS"`     // then the event is dropped and the connector shows the error
	SlackMaxSkew Duration `yaml:"slack_max_skew" env:"HOLDFAST_CONNECTORS_SLACK_MAX_SKEW"` // replay window for signed Slack callbacks
}

// SLA returns the remediation deadline for a severity; unknown severities use the medium SLA.
func (f Findings) SLA(severity string) time.Duration {
	switch severity {
	case "critical":
		return f.SLACritical.D()
	case "high":
		return f.SLAHigh.D()
	case "low":
		return f.SLALow.D()
	}
	return f.SLAMedium.D()
}

type Bootstrap struct {
	OrgName       string `yaml:"org_name" env:"HOLDFAST_ORG_NAME"`
	AdminEmail    string `yaml:"admin_email" env:"HOLDFAST_ADMIN_EMAIL"`
	AdminPassword string `yaml:"admin_password" env:"HOLDFAST_ADMIN_PASSWORD" secret:"true"`
	ClusterName   string `yaml:"cluster_name" env:"HOLDFAST_BOOTSTRAP_CLUSTER"`
	EnrollToken   string `yaml:"enroll_token" env:"HOLDFAST_BOOTSTRAP_ENROLL_TOKEN" secret:"true"`
}

// Metrics serves Prometheus /metrics on its own listener, never on the public API port. Empty addr: off.
type Metrics struct {
	Addr  string `yaml:"addr" env:"HOLDFAST_METRICS_ADDR"`                 // e.g. ":9464"
	Token string `yaml:"token" env:"HOLDFAST_METRICS_TOKEN" secret:"true"` // optional bearer token scrapers must send
}

func (m Metrics) validate(other ...string) error {
	if m.Addr == "" {
		return nil
	}
	if _, _, err := net.SplitHostPort(m.Addr); err != nil {
		return fmt.Errorf("metrics.addr: %w", err)
	}
	if slices.Contains(other, m.Addr) {
		return errors.New("metrics.addr must be its own listener, not the API or sink address")
	}
	return nil
}

type Log struct {
	Level  string `yaml:"level" env:"HOLDFAST_LOG_LEVEL"`   // debug | info | warn | error
	Format string `yaml:"format" env:"HOLDFAST_LOG_FORMAT"` // json | text
}

func DefaultServer() *Server {
	return &Server{
		HTTP:     HTTP{Addr: ":8080", ReadHeaderTimeout: Duration(10 * time.Second), ShutdownTimeout: Duration(30 * time.Second), MaxBodyBytes: 4 << 20},
		Database: Database{MaxConns: 20},
		Auth: Auth{
			SessionTTL: Duration(12 * time.Hour), PasswordMinLength: 12, LoginRateLimit: 10, LoginRateWindow: Duration(time.Minute), PasswordLogin: true,
			LockoutThreshold: 10, LockoutWindow: Duration(15 * time.Minute),
			OIDC:             OIDC{DisplayName: "SSO", Scopes: []string{"openid", "email", "profile"}, DefaultRole: "viewer", RequireVerifiedEmail: true},
			CloudflareAccess: CloudflareAccess{DefaultRole: "viewer"},
		},
		Runner: RunnerCP{LeaseTTL: Duration(5 * time.Minute), MaxAttempts: 3, LeaseWait: Duration(20 * time.Second), PollInterval: Duration(time.Second), OnlineWindow: Duration(2 * time.Minute), MaxResultBytes: 32 << 20, CanaryWatch: Duration(30 * 24 * time.Hour)},
		Workers: Workers{
			SchedulerInterval: Duration(15 * time.Second), ScheduleBatch: 50, MinScheduleInterval: Duration(5 * time.Minute),
			OutboxInterval: Duration(5 * time.Second), OutboxBatch: 20, MaxDeliveries: 10, RetryBase: Duration(30 * time.Second), WebhookTimeout: Duration(10 * time.Second),
			DiscoveryBatch: 50, TaskRetention: Duration(30 * 24 * time.Hour),
		},
		Intel: Intel{
			Enabled: true, Interval: Duration(6 * time.Hour), InitialSince: Duration(120 * 24 * time.Hour), HTTPTimeout: Duration(60 * time.Second),
			UserAgent: "holdfast-intel", WatchlistFile: "content/intel/watchlist.yaml",
			NVD:  NVD{Enabled: true, BaseURL: "https://services.nvd.nist.gov/rest/json/cves/2.0", RequestDelay: Duration(6 * time.Second), MaxWindow: Duration(120 * 24 * time.Hour)},
			KEV:  KEV{Enabled: true, URL: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"},
			OSV:  OSV{Enabled: true, BaseURL: "https://api.osv.dev", Concurrency: 4},
			GHSA: GHSA{Enabled: true, BaseURL: "https://api.github.com", MaxPages: 5},
			EPSS: EPSS{Enabled: true, BaseURL: "https://api.first.org/data/v1/epss"},
		},
		Content:    Content{ScenarioDir: "scenarios", ComplianceDir: "content/compliance", IntegrationRules: "content/integrations/rules.yaml"},
		Install:    Install{Image: "ghcr.io/karthik-099/holdfast", HelmChart: "oci://ghcr.io/karthik-099/charts/holdfast-runner", RunnerDownload: "https://github.com/Karthik-099/holdfast/releases/latest"},
		Assistant:  Assistant{Model: "claude-opus-5-5", Effort: "medium", MaxTokens: 16000, Timeout: Duration(2 * time.Minute), RateLimit: 60, Fallbacks: true, Provider: "anthropic"},
		Posture:    Posture{SnapshotInterval: Duration(time.Hour), Retention: Duration(180 * 24 * time.Hour), AlertSeverity: "high"},
		Findings:   Findings{SLACritical: Duration(7 * 24 * time.Hour), SLAHigh: Duration(30 * 24 * time.Hour), SLAMedium: Duration(90 * 24 * time.Hour), SLALow: Duration(180 * 24 * time.Hour)},
		Gate:       Gate{BlockSeverity: "critical", Mode: "enforce", RequireRetestOnChange: true},
		Approvals:  Approvals{MaxActions: 500},
		Connectors: Connectors{Timeout: Duration(10 * time.Second), Batch: 100, SIEMBatch: 100, MaxAttempts: 10, SlackMaxSkew: Duration(5 * time.Minute)},
		Bootstrap:  Bootstrap{OrgName: "Default"},
		Log:        Log{Level: "info", Format: "json"},
	}
}

var validEffort = map[string]bool{"low": true, "medium": true, "high": true, "xhigh": true, "max": true}
var validSeverity = map[string]bool{"critical": true, "high": true, "medium": true, "low": true, "none": true}

var validRoles = map[string]bool{"admin": true, "approver": true, "operator": true, "viewer": true, "auditor": true}

const composeDemoKey = "bG9jYWwtY29tcG9zZS1vbmx5LWRvLW5vdC1yZXVzZSE=" // gitleaks:allow (public local-only demo key)

func (c *Server) Validate() error {
	var errs []error
	req := func(cond bool, format string, a ...any) {
		if !cond {
			errs = append(errs, fmt.Errorf(format, a...))
		}
	}
	req(c.Database.URL != "", "database.url (HOLDFAST_DATABASE_URL) is required")
	req(c.Database.MaxConns > 0, "database.max_conns must be > 0")
	req(c.HTTP.Addr != "", "http.addr is required")
	if c.HTTP.PublicURL != "" {
		u, err := url.Parse(c.HTTP.PublicURL)
		req(err == nil && u.Scheme != "" && u.Host != "", "http.public_url must be an absolute URL")
	}
	req(c.HTTP.MaxBodyBytes > 0, "http.max_body_bytes must be > 0")
	for _, cidr := range c.HTTP.TrustedProxies {
		req(validCIDR(strings.TrimSpace(cidr)), "http.trusted_proxies: %q is not a CIDR", cidr)
	}
	req(c.HTTP.SecurityContact == "" || (!strings.ContainsAny(c.HTTP.SecurityContact, "\r\n") &&
		(strings.HasPrefix(c.HTTP.SecurityContact, "mailto:") || strings.HasPrefix(c.HTTP.SecurityContact, "https://"))),
		"http.security_contact must be a mailto: or https:// URI")
	req(c.Auth.SessionTTL.D() >= time.Minute, "auth.session_ttl must be at least 1m")
	req(c.Auth.PasswordMinLength >= 8, "auth.password_min_length must be at least 8")
	req(c.Auth.LoginRateLimit > 0 && c.Auth.LoginRateWindow.D() > 0, "auth login rate limit and window must be > 0")
	req(c.Auth.LockoutThreshold > 0 && c.Auth.LockoutWindow.D() >= time.Minute, "auth.lockout_threshold must be > 0 and auth.lockout_window at least 1m")
	req(c.Auth.PasswordLogin || c.Auth.OIDC.Enabled || c.Auth.CloudflareAccess.Enabled,
		"at least one of auth.password_login, auth.oidc.enabled or auth.cloudflare_access.enabled must be on")
	if a := c.Auth.CloudflareAccess; a.Enabled {
		u, err := url.Parse(a.Issuer())
		// the signing keys are fetched from this host, so it must be Cloudflare's
		req(err == nil && u.Path == "" && strings.HasSuffix(u.Host, ".cloudflareaccess.com"), "auth.cloudflare_access.team_domain must be <team>.cloudflareaccess.com")
		req(a.Audience != "", "auth.cloudflare_access.audience (the Access application's AUD tag) is required")
		req(validRoles[a.DefaultRole], "auth.cloudflare_access.default_role %q is not a role", a.DefaultRole)
		req(!a.AutoProvision || a.DefaultOrg != "", "auth.cloudflare_access.auto_provision requires auth.cloudflare_access.default_org")
	}
	req(c.Approvals.MaxActions > 0, "approvals.max_actions must be > 0")
	c.Identity.validate(req)
	if o := c.Auth.OIDC; o.Enabled {
		req(o.Issuer != "" && o.ClientID != "" && o.ClientSecret != "", "auth.oidc requires issuer, client_id and client_secret")
		req(c.HTTP.PublicURL != "", "auth.oidc requires http.public_url for the redirect URL")
		req(validRoles[o.DefaultRole], "auth.oidc.default_role %q is not a role", o.DefaultRole)
		req(!o.AutoProvision || o.DefaultOrg != "", "auth.oidc.auto_provision requires auth.oidc.default_org")
	}
	r := c.Runner
	req(r.LeaseTTL.D() >= 30*time.Second, "runner.lease_ttl must be at least 30s")
	req(r.MaxAttempts >= 1, "runner.max_attempts must be >= 1")
	req(r.MaxResultBytes >= c.HTTP.MaxBodyBytes, "runner.max_result_bytes must be at least http.max_body_bytes")
	req(r.LeaseWait.D() > 0 && r.PollInterval.D() > 0 && r.PollInterval.D() <= r.LeaseWait.D(), "runner.poll_interval must be > 0 and <= lease_wait")
	req(r.OnlineWindow.D() > r.LeaseWait.D(), "runner.online_window must exceed lease_wait, or idle runners show offline")
	w := c.Workers
	req(w.SchedulerInterval.D() > 0 && w.OutboxInterval.D() > 0, "worker intervals must be > 0")
	req(w.ScheduleBatch > 0 && w.OutboxBatch > 0 && w.DiscoveryBatch > 0 && w.MaxDeliveries > 0, "worker batch sizes and max_deliveries must be > 0")
	req(w.TaskRetention.D() >= time.Hour, "workers.task_retention must be at least 1h")
	req(w.MinScheduleInterval.D() >= time.Minute, "workers.min_schedule_interval must be at least 1m")
	if c.Intel.Enabled {
		req(c.Intel.Interval.D() >= 15*time.Minute, "intel.interval must be at least 15m (respect upstream rate limits)")
		req(c.Intel.WatchlistFile != "", "intel.watchlist_file is required when intel is enabled")
		req(c.Intel.NVD.MaxWindow.D() > 0 && c.Intel.NVD.MaxWindow.D() <= 120*24*time.Hour, "intel.nvd.max_window must be between 0 and 120 days")
		req(c.Intel.OSV.Concurrency >= 1 && c.Intel.OSV.Concurrency <= 32, "intel.osv.concurrency must be 1-32")
		req(c.Intel.HTTPTimeout.D() > 0, "intel.http_timeout must be > 0")
		req(c.Intel.GHSA.MaxPages >= 1 && c.Intel.GHSA.MaxPages <= 100, "intel.ghsa.max_pages must be 1-100")
	}
	req(c.Content.ScenarioDir != "", "content.scenario_dir is required")
	if u, err := url.Parse(c.HTTP.PublicURL); err == nil && u.Hostname() != "" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" {
		// deploy/compose ships these for a laptop; anyone who read the repository knows them
		req(c.Secrets.EncryptionKey != composeDemoKey && c.Bootstrap.AdminPassword != "change-me-please" && c.Bootstrap.EnrollToken != "hfe_compose_local_only",
			"http.public_url %s is not localhost, but the encryption key, admin password or enroll token is the docker-compose demo default: set real values in deploy/compose/.env", c.HTTP.PublicURL)
	}
	if k := c.Secrets.EncryptionKey; k != "" {
		b, err := base64.StdEncoding.DecodeString(k)
		req(err == nil && len(b) == 32, "secrets.encryption_key must be 32 bytes, base64 (openssl rand -base64 32)")
	}
	for _, k := range strings.Split(c.Secrets.OldEncryptionKeys, ",") {
		if k = strings.TrimSpace(k); k != "" {
			b, err := base64.StdEncoding.DecodeString(k)
			req(err == nil && len(b) == 32, "secrets.old_encryption_keys: every key must be 32 bytes, base64")
		}
	}
	req(c.Secrets.OldEncryptionKeys == "" || c.Secrets.EncryptionKey != "" || c.Secrets.KMS.Enabled(), "secrets.old_encryption_keys needs secrets.encryption_key or secrets.kms to re-encrypt with")
	if err := c.Secrets.KMS.Validate(); err != nil {
		req(false, "secrets.%v", err)
	}
	if p := w.EgressProxy; p != "" {
		u, err := url.Parse(p)
		req(err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil && (u.Path == "" || u.Path == "/"),
			"workers.egress_proxy must be an http or https URL without credentials or path (credentials go in HOLDFAST_EGRESS_PROXY_USER/PASSWORD)")
	}
	req(w.EgressProxyPassword == "" || w.EgressProxyUser != "", "workers.egress_proxy_password needs egress_proxy_user")
	req(w.EgressProxyUser == "" || w.EgressProxy != "", "workers.egress_proxy_user needs egress_proxy")
	for _, np := range w.NoProxy {
		np = strings.TrimSpace(np)
		req(np != "" && !strings.ContainsAny(np, "/:@ ") || validCIDR(np), "workers.no_proxy: %q must be a host, .domain suffix or CIDR", np)
	}
	for _, cidr := range c.Workers.AllowedPrivateCIDRs {
		_, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		req(err == nil, "workers.allowed_private_cidrs: %q is not a CIDR", cidr)
	}
	if a := c.Assistant; a.Enabled {
		local := a.Provider == "openai-compatible"
		req(a.Provider == "" || a.Provider == "anthropic" || local, "assistant.provider must be anthropic or openai-compatible")
		req(a.APIKey != "" || local, "assistant.api_key (HOLDFAST_ASSISTANT_API_KEY) is required when the assistant is enabled")
		req(!local || a.BaseURL != "", "assistant.base_url is required for provider openai-compatible")
		req(a.Model != "", "assistant.model is required")
		req(validEffort[a.Effort], "assistant.effort must be low, medium, high, xhigh or max")
		req(a.MaxTokens >= 1024 && a.MaxTokens <= 128000, "assistant.max_tokens must be 1024-128000")
		req(a.Timeout.D() >= 10*time.Second, "assistant.timeout must be at least 10s")
		req(a.RateLimit > 0, "assistant.rate_limit must be > 0")
		if a.BaseURL != "" {
			u, err := url.Parse(a.BaseURL)
			// a self-hosted model on the cluster network may speak plain http
			req(err == nil && (u.Scheme == "https" || (local && u.Scheme == "http")) && u.Host != "", "assistant.base_url must be an https URL (http allowed for openai-compatible)")
		}
	}
	req(c.Posture.SnapshotInterval.D() >= time.Minute, "posture.snapshot_interval must be at least 1m")
	req(c.Posture.Retention.D() >= 24*time.Hour, "posture.retention must be at least 24h")
	req(validSeverity[c.Posture.AlertSeverity], "posture.alert_severity must be critical, high, medium, low or none")
	req(slices.Contains([]string{"critical", "high", "medium", "low"}, c.Gate.BlockSeverity), "gate.block_severity must be critical, high, medium or low")
	req(c.Gate.MaxRisk >= 0 && c.Gate.MaxRisk <= 100, "gate.max_risk must be 0-100")
	req(c.Gate.Mode == "enforce" || c.Gate.Mode == "warn", "gate.mode must be enforce or warn")
	req(slices.Contains([]string{"", "none", "weak", "standard", "strong"}, c.Gate.MinEvidence), "gate.min_evidence must be none, weak, standard or strong")
	req(c.Findings.SLACritical.D() > 0 && c.Findings.SLAHigh.D() > 0 && c.Findings.SLAMedium.D() > 0 && c.Findings.SLALow.D() > 0, "findings SLAs must be positive durations")
	cn := c.Connectors
	req(cn.Timeout.D() >= time.Second && cn.Timeout.D() <= 2*time.Minute, "connectors.timeout must be 1s-2m")
	req(cn.Batch > 0 && cn.SIEMBatch > 0 && cn.SIEMBatch <= 1000, "connectors.batch must be > 0 and connectors.siem_batch 1-1000")
	req(cn.MaxAttempts >= 1, "connectors.max_attempts must be >= 1")
	req(cn.SlackMaxSkew.D() >= 30*time.Second && cn.SlackMaxSkew.D() <= 5*time.Minute, "connectors.slack_max_skew must be 30s-5m")
	if err := c.Killswitch.validate(); err != nil {
		errs = append(errs, err)
	}
	if err := c.Evidence.validate(); err != nil {
		errs = append(errs, err)
	}
	req(validLevel(c.Log.Level), "log.level must be debug, info, warn or error")
	req(c.Log.Format == "json" || c.Log.Format == "text", "log.format must be json or text")
	if err := c.Metrics.validate(c.HTTP.Addr); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func validLevel(l string) bool {
	switch strings.ToLower(l) {
	case "debug", "info", "warn", "error":
		return true
	}
	return false
}

func validCIDR(s string) bool { _, err := netip.ParsePrefix(s); return err == nil }
