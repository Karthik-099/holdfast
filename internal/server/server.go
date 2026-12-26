// Package server is the Holdfast control plane: REST API for the UI/CLI, the runner channel, and background workers.
package server

import (
	"context"
	"crypto"
	"crypto/fips140"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/db"
	"github.com/Karthik-099/holdfast/internal/jobsign"
	"github.com/Karthik-099/holdfast/internal/secretbox"
	_ "github.com/Karthik-099/holdfast/pkg/agent/providers"
	"github.com/Karthik-099/holdfast/pkg/integration"
	_ "github.com/Karthik-099/holdfast/pkg/integration/providers"
	"github.com/Karthik-099/holdfast/pkg/kms"
	_ "github.com/Karthik-099/holdfast/pkg/sandbox/providers"
	"github.com/Karthik-099/holdfast/pkg/version"
)

type Server struct {
	DB     *db.DB
	Log    *slog.Logger
	Cfg    *config.Server
	hooks  *http.Client
	conn   *http.Client // connectors (issue trackers, Slack, paging, SIEM): SSRF-guarded like webhooks
	egress *egress      // corporate proxy and CA bundle for outbound calls; nil: direct
	limit  *limiter
	// lockout counts failed password sign-ins per account; catch limits per-IP work on the public decoy endpoints
	lockout, catch *limiter
	sighting       *limiter       // canary ingest calls per org
	exchangeLimit  *limiter       // CI token exchanges per client IP
	enrollLimit    *limiter       // runner enrolment attempts per client IP
	ci             ciVerifiers    // CI OIDC issuers' key sets (identity.ci_trust)
	box            *secretbox.Box // nil when no encryption key is configured: secret fields are then refused
	rules          atomic.Pointer[integration.Rules]
	oidc           ssoClient
	access         *oidc.IDTokenVerifier // Cloudflare Access tokens; nil unless auth.cloudflare_access.enabled
	ai             *assistant            // nil when assistant.enabled is false
	ctx            context.Context       // server lifetime; background work started by requests outlives the request
	jobs           *jobsign.Signer       // signs leased runs; runners verify against pinned keys
	evidenceKey    crypto.Signer         // signs evidence packs and audit checkpoints (evidencekey.go)
	feat           featureCache          // per-org feature switches, briefly cached (features.go)
	proxies        []netip.Prefix        // http.trusted_proxies: peers whose X-Forwarded-For is believed (clientip.go)
}

func (s *Server) baseCtx() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}

// meta is public: the sign-in page and install guides read it, so nothing in it may be sensitive.
func (s *Server) meta(w http.ResponseWriter, r *http.Request) error {
	o := s.Cfg.Auth.OIDC
	return writeJSON(w, http.StatusOK, map[string]any{
		"version": version.Version, "commit": version.Commit,
		"password_login": s.Cfg.Auth.PasswordLogin, "session_ttl_secs": int(s.Cfg.Auth.SessionTTL.D().Seconds()),
		"oidc":       map[string]any{"enabled": o.Enabled, "display_name": o.DisplayName},
		"public_url": s.Cfg.HTTP.PublicURL, "install": s.Cfg.Install, "assistant_enabled": s.ai != nil,
		"fips": fips140.Enabled(), // FIPS 140-3 mode: Go Cryptographic Module, approved algorithms only
	})
}

func New(d *db.DB, log *slog.Logger, cfg *config.Server) (*Server, error) {
	box, err := secretbox.New(cfg.Secrets.EncryptionKey, cfg.Secrets.OldEncryptionKeys)
	if err != nil {
		return nil, fmt.Errorf("secrets.encryption_key: %w", err)
	}
	if cfg.Secrets.KMS.Enabled() { // envelope encryption: the static keys above then only decrypt
		w, err := kms.NewWrapper(context.Background(), cfg.Secrets.KMS, nil)
		if err != nil {
			return nil, fmt.Errorf("secrets.kms: %w", err)
		}
		if box, err = secretbox.NewKMS(context.Background(), w, cfg.Secrets.EncryptionKey, cfg.Secrets.OldEncryptionKeys); err != nil {
			return nil, fmt.Errorf("secrets.kms: %w", err)
		}
	}
	eg, err := newEgress(cfg.Workers)
	if err != nil {
		return nil, err
	}
	s := &Server{
		DB: d, Log: log, Cfg: cfg, box: box, egress: eg,
		hooks:         webhookClient(cfg.Workers.AllowPrivateWebhooks, cfg.Workers.AllowedPrivateCIDRs, cfg.Workers.WebhookTimeout.D(), eg),
		conn:          webhookClient(cfg.Workers.AllowPrivateWebhooks, cfg.Workers.AllowedPrivateCIDRs, cfg.Connectors.Timeout.D(), eg),
		limit:         newLimiter(d, "login-ip", cfg.Auth.LoginRateLimit, cfg.Auth.LoginRateWindow.D()),
		lockout:       newLimiter(d, "login-account", cfg.Auth.LockoutThreshold, cfg.Auth.LockoutWindow.D()),
		catch:         newLimiter(d, "catch-ip", 120, time.Minute),
		sighting:      newLimiter(d, "canary-ingest", 120, time.Minute),
		exchangeLimit: newLimiter(d, "token-exchange-ip", 60, time.Minute),
		enrollLimit:   newLimiter(d, "runner-enroll-ip", 30, time.Minute),
	}
	for _, c := range cfg.HTTP.TrustedProxies {
		pf, err := netip.ParsePrefix(strings.TrimSpace(c))
		if err != nil {
			return nil, fmt.Errorf("http.trusted_proxies: %q is not a CIDR", c)
		}
		s.proxies = append(s.proxies, pf.Masked())
	}
	s.rules.Store(&integration.Rules{})
	if err := s.validateFeatureConfig(); err != nil {
		return nil, err
	}
	if a := cfg.Auth.CloudflareAccess; a.Enabled {
		s.access = newAccessVerifier(a.Issuer(), a.Issuer()+"/cdn-cgi/access/certs", a.Audience)
	}
	s.ai = newAssistant(s)
	if s.jobs, err = newJobSigner(cfg, log); err != nil {
		return nil, err
	}
	if s.evidenceKey, err = newEvidenceSigner(context.Background(), cfg, log); err != nil {
		return nil, err
	}
	return s, nil
}

// apiError carries an HTTP status to the client; any other error is logged and returned as 500.
type apiError struct {
	Code int
	Msg  string
}

func (e *apiError) Error() string { return e.Msg }

func errf(code int, format string, a ...any) error { return &apiError{code, fmt.Sprintf(format, a...)} }

var errNotFound = &apiError{http.StatusNotFound, "not found"}

type handler func(w http.ResponseWriter, r *http.Request, p *Principal) error

// wrap authenticates, enforces the minimum role and turns errors into JSON responses.
func (s *Server) wrap(min Role, h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, err := s.authenticate(r)
		need := min
		if err == nil {
			need, err = s.featureGate(r, p.OrgID, min) // a switched-off feature is 404; its role floor can raise min
		}
		if err == nil {
			r, err = s.authorize(r, p, need) // scopes, team roles, and the team scope row-level security enforces
		}
		if err == nil {
			err = h(w, r, p)
		}
		s.writeErr(w, r, err)
	}
}

// public is for unauthenticated endpoints (login, runner channel authenticates itself). A feature the operator
// locked off is refused here; the per-org switch is checked by the handler once it knows the org (requireFeature).
func (s *Server) public(h func(w http.ResponseWriter, r *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if key := featureRoutes()[r.Pattern]; key != "" && s.featureLocked(key) {
			s.writeErr(w, r, featureOff(key))
			return
		}
		s.writeErr(w, r, h(w, r))
	}
}

func (s *Server) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	if err == nil {
		return
	}
	var ae *apiError
	switch {
	case errors.As(err, &ae):
	case errors.Is(err, pgx.ErrNoRows):
		ae = errNotFound
	case pgCode(err) == "42501": // row-level security refused a write: a team-scoped principal touched another team's row
		ae = &apiError{http.StatusForbidden, "not allowed for your teams"}
	default:
		s.Log.Error("request failed", "method", r.Method, "path", logPath(r), "err", err)
		ae = &apiError{http.StatusInternalServerError, "internal error"}
	}
	_ = writeJSON(w, ae.Code, map[string]string{"error": ae.Msg}) // the client has gone; nothing left to tell it
}

func writeJSON(w http.ResponseWriter, code int, v any) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	return json.NewEncoder(w).Encode(v)
}

func (s *Server) readJSON(r *http.Request, v any) error {
	return readJSONMax(r, v, s.Cfg.HTTP.MaxBodyBytes)
}

func readJSONMax(r *http.Request, v any, max int) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, int64(max)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errf(http.StatusBadRequest, "invalid JSON body: %v", err)
	}
	return nil
}

func (s *Server) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	m.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.DB.Pool.Ping(r.Context()); err != nil {
			http.Error(w, "db unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})

	m.HandleFunc("POST /api/v1/auth/login", s.public(s.login))
	m.HandleFunc("GET /api/v1/meta", s.public(s.meta))
	m.HandleFunc("GET /api/v1/auth/oidc/start", s.oidcStart)
	m.HandleFunc("GET /api/v1/auth/oidc/callback", s.oidcCallback)
	m.HandleFunc("POST /api/v1/auth/logout", s.wrap(Viewer, s.logout))
	m.HandleFunc("GET /api/v1/me", s.wrap(Viewer, s.me))

	m.HandleFunc("GET /api/v1/overview", s.wrap(Viewer, s.overview))
	m.HandleFunc("GET /api/v1/runs", s.wrap(Viewer, s.listRuns))
	m.HandleFunc("POST /api/v1/runs", s.wrap(Operator, s.createRuns))
	m.HandleFunc("GET /api/v1/runs/{id}", s.wrap(Viewer, s.getRun))
	m.HandleFunc("POST /api/v1/runs/{id}/approve", s.wrap(Approver, s.approveRun))
	m.HandleFunc("POST /api/v1/runs/{id}/reject", s.wrap(Approver, s.rejectRun))
	m.HandleFunc("GET /api/v1/runs/{id}/attestation", s.wrap(Viewer, s.getAttestation))
	m.HandleFunc("GET /api/v1/runs/{id}/blast-radius", s.wrap(Viewer, s.runBlastRadius))
	m.HandleFunc("GET /api/v1/findings", s.wrap(Viewer, s.listFindings))
	m.HandleFunc("PATCH /api/v1/findings/{id}", s.wrap(Operator, s.updateFinding))
	m.HandleFunc("POST /api/v1/findings/{id}/verify", s.wrap(Operator, s.verifyFinding))
	m.HandleFunc("POST /api/v1/findings/{id}/accept", s.wrap(Approver, s.acceptFinding))
	m.HandleFunc("POST /api/v1/findings/{id}/accept/approve", s.wrap(Approver, s.approveAcceptance))
	m.HandleFunc("POST /api/v1/findings/{id}/accept/cancel", s.wrap(Approver, s.cancelAcceptance))
	m.HandleFunc("POST /api/v1/abort", s.wrap(Admin, s.abortAll))
	m.HandleFunc("GET /api/v1/halts", s.wrap(Viewer, s.listHalts))
	m.HandleFunc("POST /api/v1/halts", s.wrap(Approver, s.postHalt))
	m.HandleFunc("POST /api/v1/halts/drill", s.wrap(Admin, s.startDrill))
	m.HandleFunc("POST /api/v1/halts/breakglass", s.public(s.breakglassHalt))
	m.HandleFunc("POST /api/v1/halts/{id}/resume", s.wrap(Approver, s.requestResume))
	m.HandleFunc("POST /api/v1/halts/{id}/approve", s.wrap(Approver, s.approveResume))
	m.HandleFunc("GET /api/v1/breakglass", s.wrap(Admin, s.listBreakglass))
	m.HandleFunc("POST /api/v1/breakglass", s.wrap(Admin, s.createBreakglass))
	m.HandleFunc("DELETE /api/v1/breakglass/{id}", s.wrap(Admin, s.deleteBreakglass))
	m.HandleFunc("GET /api/v1/killswitch/settings", s.wrap(Viewer, s.getKillswitchSettings))
	m.HandleFunc("PUT /api/v1/killswitch/settings", s.wrap(Admin, s.putKillswitchSettings))
	m.HandleFunc("GET /api/v1/guard/policy", s.wrap(Viewer, s.guardPolicy))
	m.HandleFunc("GET /api/v1/containments", s.wrap(Viewer, s.listContainments))
	m.HandleFunc("POST /api/v1/containments", s.wrap(Admin, s.createContainment))
	m.HandleFunc("POST /api/v1/containments/{id}/restore", s.wrap(Admin, s.requestRestore))
	m.HandleFunc("POST /api/v1/containments/{id}/approve", s.wrap(Admin, s.approveRestore))
	m.HandleFunc("POST /api/v1/clusters/{id}/enroll-token", s.wrap(Admin, s.reenrollCluster))
	m.HandleFunc("POST /api/v1/clusters/{id}/reenroll", s.wrap(Admin, s.reenrollCluster))
	m.HandleFunc("POST /api/v1/halts/{id}/reenroll", s.wrap(Admin, s.reenrollHalt))
	m.HandleFunc("GET /api/v1/webauthn/credentials", s.wrap(Viewer, s.listSecurityKeys))
	m.HandleFunc("DELETE /api/v1/webauthn/credentials/{id}", s.wrap(Viewer, s.deleteSecurityKey))
	m.HandleFunc("POST /api/v1/webauthn/register/begin", s.wrap(Viewer, s.webauthnRegisterBegin))
	m.HandleFunc("POST /api/v1/webauthn/register/finish", s.wrap(Viewer, s.webauthnRegisterFinish))
	m.HandleFunc("POST /api/v1/webauthn/assert/begin", s.wrap(Viewer, s.webauthnAssertBegin))
	m.HandleFunc("POST /integrations/incidents/{name}", s.public(s.incidentWebhook))

	m.HandleFunc("GET /api/v1/scenarios", s.wrap(Viewer, s.listScenarios))
	m.HandleFunc("GET /api/v1/scenarios/{id}", s.wrap(Viewer, s.getScenario))
	m.HandleFunc("GET /api/v1/scenarios/{id}/carrier", s.wrap(Viewer, s.getScenarioCarrier))
	m.HandleFunc("GET /api/v1/controls", s.wrap(Viewer, s.listControls))

	m.HandleFunc("GET /api/v1/attack-paths", s.wrap(Viewer, s.listAttackPaths))
	m.HandleFunc("GET /api/v1/paths", s.wrap(Viewer, s.listPaths))
	m.HandleFunc("GET /api/v1/paths/{id}", s.wrap(Viewer, s.getPath))
	m.HandleFunc("POST /api/v1/paths/{id}/check", s.wrap(Operator, s.checkPath))
	m.HandleFunc("GET /api/v1/paths/checks/{id}", s.wrap(Viewer, s.getPathCheck))
	m.HandleFunc("POST /api/v1/paths/import", s.wrap(Operator, s.importPaths))
	m.HandleFunc("DELETE /api/v1/paths/imported/{id}", s.wrap(Operator, s.deleteImportedPath))
	m.HandleFunc("GET /api/v1/paths/fixes", s.wrap(Viewer, s.listPathFixes))
	m.HandleFunc("POST /api/v1/paths/fixes/{fix}/mitigation", s.wrap(Approver, s.createPathMitigation))
	m.HandleFunc("POST /api/v1/paths/whatif", s.wrap(Viewer, s.whatIfPaths))
	m.HandleFunc("POST /api/v1/paths/{id}/detections", s.wrap(Operator, s.recordDetections))
	m.HandleFunc("POST /api/v1/sigma/coverage", s.wrap(Viewer, s.sigmaCoverage))
	m.HandleFunc("GET /api/v1/agent-exposure", s.wrap(Viewer, s.listAgentExposure))
	m.HandleFunc("GET /api/v1/tripwires", s.wrap(Viewer, s.listTripwires))
	m.HandleFunc("POST /api/v1/tripwires", s.wrap(Operator, s.createTripwire))
	m.HandleFunc("PATCH /api/v1/tripwires/{id}", s.wrap(Operator, s.updateTripwire))
	m.HandleFunc("DELETE /api/v1/tripwires/{id}", s.wrap(Admin, s.deleteTripwire))
	m.HandleFunc("GET /api/v1/tripwire-hits", s.wrap(Viewer, s.listTripwireHits))
	m.HandleFunc("GET /api/v1/mcp-drift", s.wrap(Viewer, s.listMCPDrift))
	m.HandleFunc("POST /api/v1/mcp-drift/check", s.wrap(Operator, s.checkMCPDrift))
	m.HandleFunc("GET /api/v1/mcp-drift/settings", s.wrap(Viewer, s.getMCPDriftSettings))
	m.HandleFunc("PUT /api/v1/mcp-drift/settings", s.wrap(Admin, s.putMCPDriftSettings))
	m.HandleFunc("POST /api/v1/mcp-drift/{id}/approve", s.wrap(Approver, s.decideMCPDrift(true)))
	m.HandleFunc("POST /api/v1/mcp-drift/{id}/reject", s.wrap(Approver, s.decideMCPDrift(false)))
	m.HandleFunc("GET /api/v1/agents/{id}/least-privilege", s.wrap(Viewer, s.agentLeastPrivilege))
	m.HandleFunc("/t/{token}", s.public(s.canaryCatch(s.catchTripwire)))
	m.HandleFunc("/t/{token}/{rest...}", s.public(s.canaryCatch(s.catchTripwire)))
	m.HandleFunc("GET /api/v1/canaries", s.wrap(Viewer, s.listCanaries))
	m.HandleFunc("POST /api/v1/canaries", s.wrap(Approver, s.createCanary))
	m.HandleFunc("PATCH /api/v1/canaries/{id}", s.wrap(Approver, s.updateCanary))
	m.HandleFunc("DELETE /api/v1/canaries/{id}", s.wrap(Approver, s.deleteCanary))
	m.HandleFunc("POST /api/v1/canaries/{id}/rotate", s.wrap(Approver, s.rotateCanaryNow))
	m.HandleFunc("GET /api/v1/canaries/{id}/honey", s.wrap(Approver, s.honeyArtifact))
	m.HandleFunc("GET /api/v1/canaries/stores", s.wrap(Viewer, s.listCanaryStores))
	m.HandleFunc("GET /api/v1/canaries/kinds", s.wrap(Viewer, s.listCanaryKinds))
	m.HandleFunc("GET /api/v1/canaries/coverage", s.wrap(Viewer, s.canaryCoverage))
	m.HandleFunc("GET /api/v1/canaries/placements", s.wrap(Viewer, s.listPlacements))
	m.HandleFunc("GET /api/v1/canaries/{id}/placements", s.wrap(Viewer, s.listPlacements))
	m.HandleFunc("POST /api/v1/canaries/{id}/placements", s.wrap(Approver, s.createPlacement))
	m.HandleFunc("DELETE /api/v1/canaries/{id}/placements/{pid}", s.wrap(Approver, s.deletePlacement))
	m.HandleFunc("POST /api/v1/canaries/{id}/placements/{pid}/verify", s.wrap(Operator, s.verifyPlacement))
	m.HandleFunc("POST /api/v1/canaries/generate", s.wrap(Approver, s.generateCanary))
	m.HandleFunc("GET /api/v1/beacons/{token}", s.public(s.fireBeacon))
	m.HandleFunc("POST /api/v1/beacons/{token}", s.public(s.fireBeacon))
	m.HandleFunc("GET /api/v1/canaries/sightings", s.wrap(Viewer, s.listCanarySightings))
	m.HandleFunc("GET /api/v1/canaries/fingerprints", s.wrap(Viewer, s.canaryFingerprints))
	m.HandleFunc("POST /api/v1/canaries/sightings", s.wrap(Operator, s.ingestSightings))
	m.HandleFunc("PATCH /api/v1/canaries/sightings/{id}", s.wrap(Operator, s.updateCanarySighting))
	m.HandleFunc("POST /api/v1/approvals/check", s.wrap(Operator, s.checkApprovals))
	m.HandleFunc("GET /api/v1/agents/catalog", s.wrap(Viewer, s.agentCatalog))
	m.HandleFunc("GET /api/v1/agents", s.wrap(Viewer, s.listAgents))
	m.HandleFunc("POST /api/v1/agents", s.wrap(Admin, s.createAgent))
	m.HandleFunc("GET /api/v1/agents/{id}", s.wrap(Viewer, s.getAgent))
	m.HandleFunc("PATCH /api/v1/agents/{id}", s.wrap(Admin, s.updateAgent))
	m.HandleFunc("DELETE /api/v1/agents/{id}", s.wrap(Admin, s.deleteAgent))
	m.HandleFunc("GET /api/v1/integrations/providers", s.wrap(Viewer, s.listProviders))
	m.HandleFunc("GET /api/v1/integrations", s.wrap(Viewer, s.listIntegrations))
	m.HandleFunc("POST /api/v1/integrations", s.wrap(Admin, s.createIntegration))
	m.HandleFunc("GET /api/v1/integrations/{id}", s.wrap(Viewer, s.getIntegration))
	m.HandleFunc("PATCH /api/v1/integrations/{id}", s.wrap(Admin, s.updateIntegration))
	m.HandleFunc("DELETE /api/v1/integrations/{id}", s.wrap(Admin, s.deleteIntegration))
	m.HandleFunc("POST /api/v1/integrations/{id}/test", s.wrap(Operator, s.requestTask("test")))
	m.HandleFunc("POST /api/v1/integrations/{id}/discover", s.wrap(Operator, s.requestTask("discover")))
	m.HandleFunc("GET /api/v1/targets", s.wrap(Viewer, s.listTargets))
	m.HandleFunc("GET /api/v1/targets/{id}", s.wrap(Viewer, s.getTarget))
	m.HandleFunc("GET /api/v1/inventory/aibom", s.wrap(Viewer, s.getAIBOM))

	m.HandleFunc("GET /api/v1/clusters", s.wrap(Viewer, s.listClusters))
	m.HandleFunc("POST /api/v1/clusters", s.wrap(Admin, s.createCluster))
	m.HandleFunc("DELETE /api/v1/clusters/{id}", s.wrap(Admin, s.deleteCluster))
	m.HandleFunc("POST /api/v1/clusters/{id}/gate-token", s.wrap(Admin, s.createGateToken))
	m.HandleFunc("GET /api/v1/gate", s.wrap(Viewer, s.gateCheck))
	m.HandleFunc("POST /gate/v1/{token}/admission", s.public(s.gateAdmission))

	m.HandleFunc("GET /api/v1/schedules", s.wrap(Viewer, s.listSchedules))
	m.HandleFunc("POST /api/v1/schedules", s.wrap(Approver, s.createSchedule))
	m.HandleFunc("PATCH /api/v1/schedules/{id}", s.wrap(Approver, s.updateSchedule))
	m.HandleFunc("DELETE /api/v1/schedules/{id}", s.wrap(Approver, s.deleteSchedule))

	m.HandleFunc("GET /api/v1/policies", s.wrap(Viewer, s.listPolicies))
	m.HandleFunc("POST /api/v1/policies", s.wrap(Admin, s.createPolicy))
	m.HandleFunc("GET /api/v1/policies/template", s.wrap(Viewer, s.policyTemplate))
	m.HandleFunc("POST /api/v1/policies/validate", s.wrap(Operator, s.validatePolicy))
	m.HandleFunc("POST /api/v1/policies/evaluate", s.wrap(Operator, s.evaluatePolicy))
	m.HandleFunc("GET /api/v1/policies/{id}", s.wrap(Viewer, s.getPolicy))
	m.HandleFunc("PATCH /api/v1/policies/{id}", s.wrap(Admin, s.updatePolicy))
	m.HandleFunc("DELETE /api/v1/policies/{id}", s.wrap(Admin, s.deletePolicy))
	m.HandleFunc("POST /api/v1/policies/{id}/versions", s.wrap(Admin, s.addPolicyVersion))
	m.HandleFunc("POST /api/v1/policies/{id}/versions/{version}/approve", s.wrap(Admin, s.decideGovVersion(true)))
	m.HandleFunc("POST /api/v1/policies/{id}/versions/{version}/reject", s.wrap(Admin, s.decideGovVersion(false)))
	m.HandleFunc("GET /api/v1/governance/settings", s.wrap(Viewer, s.getGovernance))
	m.HandleFunc("PUT /api/v1/governance/settings", s.wrap(Admin, s.putGovernance))

	m.HandleFunc("GET /api/v1/tokens", s.wrap(Viewer, s.listTokens))
	m.HandleFunc("POST /api/v1/tokens", s.wrap(Operator, s.createToken))
	m.HandleFunc("DELETE /api/v1/tokens/{id}", s.wrap(Viewer, s.deleteToken))

	// identity: teams, service accounts and scoped tokens, MFA, CI federation, SCIM, multi-org (identity.go and friends)
	m.HandleFunc("POST /api/v1/auth/mfa", s.public(s.mfaLogin))
	m.HandleFunc("POST /api/v1/auth/mfa/enroll", s.public(s.mfaLoginEnroll))
	m.HandleFunc("POST /api/v1/auth/mfa/webauthn", s.public(s.mfaLoginWebAuthn))
	m.HandleFunc("POST /api/v1/auth/token-exchange", s.public(s.tokenExchange))
	m.HandleFunc("GET /api/v1/mfa", s.wrap(Viewer, s.getMFA))
	m.HandleFunc("POST /api/v1/mfa/totp", s.wrap(Viewer, s.enrollTOTP))
	m.HandleFunc("POST /api/v1/mfa/totp/activate", s.wrap(Viewer, s.activateTOTP))
	m.HandleFunc("POST /api/v1/mfa/totp/disable", s.wrap(Viewer, s.disableTOTP))
	m.HandleFunc("POST /api/v1/users/{id}/mfa-reset", s.wrap(Admin, s.resetMFA))
	m.HandleFunc("PUT /api/v1/users/{id}/access", s.wrap(Admin, s.setUserAccess))
	m.HandleFunc("GET /api/v1/identity", s.wrap(Admin, s.getIdentity))
	m.HandleFunc("POST /api/v1/identity/preview", s.wrap(Admin, s.previewIdentity))
	m.HandleFunc("PUT /api/v1/identity/settings", s.wrap(Admin, s.putIdentitySettings))
	m.HandleFunc("GET /api/v1/teams", s.wrap(Viewer, s.listTeams))
	m.HandleFunc("POST /api/v1/teams", s.wrap(Admin, s.createTeam))
	m.HandleFunc("GET /api/v1/teams/{id}", s.wrap(Viewer, s.getTeam))
	m.HandleFunc("PATCH /api/v1/teams/{id}", s.wrap(Admin, s.updateTeam))
	m.HandleFunc("DELETE /api/v1/teams/{id}", s.wrap(Admin, s.deleteTeam))
	m.HandleFunc("PUT /api/v1/teams/{id}/members/{user}", s.wrap(Admin, s.putTeamMember))
	m.HandleFunc("DELETE /api/v1/teams/{id}/members/{user}", s.wrap(Admin, s.deleteTeamMember))
	m.HandleFunc("PUT /api/v1/teams/{id}/resources/{kind}/{rid}", s.wrap(Admin, s.assignTeamResource))
	m.HandleFunc("DELETE /api/v1/teams/{id}/resources/{kind}/{rid}", s.wrap(Admin, s.assignTeamResource))
	m.HandleFunc("GET /api/v1/service-accounts", s.wrap(Admin, s.listServiceAccounts))
	m.HandleFunc("POST /api/v1/service-accounts", s.wrap(Admin, s.createServiceAccount))
	m.HandleFunc("DELETE /api/v1/service-accounts/{id}", s.wrap(Admin, s.deleteServiceAccount))
	m.HandleFunc("GET /api/v1/service-accounts/{id}/tokens", s.wrap(Admin, s.listServiceAccountTokens))
	m.HandleFunc("POST /api/v1/service-accounts/{id}/tokens", s.wrap(Admin, s.createServiceAccountToken))
	m.HandleFunc("DELETE /api/v1/service-accounts/{id}/tokens/{tid}", s.wrap(Admin, s.deleteServiceAccountToken))
	m.HandleFunc("GET /api/v1/sys/orgs", s.wrap(Viewer, s.listOrgs)) // super-admins only (checked in the handler)
	m.HandleFunc("POST /api/v1/sys/orgs", s.wrap(Viewer, s.createOrg))
	m.HandleFunc("PATCH /api/v1/sys/orgs/{id}", s.wrap(Viewer, s.updateOrgStatus))
	m.HandleFunc("POST /api/v1/sys/orgs/{id}/admins", s.wrap(Viewer, s.inviteOrgAdmin))
	m.HandleFunc("GET /scim/v2/Users", s.scim(s.scimListUsers))
	m.HandleFunc("POST /scim/v2/Users", s.scim(s.scimCreateUser))
	m.HandleFunc("GET /scim/v2/Users/{id}", s.scim(s.scimGetUser))
	m.HandleFunc("PUT /scim/v2/Users/{id}", s.scim(s.scimReplaceUser))
	m.HandleFunc("PATCH /scim/v2/Users/{id}", s.scim(s.scimPatchUser))
	m.HandleFunc("DELETE /scim/v2/Users/{id}", s.scim(s.scimDeleteUser))
	m.HandleFunc("GET /scim/v2/Groups", s.scim(s.scimListGroups))
	m.HandleFunc("POST /scim/v2/Groups", s.scim(s.scimCreateGroup))
	m.HandleFunc("GET /scim/v2/Groups/{id}", s.scim(s.scimGetGroup))
	m.HandleFunc("PUT /scim/v2/Groups/{id}", s.scim(s.scimReplaceGroup))
	m.HandleFunc("PATCH /scim/v2/Groups/{id}", s.scim(s.scimPatchGroup))
	m.HandleFunc("DELETE /scim/v2/Groups/{id}", s.scim(s.scimDeleteGroup))
	m.HandleFunc("GET /scim/v2/ServiceProviderConfig", s.scim(s.scimServiceProviderConfig))
	m.HandleFunc("GET /scim/v2/ResourceTypes", s.scim(s.scimResourceTypes))
	m.HandleFunc("GET /scim/v2/Schemas", s.scim(s.scimSchemas))

	m.HandleFunc("GET /api/v1/users", s.wrap(Admin, s.listUsers))
	m.HandleFunc("POST /api/v1/users", s.wrap(Admin, s.createUser))
	m.HandleFunc("PATCH /api/v1/users/{id}", s.wrap(Admin, s.updateUser))

	m.HandleFunc("GET /api/v1/notifiers", s.wrap(Admin, s.listNotifiers))
	m.HandleFunc("POST /api/v1/notifiers", s.wrap(Admin, s.createNotifier))
	m.HandleFunc("DELETE /api/v1/notifiers/{id}", s.wrap(Admin, s.deleteNotifier))
	m.HandleFunc("GET /api/v1/connectors/kinds", s.wrap(Admin, s.listConnectorKinds))
	m.HandleFunc("GET /api/v1/connectors", s.wrap(Admin, s.listConnectors))
	m.HandleFunc("POST /api/v1/connectors", s.wrap(Admin, s.createConnector))
	m.HandleFunc("PATCH /api/v1/connectors/{id}", s.wrap(Admin, s.updateConnector))
	m.HandleFunc("DELETE /api/v1/connectors/{id}", s.wrap(Admin, s.deleteConnector))
	m.HandleFunc("POST /api/v1/connectors/{id}/test", s.wrap(Admin, s.testConnector))
	m.HandleFunc("POST /integrations/slack/actions/{id}", s.public(s.slackActions))

	m.HandleFunc("GET /api/v1/features", s.wrap(Viewer, s.listFeatures)) // feature switches (features.go)
	m.HandleFunc("PUT /api/v1/features/{key}", s.wrap(Admin, s.putFeature))
	m.HandleFunc("GET /api/v1/org", s.wrap(Viewer, s.getOrg))
	m.HandleFunc("PATCH /api/v1/org", s.wrap(Admin, s.updateOrg))
	m.HandleFunc("GET /api/v1/audit", s.wrap(Viewer, s.listAudit))
	m.HandleFunc("GET /api/v1/audit/verify", s.wrap(Admin, s.verifyAudit))
	m.HandleFunc("GET /api/v1/audit/checkpoints", s.wrap(Viewer, s.listCheckpoints)) // signed chain heads (checkpoints.go)
	m.HandleFunc("GET /api/v1/audit/export", s.wrap(Viewer, s.exportAudit))
	m.HandleFunc("GET /api/v1/evidence/key", s.public(s.evidenceKeyPEM))
	m.HandleFunc("GET /api/v1/evidence-pack", s.wrap(Viewer, s.evidencePack)) // evidencepack.go
	m.HandleFunc("GET /api/v1/export/ocsf", s.wrap(Viewer, s.exportOCSF))     // exports.go
	m.HandleFunc("GET /api/v1/export/sigma", s.wrap(Viewer, s.exportSigma))
	m.HandleFunc("GET /api/v1/export/agent-paths", s.wrap(Viewer, s.exportAgentPaths))
	m.HandleFunc("GET /api/v1/runs/{id}/sigma", s.wrap(Viewer, s.runSigma))

	m.HandleFunc("GET /api/v1/intel", s.wrap(Viewer, s.listIntel))
	m.HandleFunc("GET /api/v1/intel/status", s.wrap(Viewer, s.intelStatus))
	m.HandleFunc("POST /api/v1/intel/sync", s.wrap(Admin, s.triggerIntelSync))
	m.HandleFunc("GET /api/v1/intel/{id}", s.wrap(Viewer, s.getIntel))
	// vulnerability matches (test requests): every write checks the org's vuln.* role mapping as well
	m.HandleFunc("GET /api/v1/vulns/matches", s.wrap(Viewer, s.listVulnMatches))
	m.HandleFunc("GET /api/v1/vulns/matches/{id}", s.wrap(Viewer, s.getVulnMatch))
	m.HandleFunc("PATCH /api/v1/vulns/matches/{id}", s.wrap(Operator, s.updateVulnMatch))
	m.HandleFunc("POST /api/v1/vulns/matches/{id}/policy", s.wrap(Operator, s.decideVulnPolicy))
	m.HandleFunc("POST /api/v1/vulns/matches/{id}/test", s.wrap(Operator, s.testVulnMatch))
	m.HandleFunc("GET /api/v1/vulns/settings", s.wrap(Viewer, s.getVulnSettings))
	m.HandleFunc("PUT /api/v1/vulns/settings", s.wrap(Admin, s.putVulnSettings))
	m.HandleFunc("GET /api/v1/imports", s.wrap(Viewer, s.listImports))
	m.HandleFunc("POST /api/v1/imports", s.wrap(Operator, s.createImport))
	m.HandleFunc("GET /api/v1/imports/findings", s.wrap(Viewer, s.listScanFindings))
	m.HandleFunc("PATCH /api/v1/imports/findings/{id}", s.wrap(Operator, s.updateScanFinding))

	m.HandleFunc("GET /api/v1/posture", s.wrap(Viewer, s.getPosture))
	m.HandleFunc("GET /api/v1/exposure", s.wrap(Viewer, s.getExposure))
	m.HandleFunc("POST /api/v1/assistant", s.wrap(Viewer, s.askAssistant))
	// breach -> proven fix (fixes.go), generated attacks (generate.go), traces as tests (traces.go), risk (risk.go)
	m.HandleFunc("GET /api/v1/findings/{id}/fixes", s.wrap(Viewer, s.listFixes))
	m.HandleFunc("POST /api/v1/findings/{id}/fixes/{fix}/apply", s.wrap(Approver, s.applyFix))
	m.HandleFunc("POST /api/v1/findings/{id}/fixes/{fix}/approve", s.wrap(Approver, s.approveFix))
	m.HandleFunc("POST /api/v1/findings/{id}/fixes/{fix}/verify", s.wrap(Operator, s.verifyFix))
	m.HandleFunc("POST /api/v1/vulns/matches/{id}/policy/apply", s.wrap(Approver, s.applyVulnPolicy))
	m.HandleFunc("GET /api/v1/guard/rules", s.wrap(Viewer, s.listGuardRules))
	m.HandleFunc("DELETE /api/v1/guard/rules/{id}", s.wrap(Approver, s.retireGuardRule))
	m.HandleFunc("POST /api/v1/guard/rules/{id}/approve", s.wrap(Approver, s.approveGuardRule))
	m.HandleFunc("POST /api/v1/agents/{id}/policy-rules", s.wrap(Operator, s.structurePolicy))
	m.HandleFunc("POST /api/v1/agents/{id}/generate", s.wrap(Operator, s.generateAttacks))
	m.HandleFunc("GET /api/v1/scenario-drafts", s.wrap(Viewer, s.listDrafts))
	m.HandleFunc("GET /api/v1/scenario-drafts/{id}", s.wrap(Viewer, s.getDraft))
	m.HandleFunc("POST /api/v1/scenario-drafts/{id}/approve", s.wrap(Approver, s.decideDraft(true)))
	m.HandleFunc("POST /api/v1/scenario-drafts/{id}/reject", s.wrap(Approver, s.decideDraft(false)))
	m.HandleFunc("GET /api/v1/traces", s.wrap(Viewer, s.listTraces))
	m.HandleFunc("POST /api/v1/traces", s.wrap(Operator, s.importTraces))
	m.HandleFunc("GET /api/v1/traces/{id}", s.wrap(Viewer, s.getTrace))
	m.HandleFunc("POST /api/v1/traces/{id}/sessions/{session}/replay", s.wrap(Operator, s.replayTrace))
	m.HandleFunc("POST /otlp/v1/traces", s.wrap(Operator, s.otlpTraces))
	m.HandleFunc("GET /api/v1/risk", s.wrap(Viewer, s.listRisk))
	m.HandleFunc("GET /api/v1/agents/{id}/risk", s.wrap(Viewer, s.getAgentRisk))
	m.HandleFunc("GET /api/v1/agents/{id}/changes", s.wrap(Viewer, s.listAgentChanges))
	m.HandleFunc("PUT /api/v1/agents/{id}/risk-profile", s.wrap(Admin, s.putRiskProfile))
	// network policies, profiles, run windows, agent load caps (netpolicy.go)
	m.HandleFunc("GET /api/v1/agents/{id}/network-policy", s.wrap(Viewer, s.getNetworkPolicy))
	m.HandleFunc("PUT /api/v1/agents/{id}/network-policy", s.wrap(Admin, s.putNetworkPolicy))
	m.HandleFunc("GET /api/v1/agents/{id}/network-policy/export", s.wrap(Viewer, s.exportNetworkPolicy))
	m.HandleFunc("POST /api/v1/network-policies/{id}/versions/{version}/approve", s.wrap(Approver, s.decidePolicyVersion(true)))
	m.HandleFunc("POST /api/v1/network-policies/{id}/versions/{version}/reject", s.wrap(Approver, s.decidePolicyVersion(false)))
	m.HandleFunc("GET /api/v1/network-profiles", s.wrap(Viewer, s.listNetworkProfiles))
	m.HandleFunc("PUT /api/v1/network-profiles/{name}", s.wrap(Admin, s.putNetworkProfile))
	m.HandleFunc("GET /api/v1/run-windows", s.wrap(Viewer, s.listRunWindows))
	m.HandleFunc("PUT /api/v1/run-windows", s.wrap(Admin, s.putRunWindow))
	m.HandleFunc("DELETE /api/v1/run-windows", s.wrap(Admin, s.deleteRunWindow))
	m.HandleFunc("GET /api/v1/agents/{id}/limits", s.wrap(Viewer, s.getAgentLimits))
	m.HandleFunc("PUT /api/v1/agents/{id}/limits", s.wrap(Admin, s.putAgentLimits))
	// retention, PII redaction and legal hold (retention.go)
	m.HandleFunc("GET /api/v1/retention/settings", s.wrap(Viewer, s.getRetention))
	m.HandleFunc("PUT /api/v1/retention/settings", s.wrap(Admin, s.putRetention))
	m.HandleFunc("POST /api/v1/runs/{id}/legal-hold", s.wrap(Admin, s.legalHold("runs")))
	m.HandleFunc("POST /api/v1/findings/{id}/legal-hold", s.wrap(Admin, s.legalHold("findings")))
	m.HandleFunc("GET /api/v1/system/egress", s.wrap(Admin, s.getEgress)) // corporate proxy settings, read-only (egress.go)
	m.HandleFunc("GET /api/v1/public/trust/{slug}", s.public(s.publicTrust))
	// executive report, public badges and security.txt (execreport.go, badge.go)
	m.HandleFunc("GET /api/v1/reports/executive", s.wrap(Viewer, s.executiveReport))
	m.HandleFunc("GET /api/v1/reports/coverage", s.wrap(Viewer, s.coverageReport)) // framework control coverage (coverage.go)
	m.HandleFunc("GET /badge/{slug}/{file}", s.public(s.publicBadge))
	m.HandleFunc("GET /.well-known/security.txt", s.securityTxt)
	// remote MCP server for AI assistants: Streamable HTTP, bearer API tokens (mcp.go)
	m.HandleFunc("POST /mcp", s.mcpHandler(m)) // GET and DELETE: 405, no server stream and no sessions
	m.HandleFunc("GET /.well-known/oauth-protected-resource", s.public(s.mcpResourceMetadata))
	m.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", s.public(s.mcpResourceMetadata))

	// Evaluate: simulated-caller quality runs, production call ingest, comparison and drift (eval*.go)
	m.HandleFunc("GET /api/v1/eval/suites", s.wrap(Viewer, s.evalSuites))
	m.HandleFunc("GET /api/v1/eval/personas", s.wrap(Viewer, s.evalPersonas))
	m.HandleFunc("GET /api/v1/eval/metrics", s.wrap(Viewer, s.evalMetrics))
	m.HandleFunc("GET /api/v1/eval/runs", s.wrap(Viewer, s.listEvalRuns))
	m.HandleFunc("POST /api/v1/eval/runs", s.wrap(Operator, s.createEvalRun))
	m.HandleFunc("POST /api/v1/eval/runs/import", s.wrap(Operator, s.importEvalRun))
	m.HandleFunc("GET /api/v1/eval/runs/{id}", s.wrap(Viewer, s.getEvalRun))
	m.HandleFunc("GET /api/v1/eval/runs/{id}/conversations", s.wrap(Viewer, s.evalRunConversations))
	m.HandleFunc("GET /api/v1/eval/compare", s.wrap(Viewer, s.evalCompare))
	m.HandleFunc("GET /api/v1/eval/conversations", s.wrap(Viewer, s.listEvalConversations))
	m.HandleFunc("GET /api/v1/eval/conversations/{id}", s.wrap(Viewer, s.getEvalConversation))
	m.HandleFunc("GET /api/v1/eval/conversations/{id}/audio", s.wrap(Viewer, s.evalConversationAudio))
	m.HandleFunc("POST /api/v1/eval/conversations/{id}/to-scenario", s.wrap(Operator, s.evalToScenario))
	m.HandleFunc("GET /api/v1/eval/drift", s.wrap(Viewer, s.evalDrift))
	m.HandleFunc("GET /api/v1/eval/improvements", s.wrap(Viewer, s.listEvalImprovements))
	m.HandleFunc("GET /api/v1/eval/benchmarks", s.wrap(Viewer, s.evalBenchmarks))
	m.HandleFunc("GET /api/v1/eval/sources", s.wrap(Viewer, s.listEvalSources))
	m.HandleFunc("POST /api/v1/eval/sources", s.wrap(Admin, s.createEvalSource))
	m.HandleFunc("PATCH /api/v1/eval/sources/{id}", s.wrap(Admin, s.updateEvalSource))
	m.HandleFunc("DELETE /api/v1/eval/sources/{id}", s.wrap(Admin, s.deleteEvalSource))
	m.HandleFunc("POST /api/v1/eval/sources/{id}/rotate", s.wrap(Admin, s.rotateEvalSource))
	m.HandleFunc("POST /api/v1/eval/ingest/{source}", s.public(s.evalIngest)) // HMAC-signed vendor webhooks

	m.HandleFunc("POST /runner/v1/enroll", s.public(s.runnerEnroll))
	m.HandleFunc("POST /runner/v1/lease", s.public(s.runnerLease))
	m.HandleFunc("POST /runner/v1/runs/{id}/result", s.public(s.runnerResult))
	m.HandleFunc("POST /runner/v1/runs/{id}/heartbeat", s.public(s.runnerHeartbeat))
	m.HandleFunc("POST /runner/v1/tasks/{id}/result", s.public(s.runnerTaskResult))
	m.HandleFunc("POST /runner/v1/placements/{id}/result", s.public(s.runnerPlacementResult))
	m.HandleFunc("POST /runner/v1/runs/{id}/refuse", s.public(s.runnerRefuse))
	m.HandleFunc("POST /runner/v1/eval/lease", s.public(s.runnerEvalLease))
	m.HandleFunc("POST /runner/v1/eval/{id}/heartbeat", s.public(s.runnerEvalHeartbeat))
	m.HandleFunc("POST /runner/v1/eval/{id}/result", s.public(s.runnerEvalResult))
	m.HandleFunc("POST /runner/v1/eval/{id}/refuse", s.public(s.runnerEvalRefuse))
	m.HandleFunc("POST /runner/v1/halt", s.public(s.runnerHaltWatch))
	m.HandleFunc("POST /runner/v1/halt/ack", s.public(s.runnerHaltAck))

	m.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) { // same JSON error shape as every other API error
		_ = writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	})
	if s.Cfg.HTTP.UIDir != "" {
		m.Handle("/", spa(s.Cfg.HTTP.UIDir))
	}
	return s.middleware(m)
}

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", csp)
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		if s.secure(r) {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store") // API answers carry tenant data; handlers that are public override this
		}
		// CSRF: cross-site pages cannot send a JSON body without a CORS preflight, which we never grant.
		// Slack callbacks are form-encoded and authenticated by their signature, not a cookie. Tripwire catch
		// endpoints use no cookie or session and must record whatever a decoy is sent, form and text bodies included.
		if (r.Method == http.MethodPost || r.Method == http.MethodPatch || r.Method == http.MethodPut || r.Method == http.MethodDelete) &&
			r.ContentLength != 0 && !strings.HasPrefix(r.URL.Path, "/integrations/slack/") && !strings.HasPrefix(r.URL.Path, "/t/") &&
			!strings.HasPrefix(r.URL.Path, "/scim/") && // SCIM sends application/scim+json, bearer-authenticated only
			!strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			_ = writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "Content-Type must be application/json"})
			return
		}
		defer func() {
			if v := recover(); v != nil {
				s.Log.Error("panic", "path", logPath(r), "panic", v)
				_ = writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			}
		}()
		next.ServeHTTP(w, r)
		if !strings.HasPrefix(r.URL.Path, "/runner/v1/lease") {
			s.Log.Debug("http", "method", r.Method, "path", logPath(r), "dur", time.Since(start))
		}
	})
}

// secure reports whether cookies must be Secure: always when http.secure_cookies is set, and otherwise whenever the
// request reached us (or the TLS-terminating proxy) over HTTPS, so a missed setting cannot leak the session in clear.
func (s *Server) secure(r *http.Request) bool {
	return s.Cfg.HTTP.SecureCookies || r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// csp allows only the console's own bundle: no inline or third-party script, no framing.
// Inline styles stay allowed because React and the font packages set them.
const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; " +
	"connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

// logPath is the request path safe to log: gate webhook and tripwire paths carry a token.
func logPath(r *http.Request) string {
	switch {
	case strings.HasPrefix(r.URL.Path, "/gate/v1/"):
		return "/gate/v1/[token]/admission"
	case strings.HasPrefix(r.URL.Path, "/t/"):
		return "/t/[token]"
	}
	return r.URL.Path
}

// spa serves the built UI and falls back to index.html for client-side routes.
func spa(dir string) http.Handler {
	files := http.FileServer(http.Dir(dir))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := filepath.Join(dir, filepath.Clean("/"+r.URL.Path))
		fi, err := os.Stat(p) //nolint:gosec // G703: Clean("/"+path) cannot climb above dir
		if err != nil || fi.IsDir() {
			http.ServeFile(w, r, filepath.Join(dir, "index.html"))
			return
		}
		files.ServeHTTP(w, r)
	})
}

// httpServer bounds every phase of a connection. Bodies (runner results up to runner.max_result_bytes) get minutes,
// not forever, so slow-loris clients are cut off; the write deadline (which runs from the end of the headers) outlasts
// the body read, the runner lease long-poll and an assistant answer, and stops a client that never reads its response
// from pinning a handler, and whatever it holds, forever.
func (s *Server) httpServer(addr string) *http.Server {
	const readTimeout = 5 * time.Minute
	return &http.Server{Addr: addr, Handler: s.Handler(), ReadHeaderTimeout: s.Cfg.HTTP.ReadHeaderTimeout.D(),
		ReadTimeout: readTimeout, WriteTimeout: readTimeout + s.Cfg.Runner.LeaseWait.D() + s.Cfg.Assistant.Timeout.D() + 5*time.Minute,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
}

// Run serves HTTP and the background workers until ctx ends, then drains in-flight requests.
func (s *Server) Run(ctx context.Context, addr string) error {
	s.ctx = ctx
	if n, err := s.RewrapSecrets(ctx); err != nil {
		return fmt.Errorf("re-encrypt stored secrets: %w", err)
	} else if n > 0 {
		s.Log.Info("re-encrypted stored secrets with the current key", "rows", n)
	}
	srv := s.httpServer(addr)
	go s.workers(ctx)
	if s.Cfg.Metrics.Addr != "" {
		go s.serveMetrics(ctx)
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), s.Cfg.HTTP.ShutdownTimeout.D())
		defer cancel()
		return srv.Shutdown(shut)
	}
}
