// Package server is the Holdfast control plane: REST API for the UI/CLI, the runner channel, and background workers.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/db"
	"github.com/Karthik-099/holdfast/internal/secretbox"
	_ "github.com/Karthik-099/holdfast/pkg/agent/providers"
	"github.com/Karthik-099/holdfast/pkg/integration"
	_ "github.com/Karthik-099/holdfast/pkg/integration/providers"
	_ "github.com/Karthik-099/holdfast/pkg/sandbox/providers"
	"github.com/Karthik-099/holdfast/pkg/version"
)

type Server struct {
	DB    *db.DB
	Log   *slog.Logger
	Cfg   *config.Server
	hooks *http.Client
	conn  *http.Client // connectors (issue trackers, Slack, paging, SIEM): SSRF-guarded like webhooks
	limit *limiter
	// lockout counts failed password sign-ins per account; catch limits per-IP work on the public decoy endpoints
	lockout, catch *limiter
	sighting       *limiter       // canary ingest calls per org
	box            *secretbox.Box // nil when no encryption key is configured: secret fields are then refused
	rules          atomic.Pointer[integration.Rules]
	oidc           ssoClient
	access         *oidc.IDTokenVerifier // Cloudflare Access tokens; nil unless auth.cloudflare_access.enabled
	ai             *assistant            // nil when assistant.enabled is false
	ctx            context.Context       // server lifetime; background work started by requests outlives the request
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
	})
}

func New(d *db.DB, log *slog.Logger, cfg *config.Server) (*Server, error) {
	box, err := secretbox.New(cfg.Secrets.EncryptionKey, cfg.Secrets.OldEncryptionKeys)
	if err != nil {
		return nil, fmt.Errorf("secrets.encryption_key: %w", err)
	}
	s := &Server{
		DB: d, Log: log, Cfg: cfg, box: box,
		hooks:    webhookClient(cfg.Workers.AllowPrivateWebhooks, cfg.Workers.AllowedPrivateCIDRs, cfg.Workers.WebhookTimeout.D()),
		conn:     webhookClient(cfg.Workers.AllowPrivateWebhooks, cfg.Workers.AllowedPrivateCIDRs, cfg.Connectors.Timeout.D()),
		limit:    newLimiter(d, "login-ip", cfg.Auth.LoginRateLimit, cfg.Auth.LoginRateWindow.D()),
		lockout:  newLimiter(d, "login-account", cfg.Auth.LockoutThreshold, cfg.Auth.LockoutWindow.D()),
		catch:    newLimiter(d, "catch-ip", 120, time.Minute),
		sighting: newLimiter(d, "canary-ingest", 120, time.Minute),
	}
	s.rules.Store(&integration.Rules{})
	if a := cfg.Auth.CloudflareAccess; a.Enabled {
		s.access = newAccessVerifier(a.Issuer(), a.Issuer()+"/cdn-cgi/access/certs", a.Audience)
	}
	s.ai = newAssistant(s)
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
		if err == nil && !p.Role.AtLeast(min) {
			err = errf(http.StatusForbidden, "requires role %s", min)
		}
		if err == nil {
			err = h(w, r, p)
		}
		s.writeErr(w, r, err)
	}
}

// public is for unauthenticated endpoints (login, runner channel authenticates itself).
func (s *Server) public(h func(w http.ResponseWriter, r *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { s.writeErr(w, r, h(w, r)) }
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
	m.HandleFunc("POST /api/v1/abort", s.wrap(Admin, s.abortAll))

	m.HandleFunc("GET /api/v1/scenarios", s.wrap(Viewer, s.listScenarios))
	m.HandleFunc("GET /api/v1/scenarios/{id}", s.wrap(Viewer, s.getScenario))
	m.HandleFunc("GET /api/v1/controls", s.wrap(Viewer, s.listControls))

	m.HandleFunc("GET /api/v1/attack-paths", s.wrap(Viewer, s.listAttackPaths))
	m.HandleFunc("GET /api/v1/tripwires", s.wrap(Viewer, s.listTripwires))
	m.HandleFunc("POST /api/v1/tripwires", s.wrap(Operator, s.createTripwire))
	m.HandleFunc("PATCH /api/v1/tripwires/{id}", s.wrap(Operator, s.updateTripwire))
	m.HandleFunc("DELETE /api/v1/tripwires/{id}", s.wrap(Admin, s.deleteTripwire))
	m.HandleFunc("GET /api/v1/tripwire-hits", s.wrap(Viewer, s.listTripwireHits))
	m.HandleFunc("/t/{token}", s.public(s.canaryCatch(s.catchTripwire)))
	m.HandleFunc("/t/{token}/{rest...}", s.public(s.canaryCatch(s.catchTripwire)))
	m.HandleFunc("GET /api/v1/canaries", s.wrap(Viewer, s.listCanaries))
	m.HandleFunc("POST /api/v1/canaries", s.wrap(Admin, s.createCanary))
	m.HandleFunc("DELETE /api/v1/canaries/{id}", s.wrap(Admin, s.deleteCanary))
	m.HandleFunc("GET /api/v1/canaries/sightings", s.wrap(Viewer, s.listCanarySightings))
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

	m.HandleFunc("GET /api/v1/tokens", s.wrap(Viewer, s.listTokens))
	m.HandleFunc("POST /api/v1/tokens", s.wrap(Operator, s.createToken))
	m.HandleFunc("DELETE /api/v1/tokens/{id}", s.wrap(Viewer, s.deleteToken))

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

	m.HandleFunc("GET /api/v1/org", s.wrap(Viewer, s.getOrg))
	m.HandleFunc("PATCH /api/v1/org", s.wrap(Admin, s.updateOrg))
	m.HandleFunc("GET /api/v1/audit", s.wrap(Viewer, s.listAudit))
	m.HandleFunc("GET /api/v1/audit/verify", s.wrap(Admin, s.verifyAudit))

	m.HandleFunc("GET /api/v1/intel", s.wrap(Viewer, s.listIntel))
	m.HandleFunc("GET /api/v1/intel/status", s.wrap(Viewer, s.intelStatus))
	m.HandleFunc("POST /api/v1/intel/sync", s.wrap(Admin, s.triggerIntelSync))
	m.HandleFunc("GET /api/v1/intel/{id}", s.wrap(Viewer, s.getIntel))

	m.HandleFunc("GET /api/v1/posture", s.wrap(Viewer, s.getPosture))
	m.HandleFunc("GET /api/v1/exposure", s.wrap(Viewer, s.getExposure))
	m.HandleFunc("POST /api/v1/assistant", s.wrap(Viewer, s.askAssistant))
	m.HandleFunc("GET /api/v1/public/trust/{slug}", s.public(s.publicTrust))

	m.HandleFunc("POST /runner/v1/enroll", s.public(s.runnerEnroll))
	m.HandleFunc("POST /runner/v1/lease", s.public(s.runnerLease))
	m.HandleFunc("POST /runner/v1/runs/{id}/result", s.public(s.runnerResult))
	m.HandleFunc("POST /runner/v1/runs/{id}/heartbeat", s.public(s.runnerHeartbeat))
	m.HandleFunc("POST /runner/v1/tasks/{id}/result", s.public(s.runnerTaskResult))

	m.Handle("/api/", http.NotFoundHandler())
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

// Run serves HTTP and the background workers until ctx ends, then drains in-flight requests.
func (s *Server) Run(ctx context.Context, addr string) error {
	s.ctx = ctx
	if n, err := s.RewrapSecrets(ctx); err != nil {
		return fmt.Errorf("re-encrypt stored secrets: %w", err)
	} else if n > 0 {
		s.Log.Info("re-encrypted stored secrets with the current key", "rows", n)
	}
	// bodies (runner results up to runner.max_result_bytes) get minutes, not forever; slow-loris clients are cut off
	srv := &http.Server{Addr: addr, Handler: s.Handler(), ReadHeaderTimeout: s.Cfg.HTTP.ReadHeaderTimeout.D(),
		ReadTimeout: 5 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 64 << 10}
	go s.workers(ctx)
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
