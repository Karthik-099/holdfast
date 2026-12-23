package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/db"
)

type Role string

const (
	Admin    Role = "admin"
	Approver Role = "approver"
	Operator Role = "operator"
	Viewer   Role = "viewer"
	Auditor  Role = "auditor" // read-only, same rank as viewer; named so auditors get their own accounts
)

var rank = map[Role]int{Viewer: 1, Auditor: 1, Operator: 2, Approver: 3, Admin: 4}

func (r Role) AtLeast(min Role) bool { return rank[r] >= rank[min] }
func (r Role) Valid() bool           { return rank[r] > 0 }

type Principal struct {
	OrgID   string `json:"org_id"`
	UserID  string `json:"user_id"`
	Email   string `json:"email"`
	Name    string `json:"name"`
	Role    Role   `json:"role"`
	TokenID string `json:"-"`
	Kind    string `json:"auth"` // session | api

	Teams          map[string]Role `json:"teams,omitempty"`       // team id -> role inside that team
	TeamScoped     bool            `json:"team_scoped,omitempty"` // sees only org-wide rows and its teams' rows
	Scopes         []string        `json:"scopes,omitempty"`      // nil: unscoped (everything the role allows)
	TokenTeam      string          `json:"token_team,omitempty"`  // a team-bound token's team
	ServiceAccount bool            `json:"service_account,omitempty"`
	Superadmin     bool            `json:"superadmin,omitempty"`
}

const sessionCookie = "hf_session"

// NewToken returns a random secret with a readable prefix and its SHA-256, the only form stored.
func NewToken(prefix string) (string, []byte) {
	b := make([]byte, 32)
	rand.Read(b)
	t := prefix + base64.RawURLEncoding.EncodeToString(b)
	return t, HashToken(t)
}

// samePerson compares two actor emails the way sign-in does: case and surrounding space never make a second person.
func samePerson(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

func HashToken(t string) []byte { h := sha256.Sum256([]byte(t)); return h[:] }

func bearer(r *http.Request) string {
	if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
		return strings.TrimPrefix(a, "Bearer ")
	}
	return ""
}

func (s *Server) authenticate(r *http.Request) (*Principal, error) {
	tok := bearer(r)
	if tok == "" {
		if c, err := r.Cookie(sessionCookie); err == nil {
			tok = c.Value
			// SameSite=Strict still sends the cookie from a sibling subdomain (same site), and a body-less POST
			// passes the JSON Content-Type check: a cookie-authenticated write must come from the console itself
			if site := r.Header.Get("Sec-Fetch-Site"); r.Method != http.MethodGet && r.Method != http.MethodHead &&
				site != "" && site != "same-origin" && site != "none" {
				return nil, errf(http.StatusForbidden, "cross-site request refused")
			}
		}
	}
	if tok == "" {
		if jwt := r.Header.Get(accessHeader); jwt != "" && s.access != nil {
			return s.accessPrincipal(r, jwt)
		}
		return nil, errf(http.StatusUnauthorized, "authentication required")
	}
	var p Principal
	err := s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		var teams, ipAllow []string
		err := tx.QueryRow(r.Context(), `
			SELECT t.org_id, u.id, u.email, u.name, u.role, t.id, t.kind, t.scopes, coalesce(t.team_id::text, ''), t.ip_allow::text[],
			       u.team_scoped, u.service_account,
			       coalesce((SELECT array_agg(m.team_id::text || '=' || m.role) FROM team_members m WHERE m.user_id = u.id), '{}')
			FROM tokens t JOIN users u ON u.id = t.user_id JOIN orgs o ON o.id = t.org_id
			WHERE t.token_hash = $1 AND t.expires_at > now() AND NOT u.disabled AND NOT o.suspended`, HashToken(tok)).
			Scan(&p.OrgID, &p.UserID, &p.Email, &p.Name, &p.Role, &p.TokenID, &p.Kind, &p.Scopes, &p.TokenTeam, &ipAllow,
				&p.TeamScoped, &p.ServiceAccount, &teams)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusUnauthorized, "invalid or expired credentials")
		}
		if err != nil {
			return err
		}
		if !ipAllowed(s.clientIP(r), ipAllow) {
			return errf(http.StatusUnauthorized, "this token may not be used from your address")
		}
		p.Teams = parseMemberships(teams)
		// throttled so parallel UI requests do not contend on the token row
		_, err = tx.Exec(r.Context(), `UPDATE tokens SET last_used_at = now() WHERE id=$1 AND (last_used_at IS NULL OR last_used_at < now() - interval '5 minutes')`, p.TokenID)
		return err
	})
	return &p, err
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) error {
	if !s.Cfg.Auth.PasswordLogin {
		return errf(http.StatusForbidden, "password sign-in is disabled; use single sign-on")
	}
	ip := s.clientIP(r)
	if ok, err := s.limit.allow(r.Context(), ip); err != nil {
		return err
	} else if !ok {
		return errf(http.StatusTooManyRequests, "too many login attempts, try again in a minute")
	}
	var in struct{ Email, Password string }
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	// per-account lockout, counted for unknown emails too so it reveals nothing about which accounts exist
	if locked, err := s.lockout.blocked(r.Context(), email); err != nil {
		return err
	} else if locked {
		return errf(http.StatusTooManyRequests, "too many failed sign-ins for this account; try again later")
	}
	var userID, orgID, hash string
	var disabled bool
	err := s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT id, org_id, coalesce(password_hash,''), disabled FROM users WHERE lower(email)=$1`, email).
			Scan(&userID, &orgID, &hash, &disabled)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		checkPassword(dummyHash, in.Password) // equalise timing for unknown emails
		if _, err := s.lockout.allow(r.Context(), email); err != nil {
			return err
		}
		return errf(http.StatusUnauthorized, "invalid email or password")
	}
	if err != nil {
		return err
	}
	ok, rehash := checkPassword(hash, in.Password)
	if disabled || !ok {
		if ok, err := s.lockout.allow(r.Context(), email); err != nil {
			return err
		} else if !ok {
			s.Log.Warn("account locked after failed sign-ins", "user", userID, "ip", ip)
		}
		return errf(http.StatusUnauthorized, "invalid email or password")
	}
	if err := s.lockout.reset(r.Context(), email); err != nil {
		return err
	}
	if rehash { // transparent upgrade of bcrypt (or weaker Argon2id) hashes
		if err := s.DB.InOrg(r.Context(), orgID, func(tx pgx.Tx) error {
			_, err := tx.Exec(r.Context(), `UPDATE users SET password_hash=$2 WHERE id=$1 AND password_hash=$3`, userID, argonHash(in.Password), hash)
			return err
		}); err != nil {
			s.Log.Warn("password rehash", "user", userID, "err", err) // sign-in still succeeds with the old hash
		}
	}
	return s.finishPasswordLogin(w, r, orgID, userID, in.Email) // second factor when enrolled or required (mfa.go)
}

// startSession issues a session cookie and audits the sign-in with its method (password | sso).
func (s *Server) startSession(w http.ResponseWriter, r *http.Request, orgID, userID, email, method string) error {
	tok, th := NewToken("hfs_")
	err := s.DB.InOrg(r.Context(), orgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `INSERT INTO tokens (org_id, user_id, kind, token_hash, expires_at) VALUES ($1,$2,'session',$3,$4)`,
			orgID, userID, th, time.Now().Add(s.Cfg.Auth.SessionTTL.D())); err != nil {
			return err
		}
		return audit(r.Context(), tx, orgID, email, "auth.login", "user/"+userID, map[string]string{"method": method})
	})
	if err != nil {
		return err
	}
	//nolint:gosec // G124: Secure follows http.secure_cookies, off only for plain-HTTP local installs
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true, Secure: s.secure(r),
		SameSite: http.SameSiteStrictMode, MaxAge: int(s.Cfg.Auth.SessionTTL.D().Seconds())})
	return nil
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.Kind == "session" {
		if err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
			_, err := tx.Exec(r.Context(), `DELETE FROM tokens WHERE id=$1`, p.TokenID)
			return err
		}); err != nil {
			return err // keep the cookie: the token is still valid, so pretending to sign out would be a lie
		}
	}
	//nolint:gosec // G124: as above
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
		Secure: s.secure(r), SameSite: http.SameSiteStrictMode})
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request, p *Principal) error {
	return writeJSON(w, http.StatusOK, p)
}

// limiter is a fixed-window per-key rate limit shared by every replica through Postgres (rate_counters). Each
// check is one atomic statement, so concurrent attempts on any replica count against the same window.
type limiter struct {
	db     *db.DB
	name   string // namespaces keys, so limiters never share a counter
	max    int
	window time.Duration
}

func newLimiter(d *db.DB, name string, max int, window time.Duration) *limiter {
	return &limiter{db: d, name: name, max: max, window: window}
}

func (l *limiter) key(k string) []byte {
	h := sha256.Sum256([]byte(l.name + "\x00" + k)) // bounded size, and no raw emails or IPs at rest
	return h[:]
}

// allow counts one hit and reports whether key is still within its window's budget.
func (l *limiter) allow(ctx context.Context, key string) (bool, error) {
	var n int
	err := l.db.Pool.QueryRow(ctx, `INSERT INTO rate_counters AS c (key, count, expires_at) VALUES ($1, 1, clock_timestamp() + $2 * interval '1 millisecond')
		ON CONFLICT (key) DO UPDATE SET
		  count = CASE WHEN c.expires_at <= clock_timestamp() THEN 1 ELSE c.count + 1 END,
		  expires_at = CASE WHEN c.expires_at <= clock_timestamp() THEN EXCLUDED.expires_at ELSE c.expires_at END
		RETURNING count`, l.key(key), l.window.Milliseconds()).Scan(&n)
	return n <= l.max, err
}

// blocked reports whether key has used up its window, without counting this call.
func (l *limiter) blocked(ctx context.Context, key string) (bool, error) {
	var b bool
	err := l.db.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM rate_counters WHERE key=$1 AND expires_at > clock_timestamp() AND count >= $2)`,
		l.key(key), l.max).Scan(&b)
	return b, err
}

func (l *limiter) reset(ctx context.Context, key string) error {
	_, err := l.db.Pool.Exec(ctx, `DELETE FROM rate_counters WHERE key=$1`, l.key(key))
	return err
}
