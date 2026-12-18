package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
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
}

const sessionCookie = "hf_session"

// NewToken returns a random secret with a readable prefix and its SHA-256, the only form stored.
func NewToken(prefix string) (string, []byte) {
	b := make([]byte, 32)
	rand.Read(b)
	t := prefix + base64.RawURLEncoding.EncodeToString(b)
	return t, HashToken(t)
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
		}
	}
	if tok == "" {
		return nil, errf(http.StatusUnauthorized, "authentication required")
	}
	var p Principal
	err := s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `
			SELECT t.org_id, u.id, u.email, u.name, u.role, t.id, t.kind
			FROM tokens t JOIN users u ON u.id = t.user_id
			WHERE t.token_hash = $1 AND t.expires_at > now() AND NOT u.disabled`, HashToken(tok)).
			Scan(&p.OrgID, &p.UserID, &p.Email, &p.Name, &p.Role, &p.TokenID, &p.Kind)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusUnauthorized, "invalid or expired credentials")
		}
		if err != nil {
			return err
		}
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
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if !s.limit.allow(ip) {
		return errf(http.StatusTooManyRequests, "too many login attempts, try again in a minute")
	}
	var in struct{ Email, Password string }
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	email := strings.ToLower(strings.TrimSpace(in.Email))
	// per-account lockout, counted for unknown emails too so it reveals nothing about which accounts exist
	if s.lockout.blocked(email) {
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
		s.lockout.allow(email)
		return errf(http.StatusUnauthorized, "invalid email or password")
	}
	if err != nil {
		return err
	}
	ok, rehash := checkPassword(hash, in.Password)
	if disabled || !ok {
		if !s.lockout.allow(email) {
			s.Log.Warn("account locked after failed sign-ins", "user", userID, "ip", ip)
		}
		return errf(http.StatusUnauthorized, "invalid email or password")
	}
	s.lockout.reset(email)
	if rehash { // transparent upgrade of bcrypt (or weaker Argon2id) hashes
		if err := s.DB.InOrg(r.Context(), orgID, func(tx pgx.Tx) error {
			_, err := tx.Exec(r.Context(), `UPDATE users SET password_hash=$2 WHERE id=$1 AND password_hash=$3`, userID, argonHash(in.Password), hash)
			return err
		}); err != nil {
			s.Log.Warn("password rehash", "user", userID, "err", err) // sign-in still succeeds with the old hash
		}
	}
	if err := s.startSession(w, r, orgID, userID, in.Email, "password"); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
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

// limiter is a fixed-window per-key rate limit.
// shortcut: in-memory, so limits are per replica; move to Postgres or Redis if brute force across replicas matters.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	seen   map[string]*bucket
}

type bucket struct {
	n     int
	start time.Time
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{max: max, window: window, seen: map[string]*bucket{}}
}

func (l *limiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b := l.seen[key]
	if b == nil || now.Sub(b.start) > l.window {
		if len(l.seen) > 10000 { // bound memory under a spray of IPs
			l.seen = map[string]*bucket{}
		}
		l.seen[key] = &bucket{1, now}
		return true
	}
	b.n++
	return b.n <= l.max
}

// blocked reports whether key has used up its window, without counting this call.
func (l *limiter) blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.seen[key]
	return b != nil && time.Since(b.start) <= l.window && b.n >= l.max
}

func (l *limiter) reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.seen, key)
}
