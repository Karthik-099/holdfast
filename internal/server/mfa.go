package server

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // G505: RFC 6238 TOTP is defined over HMAC-SHA1; every authenticator app uses it
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Second factor for password sign-ins: TOTP (RFC 6238: HMAC-SHA1, 6 digits, 30 s, one step of clock skew each
// way, each code accepted once), single-use recovery codes, or a registered WebAuthn security key. An org can
// require it (orgs.require_mfa_local); a user who enrolled TOTP is always asked. SSO sign-ins rely on the IdP's MFA.

const (
	totpPeriod   = 30
	totpDigits   = 6
	mfaPendingTT = 5 * time.Minute
	mfaAttempts  = 5
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

func totpCode(secret []byte, step int64) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step)) //nolint:gosec // G115: steps are positive
	m := hmac.New(sha1.New, secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%06d", v%1_000_000)
}

// totpVerify returns the matching time step, if code is valid at now (±1 step) and newer than lastStep.
func totpVerify(secret []byte, code string, now time.Time, lastStep int64) (int64, bool) {
	code = strings.ReplaceAll(strings.TrimSpace(code), " ", "")
	if len(code) != totpDigits {
		return 0, false
	}
	cur := now.Unix() / totpPeriod
	for _, st := range []int64{cur - 1, cur, cur + 1} {
		if st > lastStep && subtle.ConstantTimeCompare([]byte(totpCode(secret, st)), []byte(code)) == 1 {
			return st, true
		}
	}
	return 0, false
}

func totpAD(userID string) []byte { return []byte("totp:" + userID) }

func recoveryHash(code string) []byte {
	c := strings.ToLower(strings.NewReplacer("-", "", " ", "").Replace(code))
	h := sha256.Sum256([]byte("hf-recovery:" + c))
	return h[:]
}

func newRecoveryCodes() (codes []string, hashes [][]byte) {
	for range 10 {
		b := make([]byte, 7)
		rand.Read(b)
		c := strings.ToLower(b32.EncodeToString(b))[:10]
		codes = append(codes, c[:5]+"-"+c[5:])
		hashes = append(hashes, recoveryHash(c))
	}
	return codes, hashes
}

type mfaState struct {
	OrgID, UserID, Email string
	TOTP, Required       bool
	Keys                 int
	Pending              []byte // sealed TOTP secret, enrolled or not yet activated
	LastStep             int64
	RecoveryLeft         int
}

func (s *Server) loadMFA(ctx context.Context, tx pgx.Tx, userID string) (*mfaState, error) {
	m := &mfaState{UserID: userID}
	err := tx.QueryRow(ctx, `SELECT u.org_id, u.email, u.totp_enabled, o.require_mfa_local, u.totp_secret, u.totp_last_step, cardinality(u.recovery_codes),
		(SELECT count(*) FROM webauthn_credentials c WHERE c.user_id = u.id)::int
		FROM users u JOIN orgs o ON o.id = u.org_id WHERE u.id::text=$1`, userID).
		Scan(&m.OrgID, &m.Email, &m.TOTP, &m.Required, &m.Pending, &m.LastStep, &m.RecoveryLeft, &m.Keys)
	return m, err
}

func (m *mfaState) methods() []string {
	out := []string{}
	if m.TOTP {
		out = append(out, "totp")
		if m.RecoveryLeft > 0 {
			out = append(out, "recovery")
		}
	}
	if m.Keys > 0 {
		out = append(out, "webauthn")
	}
	return out
}

// finishPasswordLogin runs after a correct password: a session now, or an MFA challenge first.
func (s *Server) finishPasswordLogin(w http.ResponseWriter, r *http.Request, orgID, userID, email string) error {
	var m *mfaState
	var suspended bool
	err := s.DB.InOrg(r.Context(), orgID, func(tx pgx.Tx) error {
		var err error
		if m, err = s.loadMFA(r.Context(), tx, userID); err != nil {
			return err
		}
		return tx.QueryRow(r.Context(), `SELECT suspended FROM orgs WHERE id=$1`, orgID).Scan(&suspended)
	})
	if err != nil {
		return err
	}
	if suspended {
		return errf(http.StatusForbidden, "this organisation is suspended")
	}
	if !m.TOTP && !m.Required {
		if err := s.startSession(w, r, orgID, userID, email, "password"); err != nil {
			return err
		}
		return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}
	tok, th := NewToken("hfm_")
	if err := s.DB.InOrg(r.Context(), orgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `INSERT INTO mfa_pending (org_id, user_id, token_hash, expires_at) VALUES ($1,$2,$3,$4)`,
			orgID, userID, th, time.Now().Add(mfaPendingTT))
		return err
	}); err != nil {
		return err
	}
	status := "mfa_required"
	if len(m.methods()) == 0 {
		status = "mfa_enroll_required" // the org requires MFA and this user has none yet
	}
	return writeJSON(w, http.StatusOK, map[string]any{"status": status, "mfa_token": tok, "methods": m.methods()})
}

// takePending finds an unexpired pending sign-in and counts one attempt against it (committed even on failure).
func (s *Server) takePending(r *http.Request, tok string) (orgID, userID string, err error) {
	var attempts int
	err = s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `UPDATE mfa_pending SET attempts = attempts + 1 WHERE token_hash=$1 AND expires_at > now()
			RETURNING org_id::text, user_id::text, attempts`, HashToken(tok)).Scan(&orgID, &userID, &attempts)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", errf(http.StatusUnauthorized, "the sign-in has expired; enter your password again")
	}
	if err == nil && attempts > mfaAttempts {
		err = errf(http.StatusTooManyRequests, "too many wrong codes; enter your password again")
	}
	return orgID, userID, err
}

func (s *Server) mfaRateLimit(r *http.Request) error {
	ip := s.clientIP(r)
	if ok, err := s.limit.allow(r.Context(), ip); err != nil {
		return err
	} else if !ok {
		return errf(http.StatusTooManyRequests, "too many attempts, try again in a minute")
	}
	return nil
}

// mfaLogin completes a pending password sign-in with a TOTP code, a recovery code or a security key.
func (s *Server) mfaLogin(w http.ResponseWriter, r *http.Request) error {
	if err := s.mfaRateLimit(r); err != nil {
		return err
	}
	var in struct {
		MFAToken     string     `json:"mfa_token"`
		Code         string     `json:"code"`
		RecoveryCode string     `json:"recovery_code"`
		WebAuthn     *Assertion `json:"webauthn"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	orgID, userID, err := s.takePending(r, in.MFAToken)
	if err != nil {
		return err
	}
	wrong := errf(http.StatusUnauthorized, "that code is not valid")
	var method string
	var recovery []string
	var email string
	switch {
	case in.WebAuthn != nil:
		var m *mfaState
		if err := s.DB.InOrg(r.Context(), orgID, func(tx pgx.Tx) error { m, err = s.loadMFA(r.Context(), tx, userID); return err }); err != nil {
			return err
		}
		if err := s.verifyStepUpKey(r, &Principal{OrgID: orgID, UserID: userID, Email: m.Email}, in.WebAuthn); err != nil {
			return wrong
		}
		method, email = "password+webauthn", m.Email
	default:
		err = s.DB.InOrg(r.Context(), orgID, func(tx pgx.Tx) error {
			m, err := s.loadMFA(r.Context(), tx, userID)
			if err != nil {
				return err
			}
			email = m.Email
			if in.RecoveryCode != "" {
				if !m.TOTP {
					return wrong
				}
				tag, err := tx.Exec(r.Context(), `UPDATE users SET recovery_codes = array_remove(recovery_codes, $2) WHERE id::text=$1 AND $2 = ANY (recovery_codes)`,
					userID, recoveryHash(in.RecoveryCode))
				if err != nil {
					return err
				}
				if tag.RowsAffected() == 0 {
					return wrong
				}
				method = "password+recovery"
				return audit(r.Context(), tx, orgID, email, "mfa.recovery_used", "user/"+userID, map[string]int{"left": m.RecoveryLeft - 1})
			}
			if m.Pending == nil || s.box == nil {
				return wrong
			}
			secret, err := s.box.Open(m.Pending, totpAD(userID))
			if err != nil {
				return err
			}
			step, ok := totpVerify(secret, in.Code, time.Now(), m.LastStep)
			if !ok {
				return wrong
			}
			method = "password+totp"
			if !m.TOTP && m.Keys > 0 { // only a user with no factor at all may enrol during sign-in
				return wrong
			}
			if !m.TOTP { // enrolment during sign-in (org requires MFA): this first good code activates it
				codes, hashes := newRecoveryCodes()
				recovery = codes
				if _, err := tx.Exec(r.Context(), `UPDATE users SET totp_enabled=true, recovery_codes=$2 WHERE id::text=$1`, userID, hashes); err != nil {
					return err
				}
				if err := audit(r.Context(), tx, orgID, email, "mfa.totp_enabled", "user/"+userID, nil); err != nil {
					return err
				}
			}
			// a code is good once: a replayed (or shoulder-surfed) code cannot open a second session, even when both
			// requests read the old last step concurrently: the row lock makes the loser update nothing
			tag, err := tx.Exec(r.Context(), `UPDATE users SET totp_last_step=$2 WHERE id::text=$1 AND totp_last_step < $2`, userID, step)
			if err == nil && tag.RowsAffected() == 0 {
				return wrong
			}
			return err
		})
		if err != nil {
			return err
		}
	}
	if err := s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `DELETE FROM mfa_pending WHERE token_hash=$1 OR expires_at < now()`, HashToken(in.MFAToken))
		return err
	}); err != nil {
		return err
	}
	if err := s.startSession(w, r, orgID, userID, email, method); err != nil {
		return err
	}
	out := map[string]any{"status": "ok"}
	if recovery != nil {
		out["recovery_codes"] = recovery
	}
	return writeJSON(w, http.StatusOK, out)
}

// newTOTP stores a fresh, not yet active secret and returns what the authenticator app needs.
func (s *Server) newTOTP(ctx context.Context, orgID, userID string) (map[string]string, error) {
	if s.box == nil {
		return nil, errf(http.StatusBadRequest, "MFA needs secrets.encryption_key: TOTP secrets are stored encrypted")
	}
	secret := make([]byte, 20)
	rand.Read(secret)
	sealed, err := s.box.Seal(secret, totpAD(userID))
	if err != nil {
		return nil, err
	}
	var email string
	err = s.DB.InOrg(ctx, orgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `UPDATE users SET totp_secret=$2 WHERE id::text=$1 AND NOT totp_enabled RETURNING email`, userID, sealed).Scan(&email)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errf(http.StatusConflict, "an authenticator app is already enrolled; turn it off first")
	}
	if err != nil {
		return nil, err
	}
	enc := b32.EncodeToString(secret)
	label := url.PathEscape("Holdfast:" + email)
	q := url.Values{"secret": {enc}, "issuer": {"Holdfast"}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	return map[string]string{"secret": enc, "otpauth_url": "otpauth://totp/" + label + "?" + q.Encode()}, nil
}

// mfaLoginEnroll: during a pending sign-in in an org that requires MFA, start TOTP enrolment.
func (s *Server) mfaLoginEnroll(w http.ResponseWriter, r *http.Request) error {
	if err := s.mfaRateLimit(r); err != nil {
		return err
	}
	var in struct {
		MFAToken string `json:"mfa_token"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	orgID, userID, err := s.takePending(r, in.MFAToken)
	if err != nil {
		return err
	}
	var m *mfaState
	if err := s.DB.InOrg(r.Context(), orgID, func(tx pgx.Tx) error { m, err = s.loadMFA(r.Context(), tx, userID); return err }); err != nil {
		return err
	}
	if len(m.methods()) > 0 { // a password alone must never be enough to add a factor next to an existing one
		return errf(http.StatusForbidden, "you already have a second factor; use it to sign in")
	}
	out, err := s.newTOTP(r.Context(), orgID, userID)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// mfaLoginWebAuthn: during a pending sign-in, get a security key challenge.
func (s *Server) mfaLoginWebAuthn(w http.ResponseWriter, r *http.Request) error {
	if err := s.mfaRateLimit(r); err != nil {
		return err
	}
	var in struct {
		MFAToken string `json:"mfa_token"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	orgID, userID, err := s.takePending(r, in.MFAToken)
	if err != nil {
		return err
	}
	return s.webauthnAssertBegin(w, r, &Principal{OrgID: orgID, UserID: userID})
}

// --- signed-in management ---

func (s *Server) getMFA(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var m *mfaState
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var err error
		m, err = s.loadMFA(r.Context(), tx, p.UserID)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"totp_enabled": m.TOTP, "recovery_codes_left": m.RecoveryLeft, "security_keys": m.Keys,
		"required": m.Required, "available": s.box != nil})
}

func (s *Server) enrollTOTP(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if p.Kind != "session" {
		return errf(http.StatusForbidden, "enrol MFA from a signed-in browser session")
	}
	out, err := s.newTOTP(r.Context(), p.OrgID, p.UserID)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) activateTOTP(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Code string `json:"code"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if s.box == nil {
		return errf(http.StatusBadRequest, "MFA is not available on this server")
	}
	var codes []string
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		m, err := s.loadMFA(r.Context(), tx, p.UserID)
		if err != nil {
			return err
		}
		if m.TOTP || m.Pending == nil {
			return errf(http.StatusConflict, "start enrolment first")
		}
		secret, err := s.box.Open(m.Pending, totpAD(p.UserID))
		if err != nil {
			return err
		}
		step, ok := totpVerify(secret, in.Code, time.Now(), m.LastStep)
		if !ok {
			return errf(http.StatusBadRequest, "that code is not valid; check the time on your device")
		}
		var hashes [][]byte
		codes, hashes = newRecoveryCodes()
		if _, err := tx.Exec(r.Context(), `UPDATE users SET totp_enabled=true, totp_last_step=$2, recovery_codes=$3 WHERE id::text=$1`, p.UserID, step, hashes); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "mfa.totp_enabled", "user/"+p.UserID, nil)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "recovery_codes": codes})
}

// disableTOTP needs a current code (or the password) so a hijacked session cannot strip the second factor.
func (s *Server) disableTOTP(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Code     string `json:"code"`
		Password string `json:"password"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.Password != "" {
		if err := s.verifyStepUpPassword(r.Context(), p, in.Password); err != nil {
			return err
		}
	}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		m, err := s.loadMFA(r.Context(), tx, p.UserID)
		if err != nil {
			return err
		}
		if !m.TOTP {
			return errf(http.StatusConflict, "no authenticator app is enrolled")
		}
		if in.Password == "" {
			secret, err := s.box.Open(m.Pending, totpAD(p.UserID))
			if err != nil {
				return err
			}
			if _, ok := totpVerify(secret, in.Code, time.Now(), m.LastStep); !ok {
				return errf(http.StatusForbidden, "a current code from your authenticator app (or your password) is required")
			}
		}
		if _, err := tx.Exec(r.Context(), `UPDATE users SET totp_enabled=false, totp_secret=NULL, recovery_codes='{}' WHERE id::text=$1`, p.UserID); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "mfa.totp_disabled", "user/"+p.UserID, nil)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// resetMFA lets an admin clear another user's TOTP (lost phone); the user must enrol again if the org requires it.
func (s *Server) resetMFA(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	if id == p.UserID {
		return errf(http.StatusBadRequest, "turn off your own authenticator app from your profile")
	}
	if err := s.exec(r, p, "mfa.reset", "user/"+id, `UPDATE users SET totp_enabled=false, totp_secret=NULL, recovery_codes='{}' WHERE id::text=$1`, id); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
