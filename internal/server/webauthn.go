package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Step-up: destructive kill-switch actions (level 2/3 halts, resume, containment, break-glass tokens, settings)
// need fresh proof of the person: a WebAuthn assertion from a registered security key, the password again, or
// a session signed in within killswitch.step_up_window (SSO users re-authenticate with prompt=login max_age=0).
// WebAuthn is verified here with the standard library only: ES256 and RS256, attestation "none".

type StepUp struct {
	Password string     `json:"password,omitempty"`
	WebAuthn *Assertion `json:"webauthn,omitempty"`
}

// Assertion is a WebAuthn get() result; every field is base64url without padding.
type Assertion struct {
	CredentialID      string `json:"credential_id"`
	ClientDataJSON    string `json:"client_data_json"`
	AuthenticatorData string `json:"authenticator_data"`
	Signature         string `json:"signature"`
	UserHandle        string `json:"user_handle,omitempty"`
}

var errStepUp = errf(http.StatusForbidden, "step-up required: re-enter your password, use a security key, or sign in again")

func (s *Server) stepUpWindow() time.Duration {
	if d := s.Cfg.Killswitch.StepUpWindow.D(); d > 0 {
		return d
	}
	return 5 * time.Minute
}

func (s *Server) stepUp(r *http.Request, p *Principal, su *StepUp) error {
	ctx := r.Context()
	switch {
	case su != nil && su.WebAuthn != nil:
		return s.verifyStepUpKey(r, p, su.WebAuthn)
	case su != nil && su.Password != "":
		return s.verifyStepUpPassword(ctx, p, su.Password)
	case p.Kind == "session":
		var fresh bool
		err := s.DB.InOrg(ctx, p.OrgID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT created_at > now() - $2::interval FROM tokens WHERE id::text=$1`, p.TokenID, s.stepUpWindow().String()).Scan(&fresh)
		})
		if err != nil {
			return err
		}
		if fresh {
			return nil
		}
	}
	return errStepUp
}

func (s *Server) verifyStepUpPassword(ctx context.Context, p *Principal, pw string) error {
	key := strings.ToLower(p.Email)
	if locked, err := s.lockout.blocked(ctx, key); err != nil {
		return err
	} else if locked {
		return errf(http.StatusTooManyRequests, "too many failed attempts for this account; try again later")
	}
	var hash string
	err := s.DB.InOrg(ctx, p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT coalesce(password_hash,'') FROM users WHERE id::text=$1 AND NOT disabled`, p.UserID).Scan(&hash)
	})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if ok, _ := checkPassword(hash, pw); hash == "" || !ok {
		if _, err := s.lockout.allow(ctx, key); err != nil {
			return err
		}
		return errf(http.StatusForbidden, "step-up required: the password is not correct")
	}
	return nil
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64u(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// rp returns the relying party id and expected origin, both from http.public_url. Never from the request's Host
// header: a caller could then replay an assertion phished on a look-alike site with Host set to that site.
func (s *Server) rp() (id, origin string, err error) {
	if u, err := url.Parse(s.Cfg.HTTP.PublicURL); err == nil && u.Host != "" {
		return u.Hostname(), u.Scheme + "://" + u.Host, nil
	}
	return "", "", errf(http.StatusBadRequest, "security keys need http.public_url to be set")
}

func (s *Server) newChallenge(ctx context.Context, p *Principal, purpose string) ([]byte, error) {
	c := make([]byte, 32)
	rand.Read(c)
	err := s.DB.InOrg(ctx, p.OrgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO webauthn_challenges (user_id, org_id, purpose, challenge, expires_at) VALUES ($1,$2,$3,$4, now() + interval '5 minutes')
			ON CONFLICT (user_id, purpose) DO UPDATE SET challenge=EXCLUDED.challenge, expires_at=EXCLUDED.expires_at`, p.UserID, p.OrgID, purpose, c)
		return err
	})
	return c, err
}

// takeChallenge consumes the user's outstanding challenge in its own transaction, so a failed ceremony still
// uses it up: each challenge is tried at most once.
func (s *Server) takeChallenge(ctx context.Context, p *Principal, purpose string) ([]byte, error) {
	var c []byte
	err := s.DB.InOrg(ctx, p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `DELETE FROM webauthn_challenges WHERE user_id::text=$1 AND purpose=$2 AND expires_at > now() RETURNING challenge`, p.UserID, purpose).Scan(&c)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errf(http.StatusBadRequest, "no pending security key challenge; start again")
	}
	return c, err
}

func needUser(p *Principal) error {
	if p.UserID == "" {
		return errf(http.StatusForbidden, "security keys need a Holdfast user account")
	}
	return nil
}

// webauthnRegisterBegin needs step-up itself: a stolen session must not be able to enrol its own key.
func (s *Server) webauthnRegisterBegin(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := needUser(p); err != nil {
		return err
	}
	var in struct {
		StepUp *StepUp `json:"step_up,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := s.readJSON(r, &in); err != nil {
			return err
		}
	}
	if err := s.stepUp(r, p, in.StepUp); err != nil {
		return err
	}
	c, err := s.newChallenge(r.Context(), p, "register")
	if err != nil {
		return err
	}
	ids, err := s.credentialIDs(r.Context(), p)
	if err != nil {
		return err
	}
	rpID, _, err := s.rp()
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"publicKey": map[string]any{
		"challenge": b64u(c), "rp": map[string]string{"id": rpID, "name": "Holdfast"},
		"user":             map[string]string{"id": b64u([]byte(p.UserID)), "name": p.Email, "displayName": p.Name},
		"pubKeyCredParams": []map[string]any{{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}},
		"timeout":          60000, "attestation": "none", "excludeCredentials": ids,
		"authenticatorSelection": map[string]string{"userVerification": "required", "residentKey": "discouraged"},
	}})
}

func (s *Server) credentialIDs(ctx context.Context, p *Principal) ([]map[string]string, error) {
	out := []map[string]string{}
	err := s.DB.InOrg(ctx, p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `SELECT credential_id FROM webauthn_credentials WHERE user_id::text=$1`, p.UserID)
		ids, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		for _, id := range ids {
			out = append(out, map[string]string{"type": "public-key", "id": b64u(id)})
		}
		return err
	})
	return out, err
}

type clientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

func checkClientData(raw []byte, typ string, challenge []byte, origin string) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return errors.New("clientDataJSON is not JSON")
	}
	got, err := unb64u(cd.Challenge)
	switch {
	case cd.Type != typ:
		return errors.New("clientDataJSON type is " + cd.Type)
	case err != nil || subtle.ConstantTimeCompare(got, challenge) != 1:
		return errors.New("challenge does not match")
	case cd.Origin != origin:
		return errors.New("origin " + cd.Origin + " is not " + origin)
	}
	return nil
}

const (
	flagUP = 0x01
	flagUV = 0x04
	flagAT = 0x40
)

// checkAuthData checks rpIdHash and the user-present and user-verified flags; it returns the flags and counter.
func checkAuthData(ad []byte, rpID string) (byte, uint32, error) {
	if len(ad) < 37 {
		return 0, 0, errors.New("authenticator data too short")
	}
	h := sha256.Sum256([]byte(rpID))
	if !bytes.Equal(ad[:32], h[:]) {
		return 0, 0, errors.New("rpIdHash does not match " + rpID)
	}
	if ad[32]&flagUP == 0 || ad[32]&flagUV == 0 {
		return 0, 0, errors.New("the authenticator did not report user presence and verification")
	}
	return ad[32], binary.BigEndian.Uint32(ad[33:37]), nil
}

func (s *Server) webauthnRegisterFinish(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := needUser(p); err != nil {
		return err
	}
	var in struct {
		Name              string `json:"name"`
		CredentialID      string `json:"credential_id"`
		ClientDataJSON    string `json:"client_data_json"`
		AuthenticatorData string `json:"authenticator_data"`
		PublicKey         string `json:"public_key"`
		PublicKeyAlg      int    `json:"public_key_alg"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	credID, e1 := unb64u(in.CredentialID)
	cdj, e2 := unb64u(in.ClientDataJSON)
	ad, e3 := unb64u(in.AuthenticatorData)
	spki, e4 := unb64u(in.PublicKey)
	if err := errors.Join(e1, e2, e3, e4); err != nil || len(credID) == 0 || len(credID) > 1023 {
		return errf(http.StatusBadRequest, "fields must be base64url")
	}
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 100 {
		return errf(http.StatusBadRequest, "name is required (at most 100 characters)")
	}
	if _, err := parseCredentialKey(spki, in.PublicKeyAlg); err != nil {
		return errf(http.StatusBadRequest, "public key: %v", err)
	}
	rpID, origin, err := s.rp()
	if err != nil {
		return err
	}
	c, err := s.takeChallenge(r.Context(), p, "register")
	if err != nil {
		return err
	}
	var id string
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if err := checkClientData(cdj, "webauthn.create", c, origin); err != nil {
			return errf(http.StatusBadRequest, "registration refused: %v", err)
		}
		flags, count, err := checkAuthData(ad, rpID)
		if err != nil {
			return errf(http.StatusBadRequest, "registration refused: %v", err)
		}
		// attested credential data: aaguid(16) | idLen(2) | id — the id must be the credential registered
		if flags&flagAT == 0 || len(ad) < 55 || int(binary.BigEndian.Uint16(ad[53:55])) != len(credID) || len(ad) < 55+len(credID) || !bytes.Equal(ad[55:55+len(credID)], credID) {
			return errf(http.StatusBadRequest, "registration refused: attested credential id does not match")
		}
		if err := tx.QueryRow(r.Context(), `INSERT INTO webauthn_credentials (org_id, user_id, name, credential_id, public_key, alg, sign_count) VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id::text`,
			p.OrgID, p.UserID, name, credID, spki, in.PublicKeyAlg, int64(count)).Scan(&id); err != nil {
			if strings.Contains(err.Error(), "duplicate key") {
				return errf(http.StatusConflict, "this security key is already registered")
			}
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "webauthn.register", "webauthn/"+id, map[string]string{"name": name})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func parseCredentialKey(spki []byte, alg int) (crypto.PublicKey, error) {
	k, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, err
	}
	switch pk := k.(type) {
	case *ecdsa.PublicKey:
		if alg != -7 || pk.Curve != elliptic.P256() {
			return nil, errors.New("ES256 (-7) needs a P-256 key")
		}
	case *rsa.PublicKey:
		if alg != -257 || pk.N.BitLen() < 2048 {
			return nil, errors.New("RS256 (-257) needs an RSA key of at least 2048 bits")
		}
	default:
		return nil, errors.New("only ES256 and RS256 keys are supported")
	}
	return k, nil
}

// verifyAssertion checks one WebAuthn assertion against a stored credential and returns the new signature counter.
func verifyAssertion(spki []byte, alg int, stored uint32, rpID, origin string, challenge, cdj, ad, sig []byte) (uint32, error) {
	if err := checkClientData(cdj, "webauthn.get", challenge, origin); err != nil {
		return 0, err
	}
	_, count, err := checkAuthData(ad, rpID)
	if err != nil {
		return 0, err
	}
	if (count != 0 || stored != 0) && count <= stored {
		return 0, errors.New("signature counter did not increase: the key may be cloned")
	}
	k, err := parseCredentialKey(spki, alg)
	if err != nil {
		return 0, err
	}
	ch := sha256.Sum256(cdj)
	digest := sha256.Sum256(append(append([]byte{}, ad...), ch[:]...))
	switch pk := k.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(pk, digest[:], sig) {
			return 0, errors.New("signature does not verify")
		}
	case *rsa.PublicKey:
		if rsa.VerifyPKCS1v15(pk, crypto.SHA256, digest[:], sig) != nil {
			return 0, errors.New("signature does not verify")
		}
	}
	return count, nil
}

func (s *Server) webauthnAssertBegin(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := needUser(p); err != nil {
		return err
	}
	ids, err := s.credentialIDs(r.Context(), p)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return errf(http.StatusBadRequest, "you have no security key registered")
	}
	c, err := s.newChallenge(r.Context(), p, "assert")
	if err != nil {
		return err
	}
	rpID, _, err := s.rp()
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"publicKey": map[string]any{
		"challenge": b64u(c), "rpId": rpID, "allowCredentials": ids, "timeout": 60000, "userVerification": "required"}})
}

// verifyStepUpKey checks an assertion from one of the principal's own security keys, consuming its challenge.
// The request's RP id and origin come from http.public_url when set (required behind a proxy).
func (s *Server) verifyStepUpKey(r *http.Request, p *Principal, a *Assertion) error {
	ctx := r.Context()
	credID, e1 := unb64u(a.CredentialID)
	cdj, e2 := unb64u(a.ClientDataJSON)
	ad, e3 := unb64u(a.AuthenticatorData)
	sig, e4 := unb64u(a.Signature)
	if errors.Join(e1, e2, e3, e4) != nil {
		return errf(http.StatusBadRequest, "webauthn fields must be base64url")
	}
	rpID, origin, err := s.rp()
	if err != nil {
		return err
	}
	c, err := s.takeChallenge(ctx, p, "assert")
	if err != nil {
		return err
	}
	return s.DB.InOrg(ctx, p.OrgID, func(tx pgx.Tx) error {
		var id string
		var spki []byte
		var alg int
		var stored int64
		err = tx.QueryRow(ctx, `SELECT id::text, public_key, alg, sign_count FROM webauthn_credentials WHERE user_id::text=$1 AND credential_id=$2 FOR UPDATE`,
			p.UserID, credID).Scan(&id, &spki, &alg, &stored)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusForbidden, "step-up required: that security key is not registered to you")
		}
		if err != nil {
			return err
		}
		count, verr := verifyAssertion(spki, alg, uint32(stored), rpID, origin, c, cdj, ad, sig) //nolint:gosec // G115: stored came from a uint32
		if verr != nil {
			return errf(http.StatusForbidden, "step-up required: security key check failed: %v", verr)
		}
		_, err = tx.Exec(ctx, `UPDATE webauthn_credentials SET sign_count=$2, last_used_at=now() WHERE id::text=$1`, id, int64(count))
		return err
	})
}

type SecurityKey struct {
	ID         string     `db:"id" json:"id"`
	Name       string     `db:"name" json:"name"`
	CreatedAt  time.Time  `db:"created_at" json:"created_at"`
	LastUsedAt *time.Time `db:"last_used_at" json:"last_used_at"`
}

func (s *Server) listSecurityKeys(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[SecurityKey](s, r, p, `SELECT id::text, name, created_at, last_used_at FROM webauthn_credentials WHERE user_id::text=$1 ORDER BY created_at`, p.UserID)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// deleteSecurityKey needs step-up: a stolen session must not strip the keys that guard step-up itself.
func (s *Server) deleteSecurityKey(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		StepUp *StepUp `json:"step_up,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := s.readJSON(r, &in); err != nil {
			return err
		}
	}
	if err := s.stepUp(r, p, in.StepUp); err != nil {
		return err
	}
	err := s.exec(r, p, "webauthn.delete", "webauthn/"+r.PathValue("id"), `DELETE FROM webauthn_credentials WHERE id::text=$1 AND user_id::text=$2`, r.PathValue("id"), p.UserID)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
