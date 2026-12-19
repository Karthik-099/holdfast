package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"golang.org/x/oauth2"
)

const oidcCookie = "hf_oidc"

// ssoClient discovers the IdP lazily and retries on failure, so an IdP outage at boot does not stop the server.
type ssoClient struct {
	mu       sync.Mutex
	verifier *oidc.IDTokenVerifier
	oauth    *oauth2.Config
}

func (s *Server) sso(ctx context.Context) (*oidc.IDTokenVerifier, *oauth2.Config, error) {
	s.oidc.mu.Lock()
	defer s.oidc.mu.Unlock()
	if s.oidc.verifier != nil {
		return s.oidc.verifier, s.oidc.oauth, nil
	}
	o := s.Cfg.Auth.OIDC
	p, err := oidc.NewProvider(ctx, o.Issuer)
	if err != nil {
		return nil, nil, err
	}
	scopes := o.Scopes
	if !slices.Contains(scopes, oidc.ScopeOpenID) {
		scopes = append([]string{oidc.ScopeOpenID}, scopes...)
	}
	s.oidc.verifier = p.Verifier(&oidc.Config{ClientID: o.ClientID})
	s.oidc.oauth = &oauth2.Config{
		ClientID: o.ClientID, ClientSecret: o.ClientSecret, Endpoint: p.Endpoint(),
		RedirectURL: strings.TrimRight(s.Cfg.HTTP.PublicURL, "/") + "/api/v1/auth/oidc/callback",
		Scopes:      scopes,
	}
	return s.oidc.verifier, s.oidc.oauth, nil
}

func randomString() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// oidcStart redirects the browser to the IdP with state, nonce and a PKCE challenge kept in a short-lived cookie.
func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	if !s.Cfg.Auth.OIDC.Enabled {
		http.NotFound(w, r)
		return
	}
	_, oc, err := s.sso(r.Context())
	if err != nil {
		s.Log.Error("oidc discovery failed", "issuer", s.Cfg.Auth.OIDC.Issuer, "err", err)
		ssoFail(w, r, "unreachable")
		return
	}
	state, nonce, verifier := randomString(), randomString(), oauth2.GenerateVerifier()
	// Lax: the IdP returns with a cross-site top-level GET, which Strict would strip
	//nolint:gosec // G124: Secure follows http.secure_cookies
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Value: state + "." + nonce + "." + verifier, Path: "/api/v1/auth/oidc",
		HttpOnly: true, Secure: s.secure(r), SameSite: http.SameSiteLaxMode, MaxAge: 600})
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)}
	if r.URL.Query().Get("reauth") != "" { // kill-switch step-up: force a fresh sign-in at the IdP
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0"))
	}
	http.Redirect(w, r, oc.AuthCodeURL(state, opts...), http.StatusFound)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if !s.Cfg.Auth.OIDC.Enabled {
		http.NotFound(w, r)
		return
	}
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Path: "/api/v1/auth/oidc", MaxAge: -1, HttpOnly: true, //nolint:gosec // G124: Secure follows http.secure_cookies
		Secure: s.secure(r), SameSite: http.SameSiteLaxMode}) // one use only
	msg, err := s.oidcLogin(w, r)
	if err != nil {
		s.Log.Warn("sso sign-in refused", "reason", err)
		ssoFail(w, r, msg)
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

// oidcLogin returns an error code for /login (Login.tsx maps each to a fixed message, so the URL cannot carry
// attacker text) and the detailed error for the log.
func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) (string, error) {
	const generic = "failed"
	if e := r.URL.Query().Get("error"); e != "" {
		return "declined", errors.New("idp error: " + e + " " + r.URL.Query().Get("error_description"))
	}
	c, err := r.Cookie(oidcCookie)
	if err != nil {
		return generic, errors.New("missing flow cookie")
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 || subtle.ConstantTimeCompare([]byte(r.URL.Query().Get("state")), []byte(parts[0])) != 1 {
		return generic, errors.New("state mismatch")
	}
	v, oc, err := s.sso(r.Context())
	if err != nil {
		return generic, err
	}
	tok, err := oc.Exchange(r.Context(), r.URL.Query().Get("code"), oauth2.VerifierOption(parts[2]))
	if err != nil {
		return generic, err
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := v.Verify(r.Context(), raw)
	if err != nil {
		return generic, err
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(parts[1])) != 1 {
		return generic, errors.New("nonce mismatch")
	}
	var claims struct {
		Email    string `json:"email"`
		Verified *bool  `json:"email_verified"`
		Name     string `json:"name"`
	}
	if err := idt.Claims(&claims); err != nil {
		return generic, err
	}
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	verified := claims.Verified != nil && *claims.Verified
	if email == "" || (s.Cfg.Auth.OIDC.RequireVerifiedEmail && !verified) {
		return "unverified_email", errors.New("no verified email for subject " + idt.Subject)
	}
	o := s.Cfg.Auth.OIDC
	if domain := email[strings.LastIndex(email, "@")+1:]; len(o.AllowedDomains) > 0 && !slices.Contains(o.AllowedDomains, domain) {
		return "domain", errors.New("domain not allowed: " + domain)
	}
	groups, err := tokenGroups(idt, s.Cfg.Identity.GroupsClaim)
	if err != nil {
		return generic, err
	}
	if !s.requiredGroupsOK(groups) {
		return "group", errors.New("not in identity.required_groups: " + email)
	}
	role := o.DefaultRole
	if r, _ := s.groupGrants(groups); r != "" {
		role = string(r)
	}
	var userID, orgID string
	var disabled bool
	err = s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		var sa, suspended bool
		err := tx.QueryRow(r.Context(), `SELECT u.id, u.org_id, u.disabled, u.service_account, o.suspended FROM users u JOIN orgs o ON o.id = u.org_id
			WHERE lower(u.email)=$1`, email).Scan(&userID, &orgID, &disabled, &sa, &suspended)
		disabled = disabled || sa || suspended // service accounts never sign in interactively
		if !errors.Is(err, pgx.ErrNoRows) || !o.AutoProvision {
			return err
		}
		if err := tx.QueryRow(r.Context(), `SELECT id FROM orgs WHERE name=$1`, o.DefaultOrg).Scan(&orgID); err != nil {
			return errors.New("auth.oidc.default_org " + o.DefaultOrg + " does not exist")
		}
		name := claims.Name
		if name == "" {
			name = email
		}
		if err := tx.QueryRow(r.Context(), `INSERT INTO users (org_id, email, name, role, source) VALUES ($1,$2,$3,$4,'oidc') RETURNING id`,
			orgID, email, name, role).Scan(&userID); err != nil {
			return err
		}
		return audit(r.Context(), tx, orgID, email, "user.provision", "user/"+userID, map[string]string{"via": "sso", "role": role})
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return "no_account", errors.New("unknown user " + email)
	case err != nil:
		return generic, err
	case disabled:
		return "disabled", errors.New("disabled user " + email)
	}
	// roles and IdP team memberships follow the groups at every sign-in, so removal from a group demotes
	if err := s.DB.InOrg(r.Context(), orgID, func(tx pgx.Tx) error {
		return s.applyGroups(r.Context(), tx, orgID, userID, email, "oidc", groups)
	}); err != nil {
		return generic, err
	}
	if err := s.startSession(w, r, orgID, userID, email, "sso"); err != nil {
		return generic, err
	}
	return "", nil
}

func ssoFail(w http.ResponseWriter, r *http.Request, code string) {
	http.Redirect(w, r, "/login?sso_error="+url.QueryEscape(code), http.StatusFound)
}
