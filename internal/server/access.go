package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
)

// accessHeader carries the Access token; Cloudflare recommends it over the CF_Authorization cookie, which is not always passed.
const accessHeader = "Cf-Access-Jwt-Assertion"

// newAccessVerifier follows Cloudflare's validation guide; the remote key set refetches on an unknown key id, which follows Access key rotation.
func newAccessVerifier(issuer, certsURL, audience string) *oidc.IDTokenVerifier {
	ctx := oidc.ClientContext(context.Background(), &http.Client{Timeout: 10 * time.Second})
	return oidc.NewVerifier(issuer, oidc.NewRemoteKeySet(ctx, certsURL), &oidc.Config{ClientID: audience, SupportedSigningAlgs: []string{oidc.RS256}})
}

// accessPrincipal signs in the person an Access token names. Only called when auth.cloudflare_access is enabled.
func (s *Server) accessPrincipal(r *http.Request, raw string) (*Principal, error) {
	// The Access token rides the browser's CF_Authorization cookie, which an operator may set to SameSite=None:
	// a page on another site could then make a body-less POST that Access stamps with the person's token.
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
			return nil, errf(http.StatusForbidden, "cross-site request refused")
		}
	}
	tok, err := s.access.Verify(r.Context(), raw)
	if err != nil {
		s.Log.Warn("cloudflare access token rejected", "err", err)
		return nil, errf(http.StatusUnauthorized, "invalid Cloudflare Access token")
	}
	var claims struct {
		Email string `json:"email"`
	}
	if err := tok.Claims(&claims); err != nil {
		return nil, err
	}
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	if email == "" { // a service token: it names no person to sign in as
		return nil, errf(http.StatusUnauthorized, "the Cloudflare Access token has no email; use an API token for automation")
	}
	a := s.Cfg.Auth.CloudflareAccess
	p := &Principal{Email: email, Kind: "access"}
	var disabled bool
	err = s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		find := func() error {
			return tx.QueryRow(r.Context(), `SELECT id, org_id, name, role, disabled FROM users WHERE lower(email)=$1`, email).
				Scan(&p.UserID, &p.OrgID, &p.Name, &p.Role, &disabled)
		}
		err := find()
		if !errors.Is(err, pgx.ErrNoRows) || !a.AutoProvision {
			return err
		}
		if err := tx.QueryRow(r.Context(), `SELECT id FROM orgs WHERE name=$1`, a.DefaultOrg).Scan(&p.OrgID); err != nil {
			return errors.New("auth.cloudflare_access.default_org " + a.DefaultOrg + " does not exist")
		}
		// two first requests can race; the loser finds the winner's row
		tag, err := tx.Exec(r.Context(), `INSERT INTO users (org_id, email, name, role) VALUES ($1,$2,$2,$3) ON CONFLICT ((lower(email))) DO NOTHING`,
			p.OrgID, email, a.DefaultRole)
		if err != nil {
			return err
		}
		if err := find(); err != nil || tag.RowsAffected() == 0 {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, email, "user.provision", "user/"+p.UserID, map[string]string{"via": "cloudflare-access", "role": a.DefaultRole})
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return nil, errf(http.StatusForbidden, "no Holdfast account exists for %s; ask an administrator to invite you", email)
	case err != nil:
		return nil, err
	case disabled:
		return nil, errf(http.StatusForbidden, "this account is disabled")
	}
	if err := s.loadMemberships(r.Context(), p); err != nil { // teams, suspended org, service accounts
		return nil, err
	}
	return p, nil
}
