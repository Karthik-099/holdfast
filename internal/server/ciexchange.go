package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
)

// CI federation: a GitHub Actions or GitLab CI job presents its OIDC ID token and receives a short-lived scoped
// token for a service account, so no long-lived Holdfast secret has to live in CI. The token's signature is
// checked against the issuer's published keys (go-oidc: RS256/ES256 only, so alg=none and HS256 key-confusion
// tokens are refused), then iss, aud, exp and nbf, then every claim pattern of the trust rule.

type ciVerifiers struct {
	mu sync.Mutex
	v  map[string]*oidc.IDTokenVerifier // by rule name
	// client fetches discovery documents and keys; tests swap it
	client *http.Client
}

func (s *Server) ciVerifier(ctx context.Context, rule config.CITrust) (*oidc.IDTokenVerifier, error) {
	s.ci.mu.Lock()
	defer s.ci.mu.Unlock()
	if v := s.ci.v[rule.Name]; v != nil {
		return v, nil
	}
	hc := s.ci.client
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	kctx := oidc.ClientContext(context.Background(), hc) // the key set outlives this request
	jwks := rule.JWKSURL
	if jwks == "" {
		p, err := oidc.NewProvider(oidc.ClientContext(ctx, hc), rule.Issuer)
		if err != nil {
			return nil, err
		}
		var meta struct {
			JWKS string `json:"jwks_uri"`
		}
		if err := p.Claims(&meta); err != nil || meta.JWKS == "" {
			return nil, fmt.Errorf("issuer %s publishes no jwks_uri", rule.Issuer)
		}
		jwks = meta.JWKS
	}
	v := oidc.NewVerifier(rule.Issuer, oidc.NewRemoteKeySet(kctx, jwks), &oidc.Config{
		ClientID: rule.Audience, SupportedSigningAlgs: []string{oidc.RS256, oidc.ES256},
	})
	if s.ci.v == nil {
		s.ci.v = map[string]*oidc.IDTokenVerifier{}
	}
	s.ci.v[rule.Name] = v
	return v, nil
}

// unverifiedIssuer reads iss without checking anything, only to pick the trust rules to verify against.
func unverifiedIssuer(raw string) string {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var c struct {
		Iss string `json:"iss"`
	}
	_ = json.Unmarshal(b, &c)
	return c.Iss
}

// claimsMatch checks every pattern of the rule against the token's claims (string claims only).
func claimsMatch(want map[string]string, got map[string]any) bool {
	for k, pat := range want {
		v, ok := got[k].(string)
		if !ok {
			return false
		}
		if m, err := path.Match(pat, v); err != nil || !m {
			return false
		}
	}
	return true
}

func (s *Server) tokenExchange(w http.ResponseWriter, r *http.Request) error {
	ip := s.clientIP(r)
	if ok, err := s.exchangeLimit.allow(r.Context(), ip); err != nil {
		return err
	} else if !ok {
		return errf(http.StatusTooManyRequests, "too many token exchanges, try again in a minute")
	}
	var in struct {
		Token string `json:"token"` // the CI job's OIDC ID token
		Rule  string `json:"rule"`  // optional: the trust rule to use
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	denied := errf(http.StatusUnauthorized, "token exchange refused")
	iss := unverifiedIssuer(in.Token)
	if iss == "" {
		return denied
	}
	var rule *config.CITrust
	var claims map[string]any
	var expiry time.Time
	for i := range s.Cfg.Identity.CITrust {
		c := s.Cfg.Identity.CITrust[i]
		if c.Issuer != iss || (in.Rule != "" && in.Rule != c.Name) {
			continue
		}
		v, err := s.ciVerifier(r.Context(), c)
		if err != nil {
			s.Log.Warn("token exchange: issuer unavailable", "rule", c.Name, "err", err)
			continue
		}
		idt, err := v.Verify(r.Context(), in.Token)
		if err != nil {
			s.Log.Info("token exchange: token rejected", "rule", c.Name, "err", err)
			continue
		}
		var got map[string]any
		if err := idt.Claims(&got); err != nil || !claimsMatch(c.Claims, got) {
			continue
		}
		rule, claims, expiry = &c, got, idt.Expiry
		break
	}
	if rule == nil {
		return denied
	}
	// one exchange per CI token: a token leaked from a job log cannot be traded again within its lifetime
	jti, _ := claims["jti"].(string)
	if jti == "" {
		jti = string(HashToken(in.Token))
	}
	once := newLimiter(s.DB, "ci-jti", 1, max(time.Until(expiry), 0)+5*time.Minute) // nbf/exp skew included
	if ok, err := once.allow(r.Context(), iss+"\x00"+jti); err != nil {
		return err
	} else if !ok {
		s.Log.Warn("token exchange: CI token replayed", "rule", rule.Name)
		return denied
	}
	ttl := rule.TTL.D()
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	ttl = min(ttl, time.Hour)
	subject, _ := claims["sub"].(string)
	var tok string
	var exp time.Time
	err := s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		var orgID, userID string
		if err := tx.QueryRow(r.Context(), `SELECT id FROM orgs WHERE name=$1 AND NOT suspended`, rule.Org).Scan(&orgID); err != nil {
			return denied
		}
		if err := s.requireFeature(r.Context(), orgID, "identity.ci_exchange"); err != nil {
			return err
		}
		if err := tx.QueryRow(r.Context(), `SELECT id FROM users WHERE org_id=$1 AND email=$2 AND service_account AND NOT disabled`,
			orgID, saEmail(rule.ServiceAccount, orgID)).Scan(&userID); err != nil {
			s.Log.Warn("token exchange: service account missing or disabled", "rule", rule.Name, "service_account", rule.ServiceAccount)
			return denied
		}
		req := tokenRequest{Name: "ci:" + rule.Name, Scopes: append([]string(nil), rule.Scopes...)}
		if rule.Team != "" {
			if err := tx.QueryRow(r.Context(), `SELECT id::text FROM teams WHERE org_id=$1 AND name=$2`, orgID, rule.Team).Scan(&req.TeamID); err != nil {
				return denied
			}
		}
		var err error
		if tok, exp, err = s.insertToken(r.Context(), tx, orgID, userID, "ci:"+subject, &req, ttl); err != nil {
			return err
		}
		return audit(r.Context(), tx, orgID, "ci:"+subject, "token.exchange", "user/"+userID, map[string]any{
			"rule": rule.Name, "issuer": rule.Issuer, "sub": subject, "repository": claims["repository"], "project_path": claims["project_path"],
			"ref": claims["ref"], "run_id": claims["run_id"], "pipeline_id": claims["pipeline_id"]})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"token": tok, "expires_at": exp, "scopes": rule.Scopes, "token_type": "Bearer"})
}
