package server

import (
	"context"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
)

// Service accounts are users rows with service_account = true: no password, refused by every interactive
// sign-in path, reachable only through their tokens. Their role caps what any of their tokens can do; scopes
// narrow it further; a team-bound token sees only org-wide rows plus that team's.

type ServiceAccount struct {
	ID          string     `db:"id" json:"id"`
	Name        string     `db:"name" json:"name"`
	Role        string     `db:"role" json:"role"`
	Disabled    bool       `db:"disabled" json:"disabled"`
	Tokens      int        `db:"tokens" json:"tokens"`
	LastUsedAt  *time.Time `db:"last_used_at" json:"last_used_at"`
	CreatedAt   time.Time  `db:"created_at" json:"created_at"`
	Description string     `db:"description" json:"description"`
}

type ScopedToken struct {
	ID         string     `db:"id" json:"id"`
	Name       string     `db:"name" json:"name"`
	Scopes     []string   `db:"scopes" json:"scopes"`
	TeamID     *string    `db:"team_id" json:"team_id"`
	IPAllow    []string   `db:"ip_allow" json:"ip_allow"`
	ExpiresAt  time.Time  `db:"expires_at" json:"expires_at"`
	LastUsedAt *time.Time `db:"last_used_at" json:"last_used_at"`
	CreatedBy  string     `db:"created_by" json:"created_by"`
	CreatedAt  time.Time  `db:"created_at" json:"created_at"`
}

var saName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// saEmail is unique across orgs (users.email is globally unique) and under .invalid, which no mail system or
// IdP can own; interactive sign-in refuses service accounts regardless.
func saEmail(name, orgID string) string { return name + "@" + orgID + ".sa.holdfast.invalid" }

func (s *Server) listServiceAccounts(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[ServiceAccount](s, r, p, `SELECT u.id, split_part(u.email, '@', 1) AS name, u.role, u.disabled, u.created_at, u.name AS description,
		(SELECT count(*) FROM tokens t WHERE t.user_id=u.id AND t.expires_at > now())::int AS tokens,
		(SELECT max(last_used_at) FROM tokens t WHERE t.user_id=u.id) AS last_used_at
		FROM users u WHERE u.service_account ORDER BY u.email`)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) createServiceAccount(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Name        string `json:"name"`
		Role        Role   `json:"role"`
		Description string `json:"description"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if !saName.MatchString(in.Name) || !in.Role.Valid() || len(in.Description) > 200 {
		return errf(http.StatusBadRequest, "name (lowercase letters, digits, -; up to 63), a valid role and a description up to 200 characters")
	}
	if in.Role == Admin {
		return errf(http.StatusBadRequest, "service accounts cannot be admins: give them the narrowest role and scopes the job needs")
	}
	desc := in.Description
	if desc == "" {
		desc = in.Name
	}
	var id string
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `INSERT INTO users (org_id, email, name, role, service_account, source) VALUES ($1,$2,$3,$4,true,'service') RETURNING id`,
			p.OrgID, saEmail(in.Name, p.OrgID), desc, string(in.Role)).Scan(&id)
		if pgCode(err) == "23505" {
			return errf(http.StatusConflict, "a service account with that name exists")
		}
		if err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "service_account.create", "user/"+id, map[string]any{"name": in.Name, "role": in.Role})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func (s *Server) deleteServiceAccount(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	if err := s.exec(r, p, "service_account.delete", "user/"+id, `DELETE FROM users WHERE id::text=$1 AND service_account`, id); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) listServiceAccountTokens(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[ScopedToken](s, r, p, `SELECT t.id, t.name, coalesce(t.scopes, '{}') AS scopes, t.team_id::text AS team_id, t.ip_allow::text[] AS ip_allow,
		t.expires_at, t.last_used_at, t.created_by, t.created_at
		FROM tokens t JOIN users u ON u.id=t.user_id WHERE u.service_account AND u.id::text=$1 AND t.expires_at > now() ORDER BY t.created_at DESC`, r.PathValue("id"))
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// tokenRequest is the shared body for scoped tokens (service-account tokens and user tokens with scopes).
type tokenRequest struct {
	Name    string   `json:"name"`
	Days    int      `json:"days"`
	Hours   int      `json:"hours"`
	Scopes  []string `json:"scopes"`
	TeamID  string   `json:"team_id"`
	IPAllow []string `json:"ip_allow"`
}

// validate normalises the request and returns its lifetime.
func (in *tokenRequest) validate(scopesRequired bool) (time.Duration, error) {
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 {
		return 0, errf(http.StatusBadRequest, "name (up to 100 characters) is required")
	}
	ttl := time.Duration(in.Days)*24*time.Hour + time.Duration(in.Hours)*time.Hour
	if in.Days < 0 || in.Hours < 0 || ttl < time.Hour || ttl > 365*24*time.Hour {
		return 0, errf(http.StatusBadRequest, "lifetime (days and/or hours) must be between 1 hour and 365 days")
	}
	if scopesRequired && len(in.Scopes) == 0 {
		return 0, errf(http.StatusBadRequest, "scopes: name at least one of %s", strings.Join(config.TokenScopes, ", "))
	}
	for _, sc := range in.Scopes {
		if !slices.Contains(config.TokenScopes, sc) {
			return 0, errf(http.StatusBadRequest, "unknown scope %q", sc)
		}
	}
	slices.Sort(in.Scopes)
	in.Scopes = slices.Compact(in.Scopes)
	if in.TeamID != "" && !uuidRE.MatchString(in.TeamID) {
		return 0, errf(http.StatusBadRequest, "team_id must be a team id")
	}
	if len(in.IPAllow) > 50 {
		return 0, errf(http.StatusBadRequest, "ip_allow: at most 50 entries")
	}
	for i, c := range in.IPAllow {
		pf, err := netip.ParsePrefix(strings.TrimSpace(c))
		if err != nil {
			a, aerr := netip.ParseAddr(strings.TrimSpace(c))
			if aerr != nil {
				return 0, errf(http.StatusBadRequest, "ip_allow: %q is not an address or CIDR", c)
			}
			pf = netip.PrefixFrom(a, a.BitLen())
		}
		in.IPAllow[i] = pf.Masked().String()
	}
	return ttl, nil
}

// boundByCaller narrows a token minted with another API token: it never outlives the caller's token, and a caller
// pinned to addresses passes its pin on, so a stolen short-lived or IP-pinned token cannot mint a free one.
func boundByCaller(ctx context.Context, tx pgx.Tx, p *Principal, in *tokenRequest, ttl time.Duration) (time.Duration, error) {
	if p.Kind != "api" {
		return ttl, nil
	}
	var left float64
	var ip []string
	if err := tx.QueryRow(ctx, `SELECT extract(epoch FROM expires_at - now())::float8, coalesce(ip_allow::text[], '{}') FROM tokens WHERE id=$1`,
		p.TokenID).Scan(&left, &ip); err != nil {
		return 0, err
	}
	if len(ip) > 0 {
		in.IPAllow = ip
	}
	return min(ttl, time.Duration(left*float64(time.Second))), nil
}

// insertToken stores a new token for userID and returns the secret (shown once). scopes nil = unscoped.
func (s *Server) insertToken(ctx context.Context, tx pgx.Tx, orgID, userID, actor string, in *tokenRequest, ttl time.Duration) (string, time.Time, error) {
	tok, th := NewToken("hft_")
	exp := time.Now().Add(ttl)
	var team *string
	if in.TeamID != "" {
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM teams WHERE id::text=$1)`, in.TeamID).Scan(&ok); err != nil {
			return "", exp, err
		} else if !ok {
			return "", exp, errf(http.StatusBadRequest, "no such team")
		}
		team = &in.TeamID
	}
	ip := in.IPAllow
	if ip == nil {
		ip = []string{}
	}
	var id string
	if err := tx.QueryRow(ctx, `INSERT INTO tokens (org_id, user_id, kind, name, token_hash, expires_at, scopes, team_id, ip_allow, created_by)
		VALUES ($1,$2,'api',$3,$4,$5,$6,$7::uuid,$8::cidr[],$9) RETURNING id`, orgID, userID, in.Name, th, exp, in.Scopes, team, ip, actor).Scan(&id); err != nil {
		return "", exp, err
	}
	return tok, exp, audit(ctx, tx, orgID, actor, "token.create", "token/"+id, map[string]any{"name": in.Name, "user": userID, "scopes": in.Scopes, "team": in.TeamID, "ip_allow": ip, "expires_at": exp})
}

func (s *Server) createServiceAccountToken(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in tokenRequest
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	ttl, err := in.validate(true)
	if err != nil {
		return err
	}
	var tok string
	var exp time.Time
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM users WHERE id::text=$1 AND service_account AND NOT disabled)`, r.PathValue("id")).Scan(&ok); err != nil {
			return err
		} else if !ok {
			return errNotFound
		}
		if ttl, err = boundByCaller(r.Context(), tx, p, &in, ttl); err != nil {
			return err
		}
		tok, exp, err = s.insertToken(r.Context(), tx, p.OrgID, r.PathValue("id"), p.Email, &in, ttl)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]any{"token": tok, "expires_at": exp, "scopes": in.Scopes})
}

func (s *Server) deleteServiceAccountToken(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id, tid := r.PathValue("id"), r.PathValue("tid")
	if err := s.exec(r, p, "token.delete", "token/"+tid, `DELETE FROM tokens t USING users u WHERE u.id=t.user_id AND u.service_account AND u.id::text=$1 AND t.id::text=$2`, id, tid); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
