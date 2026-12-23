package server

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/db"
)

// Teams, scoped tokens and the per-request team scope.
//
// A principal has an org role (users.role) and optionally a role inside teams (team_members). Permission checks
// work like this (authorize):
//   - a token with scopes may only call the routes its scopes name (scopeRoutes), on top of the role check;
//   - a team-bound token sees org-wide rows plus its team's rows and writes only its team's rows;
//   - an org role that meets the route's minimum applies everywhere the principal can see. A team_scoped user
//     sees only org-wide rows and their own teams' rows (admins always see everything);
//   - otherwise, on routes that act on team-owned rows (teamRoutes), a team role that meets the minimum applies
//     to that team's rows only: the request runs in "bound" mode, so org-wide rows are read-only and other
//     teams' rows are invisible. Row-level security enforces all of this in Postgres (migration 0017).

// scopeRoutes maps a route to the scope a scoped token needs for it. Unlisted GET routes need "read"; unlisted
// writes are refused to every scoped token.
var scopeRoutes = map[string]string{
	"GET /api/v1/me":                    "",
	"GET /api/v1/gate":                  "gate:read",
	"POST /api/v1/runs":                 "runs:create",
	"GET /api/v1/runs":                  "runs:read",
	"GET /api/v1/runs/{id}":             "runs:read",
	"GET /api/v1/runs/{id}/attestation": "runs:read",
	"GET /api/v1/overview":              "runs:read",
	"GET /api/v1/findings":              "findings:read",
	"POST /api/v1/canaries/sightings":   "sightings:write",
	"POST /api/v1/canaries/generate":    "canaries:generate",
	"GET /api/v1/canaries/{id}/honey":   "canaries:generate", // returns the canary's value, so "read" does not cover it
	"POST /api/v1/halts":                "halts:create",
	"GET /api/v1/vulns/matches":         "vulns:read",
	"GET /api/v1/vulns/matches/{id}":    "vulns:read",
	"POST /api/v1/auth/logout":          "",
}

func scopeAllows(scopes []string, r *http.Request) bool {
	need, listed := scopeRoutes[r.Pattern]
	switch {
	case listed: // "read" covers the read scopes, never a GET with side effects (canaries:generate)
		return need == "" || slices.Contains(scopes, need) ||
			(strings.HasSuffix(need, ":read") && r.Method == http.MethodGet && slices.Contains(scopes, "read"))
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/"):
		return slices.Contains(scopes, "read")
	}
	return false
}

// secondSignature routes are the second person's half of a four-eyes action: automation must never supply it.
var secondSignature = map[string]bool{
	"POST /api/v1/findings/{id}/accept/approve":                     true,
	"POST /api/v1/halts/{id}/approve":                               true,
	"POST /api/v1/containments/{id}/approve":                        true,
	"POST /api/v1/policies/{id}/versions/{version}/approve":         true,
	"POST /api/v1/findings/{id}/fixes/{fix}/approve":                true,
	"POST /api/v1/guard/rules/{id}/approve":                         true,
	"POST /api/v1/scenario-drafts/{id}/approve":                     true,
	"POST /api/v1/network-policies/{id}/versions/{version}/approve": true,
}

// teamRoutes may be authorised by a role held only inside a team; they act on team-owned rows only.
var teamRoutes = map[string]bool{
	"POST /api/v1/runs":                        true,
	"POST /api/v1/runs/{id}/approve":           true,
	"POST /api/v1/runs/{id}/reject":            true,
	"PATCH /api/v1/findings/{id}":              true,
	"POST /api/v1/findings/{id}/verify":        true,
	"POST /api/v1/schedules":                   true,
	"PATCH /api/v1/schedules/{id}":             true,
	"DELETE /api/v1/schedules/{id}":            true,
	"POST /api/v1/agents":                      true,
	"PATCH /api/v1/agents/{id}":                true,
	"DELETE /api/v1/agents/{id}":               true,
	"PATCH /api/v1/vulns/matches/{id}":         true,
	"POST /api/v1/vulns/matches/{id}/policy":   true,
	"POST /api/v1/vulns/matches/{id}/test":     true,
	"PUT /api/v1/teams/{id}/members/{user}":    true,
	"DELETE /api/v1/teams/{id}/members/{user}": true,
}

var uuidRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// authorize applies scopes, roles and the team scope; the returned request carries the scope for db.InOrg.
func (s *Server) authorize(r *http.Request, p *Principal, min Role) (*http.Request, error) {
	if p.Scopes != nil && !scopeAllows(p.Scopes, r) {
		return r, errf(http.StatusForbidden, "this token's scopes (%s) do not allow this request", strings.Join(p.Scopes, ", "))
	}
	if p.ServiceAccount && secondSignature[r.Pattern] {
		return r, errf(http.StatusForbidden, "a four-eyes approval needs a person, not a service account")
	}
	p.Superadmin = s.isSuperadmin(p)
	sc, err := s.teamScope(r, p, min)
	if err != nil {
		return r, err
	}
	return r.WithContext(db.WithTeamScope(r.Context(), sc)), nil
}

// teamScope picks the rows a request may see. Team scoping (migrations 0017 and 0023) covers team-owned tables and
// their children only. By design a team-scoped user still sees these org-wide tables: the audit log and its export,
// tripwire hits, guard rules, scan imports, and traces not tied to an agent. They have no team owner; route roles
// and scopes, not row-level security, are what limit them.
func (s *Server) teamScope(r *http.Request, p *Principal, min Role) (db.TeamScope, error) {
	want := strings.ToLower(strings.TrimSpace(r.Header.Get("X-Holdfast-Team")))
	if want != "" && !uuidRE.MatchString(want) {
		return db.TeamScope{}, errf(http.StatusBadRequest, "X-Holdfast-Team must be a team id")
	}
	denied := errf(http.StatusForbidden, "requires role %s", min)
	notMember := errf(http.StatusForbidden, "you are not a member of that team")
	if p.TokenTeam != "" { // a team-bound token: that team only, whatever its user may do elsewhere
		if !p.Role.AtLeast(min) {
			return db.TeamScope{}, denied
		}
		// org-admin routes act on tables with no team owner (users, tokens, settings): a team's token never reaches them
		if min == Admin && !teamRoutes[r.Pattern] {
			return db.TeamScope{}, errf(http.StatusForbidden, "a team-bound token cannot use organisation admin routes")
		}
		if want != "" && want != p.TokenTeam {
			return db.TeamScope{}, notMember
		}
		return db.TeamScope{Mode: "bound", Teams: []string{p.TokenTeam}, Default: p.TokenTeam}, nil
	}
	if p.Role.AtLeast(min) {
		sc := db.TeamScope{}
		if p.Role != Admin && p.TeamScoped {
			sc = db.TeamScope{Mode: "scoped", Teams: mapKeys(p.Teams)}
		}
		if want != "" {
			if p.Role != Admin && p.Teams[want] == "" {
				return db.TeamScope{}, notMember
			}
			if p.Role == Admin {
				var ok bool
				if err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
					return tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM teams WHERE id::text=$1)`, want).Scan(&ok)
				}); err != nil {
					return sc, err
				} else if !ok {
					return sc, errf(http.StatusBadRequest, "no such team")
				}
			}
			sc.Default = want
		}
		return sc, nil
	}
	if !teamRoutes[r.Pattern] {
		return db.TeamScope{}, denied
	}
	var ids []string
	eff := Admin
	for id, role := range p.Teams {
		if role.AtLeast(min) {
			ids = append(ids, id)
			if rank[role] < rank[eff] {
				eff = role
			}
		}
	}
	if len(ids) == 0 {
		return db.TeamScope{}, denied
	}
	slices.Sort(ids)
	sc := db.TeamScope{Mode: "bound", Teams: ids}
	switch {
	case want != "" && !slices.Contains(ids, want):
		return db.TeamScope{}, notMember
	case want != "":
		sc.Default = want
	case len(ids) == 1:
		sc.Default = ids[0]
	}
	p.Role = eff // the lowest role held in every team in scope, so in-handler role checks stay truthful
	return sc, nil
}

func mapKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// parseMemberships turns "team-id=role" pairs from the auth query into a map.
func parseMemberships(pairs []string) map[string]Role {
	if len(pairs) == 0 {
		return nil
	}
	m := make(map[string]Role, len(pairs))
	for _, kv := range pairs {
		if id, role, ok := strings.Cut(kv, "="); ok && Role(role).Valid() {
			m[id] = Role(role)
		}
	}
	return m
}

// ipAllowed checks the client address against a token's allow-list (empty list: any address).
func ipAllowed(host string, cidrs []string) bool {
	if len(cidrs) == 0 {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, c := range cidrs {
		if pf, err := netip.ParsePrefix(c); err == nil && pf.Contains(ip) {
			return true
		}
	}
	return false
}

// loadMemberships fills team roles and flags for principals that did not come from the token query (Access).
func (s *Server) loadMemberships(ctx context.Context, p *Principal) error {
	var suspended, sa bool
	var pairs []string
	err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT o.suspended, u.team_scoped, u.service_account,
			coalesce((SELECT array_agg(m.team_id::text || '=' || m.role) FROM team_members m WHERE m.user_id = u.id), '{}')
			FROM users u JOIN orgs o ON o.id = u.org_id WHERE u.id::text=$1`, p.UserID).Scan(&suspended, &p.TeamScoped, &sa, &pairs)
	})
	if err != nil {
		return err
	}
	if suspended {
		return errf(http.StatusForbidden, "this organisation is suspended")
	}
	if sa {
		return errf(http.StatusForbidden, "service accounts sign in with tokens only")
	}
	p.Teams = parseMemberships(pairs)
	return nil
}

// reservedEmail refuses an org admin (or its SCIM client) creating or renaming a user to a super-admin's email:
// whoever holds that address administers every org.
func (s *Server) reservedEmail(email string) error {
	if slices.ContainsFunc(s.Cfg.Identity.Superadmins, func(e string) bool { return samePerson(e, email) }) {
		return errf(http.StatusForbidden, "that email is reserved for a server super-admin")
	}
	return nil
}

func (s *Server) isSuperadmin(p *Principal) bool {
	if p.ServiceAccount || p.Scopes != nil || (p.Kind != "session" && p.Kind != "access") {
		return false
	}
	return slices.ContainsFunc(s.Cfg.Identity.Superadmins, func(e string) bool { return strings.EqualFold(strings.TrimSpace(e), p.Email) })
}

// tokenGroups reads the groups claim (a list of strings, or one string) from a verified ID token.
func tokenGroups(idt *oidc.IDToken, claim string) ([]string, error) {
	if claim == "" {
		return nil, nil
	}
	var all map[string]any
	if err := idt.Claims(&all); err != nil {
		return nil, err
	}
	switch v := all[claim].(type) {
	case string:
		return []string{v}, nil
	case []any:
		out := make([]string, 0, len(v))
		for _, g := range v {
			if s, ok := g.(string); ok {
				out = append(out, s)
			}
		}
		return out, nil
	}
	return nil, nil
}

// pgCode returns the SQLSTATE of a Postgres error, or "".
func pgCode(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

// --- group mapping (OIDC claims and SCIM groups) ---

// groupGrants computes the org role and team roles that groups confer. role is "" when identity.role_map is
// empty (roles are then not managed by the IdP).
func (s *Server) groupGrants(groups []string) (role Role, teams map[string]Role) {
	id := s.Cfg.Identity
	if len(id.RoleMap) > 0 {
		role = Role(s.Cfg.Auth.OIDC.DefaultRole)
		hit := false
		for _, g := range groups {
			if r, ok := id.RoleMap[g]; ok && (!hit || rank[Role(r)] > rank[role]) {
				role, hit = Role(r), true
			}
		}
	}
	teams = map[string]Role{}
	for _, g := range groups {
		if team, r, ok := config.TeamGrant(id.TeamMap[g]); ok && rank[Role(r)] > rank[teams[team]] {
			teams[team] = Role(r)
		}
	}
	return role, teams
}

// requiredGroupsOK reports whether groups satisfy identity.required_groups.
func (s *Server) requiredGroupsOK(groups []string) bool {
	req := s.Cfg.Identity.RequiredGroups
	return len(req) == 0 || slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(req, g) })
}

// applyGroups re-evaluates a user's org role and IdP team memberships from their groups. Demotions apply too.
// Runs unrestricted inside the org (tx from InOrg/AsSystem without a team scope).
func (s *Server) applyGroups(ctx context.Context, tx pgx.Tx, orgID, userID, actor, via string, groups []string) error {
	id := s.Cfg.Identity
	if len(id.RoleMap) == 0 && len(id.TeamMap) == 0 {
		return nil
	}
	role, teams := s.groupGrants(groups)
	if role != "" {
		var old string
		if err := tx.QueryRow(ctx, `SELECT role FROM users WHERE id=$1 FOR UPDATE`, userID).Scan(&old); err != nil {
			return err
		}
		if old != string(role) {
			if _, err := tx.Exec(ctx, `UPDATE users SET role=$2 WHERE id=$1`, userID, string(role)); err != nil {
				return err
			}
			if err := audit(ctx, tx, orgID, actor, "user.role_sync", "user/"+userID, map[string]any{"from": old, "to": role, "via": via}); err != nil {
				return err
			}
		}
	}
	if len(id.TeamMap) == 0 {
		return nil
	}
	keep := []string{}
	for name, r := range teams {
		var teamID string
		if err := tx.QueryRow(ctx, `INSERT INTO teams (org_id, name, source) VALUES ($1,$2,'idp')
			ON CONFLICT (org_id, name) DO UPDATE SET name=EXCLUDED.name RETURNING id::text`, orgID, name).Scan(&teamID); err != nil {
			return err
		}
		keep = append(keep, teamID)
		// manual memberships win: the IdP never overwrites what an admin set by hand
		if _, err := tx.Exec(ctx, `INSERT INTO team_members (org_id, team_id, user_id, role, source) VALUES ($1,$2,$3,$4,'idp')
			ON CONFLICT (team_id, user_id) DO UPDATE SET role=EXCLUDED.role WHERE team_members.source='idp'`, orgID, teamID, userID, string(r)); err != nil {
			return err
		}
	}
	tag, err := tx.Exec(ctx, `DELETE FROM team_members WHERE user_id=$1 AND source='idp' AND NOT (team_id::text = ANY($2))`, userID, keep)
	if err != nil {
		return err
	}
	if tag.RowsAffected() > 0 || len(teams) > 0 {
		return audit(ctx, tx, orgID, actor, "user.team_sync", "user/"+userID, map[string]any{"teams": teams, "removed": tag.RowsAffected(), "via": via})
	}
	return nil
}

// --- teams API ---

type Team struct {
	ID          string    `db:"id" json:"id"`
	Name        string    `db:"name" json:"name"`
	Description string    `db:"description" json:"description"`
	Source      string    `db:"source" json:"source"`
	Members     int       `db:"members" json:"members"`
	Agents      int       `db:"agents" json:"agents"`
	MyRole      *string   `db:"my_role" json:"my_role"`
	CreatedAt   time.Time `db:"created_at" json:"created_at"`
}

type TeamMember struct {
	UserID     string `db:"user_id" json:"user_id"`
	Email      string `db:"email" json:"email"`
	Name       string `db:"name" json:"name"`
	Role       string `db:"role" json:"role"`
	OrgRole    string `db:"org_role" json:"org_role"`
	Source     string `db:"source" json:"source"`
	TeamScoped bool   `db:"team_scoped" json:"team_scoped"`
}

type TeamResource struct {
	Kind string `db:"kind" json:"kind"`
	ID   string `db:"id" json:"id"`
	Name string `db:"name" json:"name"`
}

const teamCols = `t.id, t.name, t.description, t.source, t.created_at,
	(SELECT count(*) FROM team_members m WHERE m.team_id=t.id)::int AS members,
	(SELECT count(*) FROM agents a WHERE a.team_id=t.id)::int AS agents,
	(SELECT role FROM team_members m WHERE m.team_id=t.id AND m.user_id::text=$1) AS my_role`

func (s *Server) listTeams(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[Team](s, r, p, `SELECT `+teamCols+` FROM teams t ORDER BY t.name`, p.UserID)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

var teamName = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,99}$`)

func (s *Server) createTeam(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
	if !teamName.MatchString(in.Name) || len(in.Description) > 500 {
		return errf(http.StatusBadRequest, "name (letters, digits, space . _ -, up to 100) is required; description up to 500 characters")
	}
	var id string
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `INSERT INTO teams (org_id, name, description) VALUES ($1,$2,$3) RETURNING id`, p.OrgID, in.Name, in.Description).Scan(&id)
		if pgCode(err) == "23505" {
			return errf(http.StatusConflict, "a team with that name exists")
		}
		if err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "team.create", "team/"+id, in)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func (s *Server) getTeam(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	var out struct {
		Team
		MembersList []TeamMember   `json:"members_list"`
		Resources   []TeamResource `json:"resources"`
	}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), `SELECT `+teamCols+` FROM teams t WHERE t.id::text=$2`, p.UserID, id)
		t, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[Team])
		if err != nil {
			return err
		}
		out.Team = t
		rows, _ = tx.Query(r.Context(), `SELECT m.user_id::text, u.email, u.name, m.role, u.role AS org_role, m.source, u.team_scoped
			FROM team_members m JOIN users u ON u.id = m.user_id WHERE m.team_id::text=$1 ORDER BY u.email`, id)
		if out.MembersList, err = pgx.CollectRows(rows, pgx.RowToStructByName[TeamMember]); err != nil {
			return err
		}
		rows, _ = tx.Query(r.Context(), `SELECT 'agent' AS kind, id::text, name FROM agents WHERE team_id::text=$1
			UNION ALL SELECT 'cluster', id::text, name FROM clusters WHERE team_id::text=$1
			UNION ALL SELECT 'schedule', id::text, name FROM schedules WHERE team_id::text=$1
			UNION ALL SELECT 'canary', id::text, name FROM live_canaries WHERE team_id::text=$1
			ORDER BY 1, 3`, id)
		out.Resources, err = pgx.CollectRows(rows, pgx.RowToStructByName[TeamResource])
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) updateTeam(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.Name != nil {
		*in.Name = strings.TrimSpace(*in.Name)
		if !teamName.MatchString(*in.Name) {
			return errf(http.StatusBadRequest, "invalid team name")
		}
	}
	if in.Description != nil && len(*in.Description) > 500 {
		return errf(http.StatusBadRequest, "description up to 500 characters")
	}
	id := r.PathValue("id")
	err := s.exec(r, p, "team.update", "team/"+id, `UPDATE teams SET name=coalesce($2,name), description=coalesce($3,description) WHERE id::text=$1`, id, in.Name, in.Description)
	if pgCode(err) == "23505" {
		return errf(http.StatusConflict, "a team with that name exists")
	}
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) deleteTeam(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	err := s.exec(r, p, "team.delete", "team/"+id, `DELETE FROM teams WHERE id::text=$1`, id)
	if pgCode(err) == "23503" {
		return errf(http.StatusConflict, "the team still owns agents, clusters, runs or other resources: move them first")
	}
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) putTeamMember(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Role Role `json:"role"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if !in.Role.Valid() {
		return errf(http.StatusBadRequest, "a valid role is required")
	}
	team, user := r.PathValue("id"), r.PathValue("user")
	if !uuidRE.MatchString(team) || !uuidRE.MatchString(user) {
		return errNotFound
	}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var sa bool
		if err := tx.QueryRow(r.Context(), `SELECT service_account FROM users WHERE id::text=$1`, user).Scan(&sa); err != nil {
			return err
		}
		if sa {
			return errf(http.StatusBadRequest, "service accounts get team access through team-bound tokens")
		}
		tag, err := tx.Exec(r.Context(), `INSERT INTO team_members (org_id, team_id, user_id, role, source)
			SELECT $1, t.id, $3::uuid, $4, 'manual' FROM teams t WHERE t.id::text=$2
			ON CONFLICT (team_id, user_id) DO UPDATE SET role=EXCLUDED.role, source='manual'`, p.OrgID, team, user, string(in.Role))
		if pgCode(err) == "42501" {
			return errNotFound
		}
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNotFound
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "team.member.set", "team/"+team, map[string]any{"user": user, "role": in.Role})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) deleteTeamMember(w http.ResponseWriter, r *http.Request, p *Principal) error {
	team, user := r.PathValue("id"), r.PathValue("user")
	if err := s.exec(r, p, "team.member.remove", "team/"+team+"/user/"+user, `DELETE FROM team_members WHERE team_id::text=$1 AND user_id::text=$2`, team, user); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// teamResourceTables: the rows a resource kind owns move with it, so its history follows it to the new team.
var teamResourceTables = map[string][]string{
	"agent": {
		`UPDATE agents SET team_id=$2 WHERE id::text=$1`,
		`UPDATE runs SET team_id=$2 WHERE agent_id::text=$1`,
		`UPDATE attestations SET team_id=$2 WHERE run_id IN (SELECT id FROM runs WHERE agent_id::text=$1)`,
		`UPDATE findings SET team_id=$2 WHERE agent_id::text=$1`,
		`UPDATE vuln_matches SET team_id=$2 WHERE agent_id::text=$1`,
		`UPDATE schedules SET team_id=$2 WHERE agent_id::text=$1`,
	},
	"cluster": {
		`UPDATE clusters SET team_id=$2 WHERE id::text=$1`,
		`UPDATE runs SET team_id=$2 WHERE cluster_id::text=$1 AND agent_id IS NULL`,
		`UPDATE attestations SET team_id=$2 WHERE run_id IN (SELECT id FROM runs WHERE cluster_id::text=$1 AND agent_id IS NULL)`,
		`UPDATE schedules SET team_id=$2 WHERE cluster_id::text=$1 AND agent_id IS NULL`,
	},
	"schedule": {`UPDATE schedules SET team_id=$2 WHERE id::text=$1`},
	"canary": {
		`UPDATE live_canaries SET team_id=$2 WHERE id::text=$1`,
		`UPDATE canary_placements SET team_id=$2 WHERE canary_id::text=$1`,
	},
}

// assignTeamResource moves a resource (and what it owns) into the team; DELETE makes it org-wide again.
func (s *Server) assignTeamResource(w http.ResponseWriter, r *http.Request, p *Principal) error {
	team, kind, rid := r.PathValue("id"), r.PathValue("kind"), r.PathValue("rid")
	stmts, ok := teamResourceTables[kind]
	if !ok {
		return errf(http.StatusBadRequest, "kind must be agent, cluster, schedule or canary")
	}
	if !uuidRE.MatchString(rid) || !uuidRE.MatchString(team) {
		return errNotFound
	}
	var target *string
	if r.Method == http.MethodPut {
		target = &team
	}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM teams WHERE id::text=$1)`, team).Scan(&ok); err != nil || !ok {
			return firstErr(err, errNotFound)
		}
		for i, q := range stmts {
			tag, err := tx.Exec(r.Context(), q, rid, target)
			if err != nil {
				return err
			}
			if i == 0 && tag.RowsAffected() == 0 {
				return errNotFound
			}
		}
		action := "team.resource.assign"
		if target == nil {
			action = "team.resource.unassign"
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, action, "team/"+team, map[string]string{"kind": kind, "id": rid})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// setUserAccess toggles team_scoped: the user then sees only org-wide rows and their own teams' rows.
func (s *Server) setUserAccess(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		TeamScoped bool `json:"team_scoped"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	if err := s.exec(r, p, "user.access", "user/"+id, `UPDATE users SET team_scoped=$2 WHERE id::text=$1 AND NOT service_account`, id, in.TeamScoped); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- identity settings and the group-mapping preview ---

func (s *Server) getIdentity(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var requireMFA bool
	if err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT require_mfa_local FROM orgs WHERE id=$1`, p.OrgID).Scan(&requireMFA)
	}); err != nil {
		return err
	}
	id := s.Cfg.Identity
	trust := []map[string]any{}
	for _, c := range id.CITrust {
		if c.Org != "" {
			trust = append(trust, map[string]any{"name": c.Name, "issuer": c.Issuer, "audience": c.Audience, "service_account": c.ServiceAccount,
				"scopes": c.Scopes, "team": c.Team, "claims": c.Claims, "org": c.Org})
		}
	}
	base := strings.TrimRight(s.Cfg.HTTP.PublicURL, "/")
	return writeJSON(w, http.StatusOK, map[string]any{
		"oidc_enabled": s.Cfg.Auth.OIDC.Enabled, "default_role": s.Cfg.Auth.OIDC.DefaultRole,
		"groups_claim": id.GroupsClaim, "role_map": nonNilMap(id.RoleMap), "team_map": nonNilMap(id.TeamMap),
		"required_groups": nonNilSlice(id.RequiredGroups), "require_mfa_local": requireMFA, "mfa_available": s.box != nil,
		"scim_base_url": base + "/scim/v2", "token_exchange_url": base + "/api/v1/auth/token-exchange",
		"ci_trust": trust, "scopes": config.TokenScopes, "superadmin": p.Superadmin,
	})
}

func nonNilMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (s *Server) previewIdentity(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Groups []string `json:"groups"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	role, teams := s.groupGrants(in.Groups)
	managed := role != ""
	if !managed {
		role = Role(s.Cfg.Auth.OIDC.DefaultRole)
	}
	return writeJSON(w, http.StatusOK, map[string]any{"allowed": s.requiredGroupsOK(in.Groups), "role": role, "role_managed": managed, "teams": teams})
}

func (s *Server) putIdentitySettings(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		RequireMFALocal bool `json:"require_mfa_local"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.RequireMFALocal && s.box == nil {
		return errf(http.StatusBadRequest, "MFA needs secrets.encryption_key: TOTP secrets are stored encrypted")
	}
	if err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE orgs SET require_mfa_local=$2 WHERE id=$1`, p.OrgID, in.RequireMFALocal); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "org.identity", "org/"+p.OrgID, in)
	}); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
