package server

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// SCIM 2.0 (RFC 7643/7644) provisioning for Okta, Entra ID and other IdPs: /scim/v2/Users and /scim/v2/Groups.
// Authenticated only by a bearer token carrying the "scim" scope (a service-account token); cookies never work.
// Users are the org's people (never service accounts); userName is the email. active=false (or DELETE) cuts
// the person off at once: their sessions and tokens are deleted. Groups are stored as-is and drive org roles
// and team memberships through identity.role_map and identity.team_map, exactly like OIDC group claims.

const (
	scimUserSchema  = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimListSchema  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimPatchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimErrSchema   = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimMaxResults  = 200
)

type scimError struct {
	status   int
	scimType string
	detail   string
}

func (e *scimError) Error() string { return e.detail }

func scimErr(status int, scimType, format string, a ...any) error {
	return &scimError{status, scimType, fmt.Sprintf(format, a...)}
}

func scimJSON(w http.ResponseWriter, code int, v any) error {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(code)
	return json.NewEncoder(w).Encode(v)
}

// scim authenticates the bearer token, requires the scim scope and writes errors in the SCIM shape.
func (s *Server) scim(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		err := func() error {
			if bearer(r) == "" {
				return scimErr(http.StatusUnauthorized, "", "bearer token required")
			}
			p, err := s.authenticate(r)
			if err != nil {
				return err
			}
			if !slices.Contains(p.Scopes, "scim") {
				return scimErr(http.StatusForbidden, "", "this token does not carry the scim scope")
			}
			if p.Role != Admin && !p.ServiceAccount { // admins mint SCIM tokens (createToken); a demoted owner's token stops
				return scimErr(http.StatusForbidden, "", "SCIM tokens belong to an admin or a service account")
			}
			if p.TokenTeam != "" { // SCIM acts on the whole organisation's users: a team's token is not for that
				return scimErr(http.StatusForbidden, "", "a team-bound token cannot use SCIM")
			}
			if need, err := s.featureGate(r, p.OrgID, Viewer); err != nil {
				return err
			} else if !p.Role.AtLeast(need) {
				return scimErr(http.StatusForbidden, "", "requires role %s", need)
			}
			return h(w, r, p)
		}()
		if err == nil {
			return
		}
		se := &scimError{}
		var ae *apiError
		switch {
		case errors.As(err, &se):
		case errors.As(err, &ae):
			se = &scimError{status: ae.Code, detail: ae.Msg}
		case errors.Is(err, pgx.ErrNoRows):
			se = &scimError{status: http.StatusNotFound, detail: "resource not found"}
		default:
			s.Log.Error("scim request failed", "method", r.Method, "path", r.URL.Path, "err", err)
			se = &scimError{status: http.StatusInternalServerError, detail: "internal error"}
		}
		if se.status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Bearer realm="holdfast-scim"`)
		}
		out := map[string]any{"schemas": []string{scimErrSchema}, "status": strconv.Itoa(se.status), "detail": se.detail}
		if se.scimType != "" {
			out["scimType"] = se.scimType
		}
		_ = scimJSON(w, se.status, out)
	}
}

func (s *Server) scimRead(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, int64(s.Cfg.HTTP.MaxBodyBytes)))
	if err := dec.Decode(v); err != nil { // lenient: IdPs send extension attributes we do not keep
		return scimErr(http.StatusBadRequest, "invalidSyntax", "invalid JSON body: %v", err)
	}
	return nil
}

func (s *Server) scimBase() string { return strings.TrimRight(s.Cfg.HTTP.PublicURL, "/") + "/scim/v2" }

// --- filters and paging ---

var scimFilterRE = regexp.MustCompile(`(?i)^\s*(userName|externalId|displayName|emails\.value|emails\[type eq "work"\]\.value|id)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$`)

// scimFilter supports the "attr eq value" filters Okta and Entra send. Anything else is refused (400).
func scimFilter(r *http.Request) (attr, value string, err error) {
	f := r.URL.Query().Get("filter")
	if f == "" {
		return "", "", nil
	}
	m := scimFilterRE.FindStringSubmatch(f)
	if m == nil {
		return "", "", scimErr(http.StatusBadRequest, "invalidFilter", "only 'attribute eq \"value\"' filters are supported")
	}
	v, uerr := strconv.Unquote(`"` + m[2] + `"`)
	if uerr != nil {
		v = m[2]
	}
	return strings.ToLower(m[1]), v, nil
}

func scimPage(r *http.Request) (start, count int) {
	start, count = 1, scimMaxResults
	if v, err := strconv.Atoi(r.URL.Query().Get("startIndex")); err == nil && v > 1 {
		start = v
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("count")); err == nil && v >= 0 && v < count {
		count = v
	}
	return start, count
}

func scimList(w http.ResponseWriter, all []map[string]any, start, count int) error {
	total := len(all)
	from := min(start-1, total)
	to := min(from+count, total)
	return scimJSON(w, http.StatusOK, map[string]any{"schemas": []string{scimListSchema}, "totalResults": total,
		"startIndex": start, "itemsPerPage": to - from, "Resources": all[from:to]})
}

// --- users ---

type scimUserRow struct {
	ID         string    `db:"id"`
	Email      string    `db:"email"`
	Name       string    `db:"name"`
	Disabled   bool      `db:"disabled"`
	ExternalID *string   `db:"scim_external_id"`
	CreatedAt  time.Time `db:"created_at"`
	Groups     []string  `db:"groups"` // "id|displayName"
}

const scimUserCols = `u.id::text AS id, u.email, u.name, u.disabled, u.scim_external_id, u.created_at,
	coalesce((SELECT array_agg(g.id::text || '|' || g.display_name) FROM scim_group_members m JOIN scim_groups g ON g.id = m.group_id WHERE m.user_id = u.id), '{}') AS groups`

func (s *Server) scimUser(u scimUserRow) map[string]any {
	given, family, _ := strings.Cut(u.Name, " ")
	groups := make([]map[string]string, 0, len(u.Groups))
	for _, g := range u.Groups {
		id, name, _ := strings.Cut(g, "|")
		groups = append(groups, map[string]string{"value": id, "display": name, "$ref": s.scimBase() + "/Groups/" + id})
	}
	out := map[string]any{
		"schemas": []string{scimUserSchema}, "id": u.ID, "userName": u.Email, "displayName": u.Name, "active": !u.Disabled,
		"name":   map[string]string{"formatted": u.Name, "givenName": given, "familyName": family},
		"emails": []map[string]any{{"value": u.Email, "type": "work", "primary": true}},
		"groups": groups,
		"meta":   map[string]string{"resourceType": "User", "created": u.CreatedAt.UTC().Format(time.RFC3339), "lastModified": u.CreatedAt.UTC().Format(time.RFC3339), "location": s.scimBase() + "/Users/" + u.ID},
	}
	if u.ExternalID != nil {
		out["externalId"] = *u.ExternalID
	}
	return out
}

func (s *Server) scimLoadUser(ctx context.Context, tx pgx.Tx, id string) (scimUserRow, error) {
	if !uuidRE.MatchString(id) {
		return scimUserRow{}, scimErr(http.StatusNotFound, "", "user %s not found", id)
	}
	rows, _ := tx.Query(ctx, `SELECT `+scimUserCols+` FROM users u WHERE u.id::text=$1 AND NOT u.service_account`, id)
	u, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[scimUserRow])
	if errors.Is(err, pgx.ErrNoRows) {
		return u, scimErr(http.StatusNotFound, "", "user %s not found", id)
	}
	return u, err
}

func (s *Server) scimListUsers(w http.ResponseWriter, r *http.Request, p *Principal) error {
	attr, val, err := scimFilter(r)
	if err != nil {
		return err
	}
	where := ""
	args := []any{}
	switch attr {
	case "":
	case "username", "emails.value", `emails[type eq "work"].value`:
		where, args = ` AND lower(u.email)=lower($1)`, []any{val}
	case "externalid":
		where, args = ` AND u.scim_external_id=$1`, []any{val}
	case "id":
		where, args = ` AND u.id::text=$1`, []any{val}
	default:
		return scimErr(http.StatusBadRequest, "invalidFilter", "cannot filter users by %s", attr)
	}
	var rows []scimUserRow
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		q, _ := tx.Query(r.Context(), `SELECT `+scimUserCols+` FROM users u WHERE NOT u.service_account`+where+` ORDER BY u.created_at, u.id`, args...)
		rows, err = pgx.CollectRows(q, pgx.RowToStructByName[scimUserRow])
		return err
	})
	if err != nil {
		return err
	}
	all := make([]map[string]any, 0, len(rows))
	for _, u := range rows {
		all = append(all, s.scimUser(u))
	}
	start, count := scimPage(r)
	return scimList(w, all, start, count)
}

func (s *Server) scimGetUser(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var u scimUserRow
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		u, err = s.scimLoadUser(r.Context(), tx, r.PathValue("id"))
		return err
	})
	if err != nil {
		return err
	}
	return scimJSON(w, http.StatusOK, s.scimUser(u))
}

// scimUserIn is the subset of the User resource we keep.
type scimUserIn struct {
	UserName    string `json:"userName"`
	ExternalID  string `json:"externalId"`
	DisplayName string `json:"displayName"`
	Active      *bool  `json:"active"`
	Name        struct {
		Formatted  string `json:"formatted"`
		GivenName  string `json:"givenName"`
		FamilyName string `json:"familyName"`
	} `json:"name"`
	Emails []struct {
		Value   string `json:"value"`
		Primary bool   `json:"primary"`
	} `json:"emails"`
}

func (in *scimUserIn) email() string {
	e := in.UserName
	if !strings.Contains(e, "@") {
		for _, m := range in.Emails {
			if m.Primary || e == "" || !strings.Contains(e, "@") {
				e = m.Value
			}
		}
	}
	return strings.ToLower(strings.TrimSpace(e))
}

func (in *scimUserIn) displayName() string {
	switch {
	case in.DisplayName != "":
		return in.DisplayName
	case in.Name.Formatted != "":
		return in.Name.Formatted
	case in.Name.GivenName != "" || in.Name.FamilyName != "":
		return strings.TrimSpace(in.Name.GivenName + " " + in.Name.FamilyName)
	}
	return in.email()
}

func validSCIMEmail(e string) error {
	if !strings.Contains(e, "@") || len(e) > 254 || strings.HasSuffix(e, ".invalid") {
		return scimErr(http.StatusBadRequest, "invalidValue", "userName must be the person's email address")
	}
	return nil
}

func (s *Server) scimCreateUser(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in scimUserIn
	if err := s.scimRead(r, &in); err != nil {
		return err
	}
	email := in.email()
	if err := cmp.Or(validSCIMEmail(email), s.reservedEmail(email)); err != nil {
		return err
	}
	name := in.displayName()
	if len(name) > 200 {
		name = name[:200]
	}
	active := in.Active == nil || *in.Active
	var ext *string
	if in.ExternalID != "" {
		ext = &in.ExternalID
	}
	var u scimUserRow
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var id string
		err := tx.QueryRow(r.Context(), `INSERT INTO users (org_id, email, name, role, disabled, source, scim_external_id) VALUES ($1,$2,$3,$4,$5,'scim',$6) RETURNING id::text`,
			p.OrgID, email, name, s.Cfg.Auth.OIDC.DefaultRole, !active, ext).Scan(&id)
		if pgCode(err) == "23505" {
			return scimErr(http.StatusConflict, "uniqueness", "a user with userName %s already exists", email)
		}
		if err != nil {
			return err
		}
		if err := audit(r.Context(), tx, p.OrgID, "scim:"+p.Email, "user.provision", "user/"+id, map[string]any{"via": "scim", "email": email, "active": active}); err != nil {
			return err
		}
		if err := s.scimSync(r.Context(), tx, p, []string{id}); err != nil { // role_map: no groups yet means the default role
			return err
		}
		u, err = s.scimLoadUser(r.Context(), tx, id)
		return err
	})
	if err != nil {
		return err
	}
	return scimJSON(w, http.StatusCreated, s.scimUser(u))
}

// scimSetUser writes the kept attributes; active=false deletes every session and token of the user.
func (s *Server) scimSetUser(ctx context.Context, tx pgx.Tx, p *Principal, id string, email, name, ext *string, active *bool) error {
	if email != nil {
		if err := cmp.Or(validSCIMEmail(*email), s.reservedEmail(*email)); err != nil {
			return err
		}
	}
	if name != nil && len(*name) > 200 {
		*name = (*name)[:200]
	}
	tag, err := tx.Exec(ctx, `UPDATE users SET email=coalesce($2,email), name=coalesce($3,name), scim_external_id=coalesce($4,scim_external_id),
		disabled=coalesce(NOT $5::boolean, disabled) WHERE id::text=$1 AND NOT service_account`, id, email, name, ext, active)
	if pgCode(err) == "23505" {
		return scimErr(http.StatusConflict, "uniqueness", "userName already in use")
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return scimErr(http.StatusNotFound, "", "user %s not found", id)
	}
	if active != nil && !*active {
		if err := s.revokeUserAccess(ctx, tx, id); err != nil {
			return err
		}
	}
	return audit(ctx, tx, p.OrgID, "scim:"+p.Email, "user.scim_update", "user/"+id, map[string]any{"email": email, "name": name, "active": active})
}

// revokeUserAccess cuts a deprovisioned person off now: sessions, API tokens and pending MFA sign-ins.
func (s *Server) revokeUserAccess(ctx context.Context, tx pgx.Tx, userID string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM tokens WHERE user_id::text=$1`, userID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `DELETE FROM mfa_pending WHERE user_id::text=$1`, userID)
	return err
}

// scimReplaceUser is PUT (Okta sends full replacements).
func (s *Server) scimReplaceUser(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in scimUserIn
	if err := s.scimRead(r, &in); err != nil {
		return err
	}
	email, name := in.email(), in.displayName()
	active := in.Active == nil || *in.Active
	var ext *string
	if in.ExternalID != "" {
		ext = &in.ExternalID
	}
	var u scimUserRow
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		if err := s.scimSetUser(r.Context(), tx, p, r.PathValue("id"), &email, &name, ext, &active); err != nil {
			return err
		}
		u, err = s.scimLoadUser(r.Context(), tx, r.PathValue("id"))
		return err
	})
	if err != nil {
		return err
	}
	return scimJSON(w, http.StatusOK, s.scimUser(u))
}

type scimPatch struct {
	Schemas    []string `json:"schemas"`
	Operations []struct {
		Op    string          `json:"op"`
		Path  string          `json:"path"`
		Value json.RawMessage `json:"value"`
	} `json:"Operations"`
}

// scimBool accepts true/false and the "True"/"False" strings older Entra ID versions send.
func scimBool(raw json.RawMessage) (bool, error) {
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return b, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		if v, err := strconv.ParseBool(strings.ToLower(s)); err == nil {
			return v, nil
		}
	}
	return false, scimErr(http.StatusBadRequest, "invalidValue", "active must be a boolean")
}

func scimString(raw json.RawMessage) (string, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", scimErr(http.StatusBadRequest, "invalidValue", "expected a string value")
	}
	return s, nil
}

func (s *Server) scimPatchUser(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in scimPatch
	if err := s.scimRead(r, &in); err != nil {
		return err
	}
	if len(in.Operations) == 0 || len(in.Operations) > 100 {
		return scimErr(http.StatusBadRequest, "invalidSyntax", "Operations: 1-100 operations required")
	}
	var email, name, ext *string
	var active *bool
	var given, family *string
	set := func(path string, raw json.RawMessage) error {
		switch strings.ToLower(path) {
		case "active":
			b, err := scimBool(raw)
			active = &b
			return err
		case "username", `emails[type eq "work"].value`, "emails.value":
			v, err := scimString(raw)
			v = strings.ToLower(strings.TrimSpace(v))
			email = &v
			return err
		case "displayname", "name.formatted":
			v, err := scimString(raw)
			name = &v
			return err
		case "name.givenname":
			v, err := scimString(raw)
			given = &v
			return err
		case "name.familyname":
			v, err := scimString(raw)
			family = &v
			return err
		case "externalid":
			v, err := scimString(raw)
			ext = &v
			return err
		}
		return nil // attributes we do not keep (title, department, phone numbers, ...) are accepted and ignored
	}
	for _, op := range in.Operations {
		switch strings.ToLower(op.Op) {
		case "replace", "add":
		case "remove":
			continue // nothing we keep can be removed: email and name are required, and active defaults to true
		default:
			return scimErr(http.StatusBadRequest, "invalidSyntax", "unsupported op %q", op.Op)
		}
		if op.Path != "" {
			if err := set(op.Path, op.Value); err != nil {
				return err
			}
			continue
		}
		var attrs map[string]json.RawMessage // no path: value is an object of attributes (Okta, Entra)
		if err := json.Unmarshal(op.Value, &attrs); err != nil {
			return scimErr(http.StatusBadRequest, "invalidValue", "value must be an object when path is absent")
		}
		for k, v := range attrs {
			if k == "name" {
				var n map[string]json.RawMessage
				if json.Unmarshal(v, &n) == nil {
					for nk, nv := range n {
						if err := set("name."+nk, nv); err != nil {
							return err
						}
					}
				}
				continue
			}
			if err := set(k, v); err != nil {
				return err
			}
		}
	}
	id := r.PathValue("id")
	var u scimUserRow
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		if u, err = s.scimLoadUser(r.Context(), tx, id); err != nil {
			return err
		}
		if name == nil && (given != nil || family != nil) {
			g, f, _ := strings.Cut(u.Name, " ")
			if given != nil {
				g = *given
			}
			if family != nil {
				f = *family
			}
			n := strings.TrimSpace(g + " " + f)
			name = &n
		}
		if err := s.scimSetUser(r.Context(), tx, p, id, email, name, ext, active); err != nil {
			return err
		}
		u, err = s.scimLoadUser(r.Context(), tx, id)
		return err
	})
	if err != nil {
		return err
	}
	return scimJSON(w, http.StatusOK, s.scimUser(u))
}

func (s *Server) scimDeleteUser(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if _, err := s.scimLoadUser(r.Context(), tx, id); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM users WHERE id::text=$1 AND NOT service_account`, id); err != nil { // tokens cascade
			return err
		}
		return audit(r.Context(), tx, p.OrgID, "scim:"+p.Email, "user.deprovision", "user/"+id, map[string]string{"via": "scim"})
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// --- groups ---

type scimGroupRow struct {
	ID          string    `db:"id"`
	DisplayName string    `db:"display_name"`
	ExternalID  *string   `db:"external_id"`
	CreatedAt   time.Time `db:"created_at"`
	UpdatedAt   time.Time `db:"updated_at"`
	Members     []string  `db:"members"` // "id|email"
}

const scimGroupCols = `g.id::text AS id, g.display_name, g.external_id, g.created_at, g.updated_at,
	coalesce((SELECT array_agg(u.id::text || '|' || u.email) FROM scim_group_members m JOIN users u ON u.id = m.user_id WHERE m.group_id = g.id), '{}') AS members`

func (s *Server) scimGroup(g scimGroupRow, withMembers bool) map[string]any {
	out := map[string]any{"schemas": []string{scimGroupSchema}, "id": g.ID, "displayName": g.DisplayName,
		"meta": map[string]string{"resourceType": "Group", "created": g.CreatedAt.UTC().Format(time.RFC3339), "lastModified": g.UpdatedAt.UTC().Format(time.RFC3339), "location": s.scimBase() + "/Groups/" + g.ID}}
	if withMembers {
		members := make([]map[string]string, 0, len(g.Members))
		for _, m := range g.Members {
			id, email, _ := strings.Cut(m, "|")
			members = append(members, map[string]string{"value": id, "display": email, "$ref": s.scimBase() + "/Users/" + id})
		}
		out["members"] = members
	}
	if g.ExternalID != nil {
		out["externalId"] = *g.ExternalID
	}
	return out
}

func (s *Server) scimLoadGroup(ctx context.Context, tx pgx.Tx, id string) (scimGroupRow, error) {
	if !uuidRE.MatchString(id) {
		return scimGroupRow{}, scimErr(http.StatusNotFound, "", "group %s not found", id)
	}
	rows, _ := tx.Query(ctx, `SELECT `+scimGroupCols+` FROM scim_groups g WHERE g.id::text=$1`, id)
	g, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[scimGroupRow])
	if errors.Is(err, pgx.ErrNoRows) {
		return g, scimErr(http.StatusNotFound, "", "group %s not found", id)
	}
	return g, err
}

func (s *Server) scimListGroups(w http.ResponseWriter, r *http.Request, p *Principal) error {
	attr, val, err := scimFilter(r)
	if err != nil {
		return err
	}
	where, args := "", []any{}
	switch attr {
	case "":
	case "displayname":
		where, args = ` WHERE g.display_name=$1`, []any{val}
	case "externalid":
		where, args = ` WHERE g.external_id=$1`, []any{val}
	case "id":
		where, args = ` WHERE g.id::text=$1`, []any{val}
	default:
		return scimErr(http.StatusBadRequest, "invalidFilter", "cannot filter groups by %s", attr)
	}
	var rows []scimGroupRow
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		q, _ := tx.Query(r.Context(), `SELECT `+scimGroupCols+` FROM scim_groups g`+where+` ORDER BY g.created_at, g.id`, args...)
		rows, err = pgx.CollectRows(q, pgx.RowToStructByName[scimGroupRow])
		return err
	})
	if err != nil {
		return err
	}
	// excludedAttributes=members is what Okta and Entra ask for on large lists
	withMembers := !strings.Contains(strings.ToLower(r.URL.Query().Get("excludedAttributes")), "members")
	all := make([]map[string]any, 0, len(rows))
	for _, g := range rows {
		all = append(all, s.scimGroup(g, withMembers))
	}
	start, count := scimPage(r)
	return scimList(w, all, start, count)
}

func (s *Server) scimGetGroup(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var g scimGroupRow
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		g, err = s.scimLoadGroup(r.Context(), tx, r.PathValue("id"))
		return err
	})
	if err != nil {
		return err
	}
	return scimJSON(w, http.StatusOK, s.scimGroup(g, true))
}

type scimMember struct {
	Value string `json:"value"`
}

type scimGroupIn struct {
	DisplayName string       `json:"displayName"`
	ExternalID  string       `json:"externalId"`
	Members     []scimMember `json:"members"`
}

// scimSetMembers adds or removes members (ids of org users that are not service accounts) and returns the
// user ids whose groups changed.
func scimSetMembers(ctx context.Context, tx pgx.Tx, orgID, groupID string, add bool, members []scimMember) ([]string, error) {
	var ids []string
	for _, m := range members {
		if !uuidRE.MatchString(m.Value) {
			return nil, scimErr(http.StatusBadRequest, "invalidValue", "member %q is not a user id", m.Value)
		}
		ids = append(ids, m.Value)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	var q string
	if add {
		q = `INSERT INTO scim_group_members (org_id, group_id, user_id) SELECT $1, $2::uuid, u.id FROM users u
			WHERE u.id::text = ANY($3) AND NOT u.service_account ON CONFLICT DO NOTHING`
	} else {
		q = `DELETE FROM scim_group_members WHERE org_id=$1 AND group_id=$2::uuid AND user_id::text = ANY($3)`
	}
	_, err := tx.Exec(ctx, q, orgID, groupID, ids)
	return ids, err
}

// scimSync re-applies role_map and team_map to users after their groups changed.
func (s *Server) scimSync(ctx context.Context, tx pgx.Tx, p *Principal, userIDs []string) error {
	for _, id := range slices.Compact(slices.Sorted(slices.Values(userIDs))) {
		var groups []string
		var sa bool
		err := tx.QueryRow(ctx, `SELECT u.service_account, coalesce((SELECT array_agg(g.display_name) FROM scim_group_members m JOIN scim_groups g ON g.id=m.group_id WHERE m.user_id=u.id), '{}')
			FROM users u WHERE u.id::text=$1`, id).Scan(&sa, &groups)
		if errors.Is(err, pgx.ErrNoRows) || sa {
			continue
		}
		if err != nil {
			return err
		}
		if err := s.applyGroups(ctx, tx, p.OrgID, id, "scim:"+p.Email, "scim", groups); err != nil {
			return err
		}
	}
	return nil
}

func groupMemberIDs(g scimGroupRow) []string {
	out := make([]string, 0, len(g.Members))
	for _, m := range g.Members {
		id, _, _ := strings.Cut(m, "|")
		out = append(out, id)
	}
	return out
}

func (s *Server) scimCreateGroup(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in scimGroupIn
	if err := s.scimRead(r, &in); err != nil {
		return err
	}
	in.DisplayName = strings.TrimSpace(in.DisplayName)
	if in.DisplayName == "" || len(in.DisplayName) > 256 {
		return scimErr(http.StatusBadRequest, "invalidValue", "displayName is required (up to 256 characters)")
	}
	var ext *string
	if in.ExternalID != "" {
		ext = &in.ExternalID
	}
	var g scimGroupRow
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var id string
		err := tx.QueryRow(r.Context(), `INSERT INTO scim_groups (org_id, display_name, external_id) VALUES ($1,$2,$3) RETURNING id::text`, p.OrgID, in.DisplayName, ext).Scan(&id)
		if pgCode(err) == "23505" {
			return scimErr(http.StatusConflict, "uniqueness", "a group named %s already exists", in.DisplayName)
		}
		if err != nil {
			return err
		}
		changed, err := scimSetMembers(r.Context(), tx, p.OrgID, id, true, in.Members)
		if err != nil {
			return err
		}
		if err := audit(r.Context(), tx, p.OrgID, "scim:"+p.Email, "scim.group.create", "scim_group/"+id, map[string]any{"name": in.DisplayName, "members": len(changed)}); err != nil {
			return err
		}
		if err := s.scimSync(r.Context(), tx, p, changed); err != nil {
			return err
		}
		g, err = s.scimLoadGroup(r.Context(), tx, id)
		return err
	})
	if err != nil {
		return err
	}
	return scimJSON(w, http.StatusCreated, s.scimGroup(g, true))
}

func (s *Server) scimReplaceGroup(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in scimGroupIn
	if err := s.scimRead(r, &in); err != nil {
		return err
	}
	in.DisplayName = strings.TrimSpace(in.DisplayName)
	if in.DisplayName == "" || len(in.DisplayName) > 256 {
		return scimErr(http.StatusBadRequest, "invalidValue", "displayName is required (up to 256 characters)")
	}
	id := r.PathValue("id")
	var g scimGroupRow
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		old, err := s.scimLoadGroup(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE scim_groups SET display_name=$2, external_id=coalesce(nullif($3,''), external_id), updated_at=now() WHERE id::text=$1`,
			id, in.DisplayName, in.ExternalID); pgCode(err) == "23505" {
			return scimErr(http.StatusConflict, "uniqueness", "a group named %s already exists", in.DisplayName)
		} else if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM scim_group_members WHERE group_id::text=$1`, id); err != nil {
			return err
		}
		added, err := scimSetMembers(r.Context(), tx, p.OrgID, id, true, in.Members)
		if err != nil {
			return err
		}
		if err := audit(r.Context(), tx, p.OrgID, "scim:"+p.Email, "scim.group.replace", "scim_group/"+id, map[string]any{"name": in.DisplayName, "members": len(added)}); err != nil {
			return err
		}
		// a rename changes what role_map/team_map entry applies, so everyone old and new is re-evaluated
		if err := s.scimSync(r.Context(), tx, p, append(groupMemberIDs(old), added...)); err != nil {
			return err
		}
		g, err = s.scimLoadGroup(r.Context(), tx, id)
		return err
	})
	if err != nil {
		return err
	}
	return scimJSON(w, http.StatusOK, s.scimGroup(g, true))
}

// memberPathRE matches the Entra/Okta removal path members[value eq "id"].
var memberPathRE = regexp.MustCompile(`(?i)^members\[value eq "([^"]+)"\]$`)

func (s *Server) scimPatchGroup(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in scimPatch
	if err := s.scimRead(r, &in); err != nil {
		return err
	}
	if len(in.Operations) == 0 || len(in.Operations) > 1000 {
		return scimErr(http.StatusBadRequest, "invalidSyntax", "Operations: 1-1000 operations required")
	}
	id := r.PathValue("id")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		old, err := s.scimLoadGroup(r.Context(), tx, id)
		if err != nil {
			return err
		}
		changed := []string{}
		renamed := false
		for _, op := range in.Operations {
			kind := strings.ToLower(op.Op)
			path := strings.ToLower(op.Path)
			var members []scimMember
			switch {
			case kind == "remove" && memberPathRE.MatchString(op.Path):
				members = []scimMember{{Value: memberPathRE.FindStringSubmatch(op.Path)[1]}}
				ids, err := scimSetMembers(r.Context(), tx, p.OrgID, id, false, members)
				if err != nil {
					return err
				}
				changed = append(changed, ids...)
			case path == "members" && (kind == "add" || kind == "remove" || kind == "replace"):
				if len(op.Value) > 0 && string(op.Value) != "null" {
					if err := json.Unmarshal(op.Value, &members); err != nil {
						return scimErr(http.StatusBadRequest, "invalidValue", "members must be a list of {value}")
					}
				}
				if kind == "replace" || (kind == "remove" && len(members) == 0) { // remove without a filter clears the list
					changed = append(changed, groupMemberIDs(old)...)
					if _, err := tx.Exec(r.Context(), `DELETE FROM scim_group_members WHERE group_id::text=$1`, id); err != nil {
						return err
					}
				}
				ids, err := scimSetMembers(r.Context(), tx, p.OrgID, id, kind != "remove", members)
				if err != nil {
					return err
				}
				changed = append(changed, ids...)
			case (kind == "replace" || kind == "add") && (path == "displayname" || path == "externalid" || path == ""):
				attrs := map[string]json.RawMessage{}
				if path != "" {
					attrs[op.Path] = op.Value
				} else if err := json.Unmarshal(op.Value, &attrs); err != nil {
					return scimErr(http.StatusBadRequest, "invalidValue", "value must be an object when path is absent")
				}
				for k, v := range attrs {
					switch strings.ToLower(k) {
					case "displayname":
						name, err := scimString(v)
						if err != nil {
							return err
						}
						if name = strings.TrimSpace(name); name == "" || len(name) > 256 {
							return scimErr(http.StatusBadRequest, "invalidValue", "displayName is required (up to 256 characters)")
						}
						if _, err := tx.Exec(r.Context(), `UPDATE scim_groups SET display_name=$2 WHERE id::text=$1`, id, name); pgCode(err) == "23505" {
							return scimErr(http.StatusConflict, "uniqueness", "a group named %s already exists", name)
						} else if err != nil {
							return err
						}
						renamed = true
					case "externalid":
						ext, err := scimString(v)
						if err != nil {
							return err
						}
						if _, err := tx.Exec(r.Context(), `UPDATE scim_groups SET external_id=$2 WHERE id::text=$1`, id, ext); err != nil {
							return err
						}
					case "members":
						if err := json.Unmarshal(v, &members); err != nil {
							return scimErr(http.StatusBadRequest, "invalidValue", "members must be a list of {value}")
						}
						ids, err := scimSetMembers(r.Context(), tx, p.OrgID, id, true, members)
						if err != nil {
							return err
						}
						changed = append(changed, ids...)
					}
				}
			default:
				return scimErr(http.StatusBadRequest, "invalidPath", "unsupported operation %s %s", op.Op, op.Path)
			}
		}
		if renamed {
			changed = append(changed, groupMemberIDs(old)...)
		}
		if _, err := tx.Exec(r.Context(), `UPDATE scim_groups SET updated_at=now() WHERE id::text=$1`, id); err != nil {
			return err
		}
		if err := audit(r.Context(), tx, p.OrgID, "scim:"+p.Email, "scim.group.patch", "scim_group/"+id, map[string]any{"operations": len(in.Operations), "users": len(changed)}); err != nil {
			return err
		}
		return s.scimSync(r.Context(), tx, p, changed)
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent) // RFC 7644 3.5.2: 204 is allowed; Okta and Entra both accept it
	return nil
}

func (s *Server) scimDeleteGroup(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		g, err := s.scimLoadGroup(r.Context(), tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `DELETE FROM scim_groups WHERE id::text=$1`, id); err != nil {
			return err
		}
		if err := audit(r.Context(), tx, p.OrgID, "scim:"+p.Email, "scim.group.delete", "scim_group/"+id, map[string]string{"name": g.DisplayName}); err != nil {
			return err
		}
		return s.scimSync(r.Context(), tx, p, groupMemberIDs(g))
	})
	if err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// --- discovery ---

func (s *Server) scimServiceProviderConfig(w http.ResponseWriter, r *http.Request, p *Principal) error {
	return scimJSON(w, http.StatusOK, map[string]any{
		"schemas":          []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"documentationUri": "https://github.com/Karthik-099/holdfast",
		"patch":            map[string]bool{"supported": true},
		"bulk":             map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":           map[string]any{"supported": true, "maxResults": scimMaxResults},
		"changePassword":   map[string]bool{"supported": false},
		"sort":             map[string]bool{"supported": false},
		"etag":             map[string]bool{"supported": false},
		"authenticationSchemes": []map[string]any{{"type": "oauthbearertoken", "name": "Bearer token",
			"description": "A Holdfast service-account token with the scim scope", "primary": true}},
		"meta": map[string]string{"resourceType": "ServiceProviderConfig", "location": s.scimBase() + "/ServiceProviderConfig"},
	})
}

func (s *Server) scimResourceTypes(w http.ResponseWriter, r *http.Request, p *Principal) error {
	rt := func(id, endpoint, schema string) map[string]any {
		return map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": id, "name": id,
			"endpoint": endpoint, "schema": schema, "meta": map[string]string{"resourceType": "ResourceType", "location": s.scimBase() + "/ResourceTypes/" + id}}
	}
	all := []map[string]any{rt("User", "/Users", scimUserSchema), rt("Group", "/Groups", scimGroupSchema)}
	return scimList(w, all, 1, len(all))
}

func (s *Server) scimSchemas(w http.ResponseWriter, r *http.Request, p *Principal) error {
	attr := func(name, typ string, required bool, sub ...map[string]any) map[string]any {
		a := map[string]any{"name": name, "type": typ, "multiValued": false, "required": required, "mutability": "readWrite",
			"returned": "default", "uniqueness": "none", "caseExact": false}
		if len(sub) > 0 {
			a["subAttributes"] = sub
		}
		return a
	}
	multi := func(a map[string]any) map[string]any { a["multiValued"] = true; return a }
	user := map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Schema"}, "id": scimUserSchema, "name": "User",
		"attributes": []map[string]any{attr("userName", "string", true), attr("displayName", "string", false), attr("active", "boolean", false),
			attr("externalId", "string", false),
			attr("name", "complex", false, attr("formatted", "string", false), attr("givenName", "string", false), attr("familyName", "string", false)),
			multi(attr("emails", "complex", false, attr("value", "string", false), attr("type", "string", false), attr("primary", "boolean", false))),
			multi(attr("groups", "complex", false, attr("value", "string", false), attr("display", "string", false)))},
		"meta": map[string]string{"resourceType": "Schema", "location": s.scimBase() + "/Schemas/" + scimUserSchema}}
	group := map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:Schema"}, "id": scimGroupSchema, "name": "Group",
		"attributes": []map[string]any{attr("displayName", "string", true), attr("externalId", "string", false),
			multi(attr("members", "complex", false, attr("value", "string", false), attr("display", "string", false)))},
		"meta": map[string]string{"resourceType": "Schema", "location": s.scimBase() + "/Schemas/" + scimGroupSchema}}
	all := []map[string]any{user, group}
	return scimList(w, all, 1, len(all))
}
