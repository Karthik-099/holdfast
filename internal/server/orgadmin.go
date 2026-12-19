package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Multi-org administration for super-admins (identity.superadmins): list, create and suspend orgs and add an
// org's first admin. Nothing else changes for them: inside an org they hold only their own role, and row-level
// security still scopes every org-level request. Each action is audited in the target org and in the
// super-admin's own org.

type OrgSummary struct {
	ID        string    `db:"id" json:"id"`
	Name      string    `db:"name" json:"name"`
	Suspended bool      `db:"suspended" json:"suspended"`
	Users     int       `db:"users" json:"users"`
	Admins    int       `db:"admins" json:"admins"`
	Agents    int       `db:"agents" json:"agents"`
	CreatedAt time.Time `db:"created_at" json:"created_at"`
}

func needSuperadmin(p *Principal) error {
	if !p.Superadmin {
		return errf(http.StatusForbidden, "super-admin only")
	}
	return nil
}

// sysAudit records the action in both orgs.
func sysAudit(r *http.Request, tx pgx.Tx, p *Principal, orgID, action string, detail any) error {
	if err := audit(r.Context(), tx, orgID, "superadmin:"+p.Email, action, "org/"+orgID, detail); err != nil {
		return err
	}
	if orgID == p.OrgID {
		return nil
	}
	return audit(r.Context(), tx, p.OrgID, p.Email, action, "org/"+orgID, detail)
}

func (s *Server) listOrgs(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := needSuperadmin(p); err != nil {
		return err
	}
	out := []OrgSummary{}
	err := s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), `SELECT o.id, o.name, o.suspended, o.created_at,
			(SELECT count(*) FROM users u WHERE u.org_id=o.id AND NOT u.service_account)::int AS users,
			(SELECT count(*) FROM users u WHERE u.org_id=o.id AND u.role='admin' AND NOT u.disabled)::int AS admins,
			(SELECT count(*) FROM agents a WHERE a.org_id=o.id)::int AS agents
			FROM orgs o ORDER BY o.name`)
		got, err := pgx.CollectRows(rows, pgx.RowToStructByName[OrgSummary])
		if got != nil {
			out = got
		}
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

type orgAdminRequest struct {
	Email    string `json:"email"`
	Name     string `json:"name"`
	Password string `json:"password"` // optional: empty = SSO-only, or a generated one-time password when SSO is off
}

// addOrgAdmin creates an admin in orgID and returns the generated password, if one was made.
func (s *Server) addOrgAdmin(r *http.Request, tx pgx.Tx, orgID string, in orgAdminRequest) (string, string, error) {
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if !strings.Contains(in.Email, "@") || len(in.Email) > 254 || strings.HasSuffix(in.Email, ".invalid") {
		return "", "", errf(http.StatusBadRequest, "a valid admin email is required")
	}
	if in.Name == "" {
		in.Name = in.Email
	}
	generated := ""
	if in.Password == "" && s.Cfg.Auth.PasswordLogin && !s.Cfg.Auth.OIDC.Enabled && !s.Cfg.Auth.CloudflareAccess.Enabled {
		in.Password = randomString()[:24]
		generated = in.Password
	}
	var hash *string
	if in.Password != "" {
		h, err := HashPassword(in.Password, s.Cfg.Auth.PasswordMinLength)
		if err != nil {
			return "", "", err
		}
		hash = &h
	}
	var id string
	err := tx.QueryRow(r.Context(), `INSERT INTO users (org_id, email, name, password_hash, role) VALUES ($1,$2,$3,$4,'admin') RETURNING id`,
		orgID, in.Email, in.Name, hash).Scan(&id)
	if pgCode(err) == "23505" {
		return "", "", errf(http.StatusConflict, "that email already has an account")
	}
	return id, generated, err
}

func (s *Server) createOrg(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := needSuperadmin(p); err != nil {
		return err
	}
	var in struct {
		Name  string          `json:"name"`
		Admin orgAdminRequest `json:"admin"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 100 {
		return errf(http.StatusBadRequest, "name (up to 100 characters) is required")
	}
	var orgID, adminID, pw string
	err := s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		var taken bool
		if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM orgs WHERE lower(name)=lower($1))`, in.Name).Scan(&taken); err != nil {
			return err
		} else if taken {
			return errf(http.StatusConflict, "an org with that name exists")
		}
		if err := tx.QueryRow(r.Context(), `INSERT INTO orgs (name) VALUES ($1) RETURNING id`, in.Name).Scan(&orgID); err != nil {
			return err
		}
		var err error
		if adminID, pw, err = s.addOrgAdmin(r, tx, orgID, in.Admin); err != nil {
			return err
		}
		return sysAudit(r, tx, p, orgID, "org.create", map[string]string{"name": in.Name, "admin": strings.ToLower(in.Admin.Email)})
	})
	if err != nil {
		return err
	}
	out := map[string]string{"id": orgID, "admin_id": adminID}
	if pw != "" {
		out["admin_password"] = pw // shown once
	}
	return writeJSON(w, http.StatusCreated, out)
}

func (s *Server) updateOrgStatus(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := needSuperadmin(p); err != nil {
		return err
	}
	var in struct {
		Suspended bool `json:"suspended"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	if id == p.OrgID && in.Suspended {
		return errf(http.StatusBadRequest, "you cannot suspend your own org")
	}
	err := s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `UPDATE orgs SET suspended=$2 WHERE id::text=$1`, id, in.Suspended)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNotFound
		}
		action := "org.resume"
		if in.Suspended {
			action = "org.suspend"
			// pending sign-ins die now; sessions and tokens stop at the next request (authenticate checks the org)
			if _, err := tx.Exec(r.Context(), `DELETE FROM mfa_pending WHERE org_id::text=$1`, id); err != nil {
				return err
			}
		}
		return sysAudit(r, tx, p, id, action, nil)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) inviteOrgAdmin(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if err := needSuperadmin(p); err != nil {
		return err
	}
	var in orgAdminRequest
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	var userID, pw string
	err := s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM orgs WHERE id::text=$1)`, id).Scan(&ok); err != nil || !ok {
			return firstErr(err, errNotFound)
		}
		var err error
		if userID, pw, err = s.addOrgAdmin(r, tx, id, in); err != nil {
			return err
		}
		return sysAudit(r, tx, p, id, "org.admin_invite", map[string]string{"email": strings.ToLower(in.Email)})
	})
	if err != nil {
		return err
	}
	out := map[string]string{"id": userID}
	if pw != "" {
		out["password"] = pw
	}
	return writeJSON(w, http.StatusCreated, out)
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}
