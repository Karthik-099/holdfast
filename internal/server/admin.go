package server

import (
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// collect runs q in the principal's org and returns rows as T (never nil, so the UI always gets an array).
func collect[T any](s *Server, r *http.Request, p *Principal, q string, args ...any) ([]T, error) {
	out := []T{}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), q, args...)
		got, err := pgx.CollectRows(rows, pgx.RowToStructByName[T])
		if got != nil {
			out = got
		}
		return err
	})
	return out, err
}

// exec runs one mutation plus its audit entry; a 0-row result is a 404.
func (s *Server) exec(r *http.Request, p *Principal, action, object, q string, args ...any) error {
	return s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), q, args...)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNotFound
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, action, object, nil)
	})
}

// --- clusters ---

type Cluster struct {
	ID            string     `db:"id" json:"id"`
	Name          string     `db:"name" json:"name"`
	Enrolled      bool       `db:"enrolled" json:"enrolled"`
	RunnerVersion *string    `db:"runner_version" json:"runner_version"`
	EnrolledAt    *time.Time `db:"enrolled_at" json:"enrolled_at"`
	LastSeenAt    *time.Time `db:"last_seen_at" json:"last_seen_at"`
	Online        bool       `db:"online" json:"online"`
	CreatedAt     time.Time  `db:"created_at" json:"created_at"`
}

func (s *Server) listClusters(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[Cluster](s, r, p, `SELECT id, name, enrolled_at IS NOT NULL AS enrolled, runner_version, enrolled_at, last_seen_at,
		coalesce(last_seen_at > now() - $1::interval, false) AS online, created_at FROM clusters ORDER BY name`, s.Cfg.Runner.OnlineWindow.D().String())
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// createCluster registers a cluster and returns its one-time enrollment token. Only the hash is stored.
func (s *Server) createCluster(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct{ Name string }
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 63 {
		return errf(http.StatusBadRequest, "name is required (max 63 chars)")
	}
	tok, th := NewToken("hfe_")
	var id string
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `INSERT INTO clusters (org_id, name, enroll_token_hash) VALUES ($1,$2,$3) RETURNING id`, p.OrgID, in.Name, th).Scan(&id)
		if err != nil && strings.Contains(err.Error(), "duplicate key") {
			return errf(http.StatusConflict, "a cluster named %q already exists", in.Name)
		}
		if err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "cluster.create", "cluster/"+id, map[string]string{"name": in.Name})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]string{"id": id, "enroll_token": tok})
}

func (s *Server) deleteCluster(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	var inUse bool
	if err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM runs WHERE cluster_id::text=$1)`, id).Scan(&inUse)
	}); err != nil {
		return err
	}
	if inUse {
		// runs are evidence; deleting their cluster would orphan them. Revoke the runner instead.
		if err := s.exec(r, p, "cluster.revoke", "cluster/"+id, `UPDATE clusters SET runner_token_hash=NULL, enroll_token_hash=NULL, public_key=NULL WHERE id::text=$1`, id); err != nil {
			return err
		}
		return writeJSON(w, http.StatusOK, map[string]string{"status": "revoked (cluster has runs, kept for evidence)"})
	}
	if err := s.exec(r, p, "cluster.delete", "cluster/"+id, `DELETE FROM clusters WHERE id::text=$1`, id); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// --- schedules ---

type Schedule struct {
	ID           string    `db:"id" json:"id"`
	ClusterID    string    `db:"cluster_id" json:"cluster_id"`
	ClusterName  string    `db:"cluster_name" json:"cluster_name"`
	Name         string    `db:"name" json:"name"`
	ScenarioIDs  []string  `db:"scenario_ids" json:"scenario_ids"`
	Target       string    `db:"target" json:"target"`
	EgressAllow  []string  `db:"egress_allow" json:"egress_allow"`
	IntervalSecs int       `db:"interval_secs" json:"interval_secs"`
	NextRunAt    time.Time `db:"next_run_at" json:"next_run_at"`
	ApprovedBy   string    `db:"approved_by" json:"approved_by"`
	Enabled      bool      `db:"enabled" json:"enabled"`
	CreatedAt    time.Time `db:"created_at" json:"created_at"`
	AgentID      *string   `db:"agent_id" json:"agent_id"`
}

func (s *Server) listSchedules(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[Schedule](s, r, p, `SELECT s.id, s.cluster_id, c.name AS cluster_name, s.name, s.scenario_ids, s.target, s.egress_allow,
		s.interval_secs, s.next_run_at, s.approved_by, s.enabled, s.created_at, s.agent_id::text AS agent_id FROM schedules s JOIN clusters c ON c.id = s.cluster_id ORDER BY s.name`)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// createSchedule is itself the pre-approval (PID §8), which is why it needs the approver role.
func (s *Server) createSchedule(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Name         string   `json:"name"`
		ClusterID    string   `json:"cluster_id"`
		ScenarioIDs  []string `json:"scenario_ids"`
		Target       string   `json:"target"`
		EgressAllow  []string `json:"egress_allow"`
		IntervalSecs int      `json:"interval_secs"`
		AgentID      string   `json:"agent_id,omitempty"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.Name == "" || (in.AgentID == "" && (in.ClusterID == "" || in.Target == "")) || len(in.ScenarioIDs) == 0 {
		return errf(http.StatusBadRequest, "name, scenario_ids and either agent_id or cluster_id and target are required")
	}
	if minSecs := int(s.Cfg.Workers.MinScheduleInterval.D().Seconds()); in.IntervalSecs < minSecs {
		return errf(http.StatusBadRequest, "interval_secs must be at least %d", minSecs)
	}
	if in.EgressAllow == nil {
		in.EgressAllow = []string{}
	}
	var id string
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		req := createRunsReq{ClusterID: in.ClusterID, Target: in.Target, EgressAllow: in.EgressAllow, AgentID: in.AgentID}
		if err := resolveAgent(r.Context(), tx, &req); err != nil {
			return err
		}
		in.ClusterID, in.Target, in.EgressAllow = req.ClusterID, req.Target, req.EgressAllow
		var agentID *string
		if in.AgentID != "" {
			agentID = &in.AgentID
		}
		for _, sid := range in.ScenarioIDs {
			var ok bool
			if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM scenarios WHERE id=$1 AND current)`, sid).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return errf(http.StatusBadRequest, "unknown scenario %s", sid)
			}
		}
		err := tx.QueryRow(r.Context(), `INSERT INTO schedules (org_id, cluster_id, name, scenario_ids, target, egress_allow, interval_secs, next_run_at, approved_by, agent_id)
			SELECT $1, id, $3, $4, $5, $6, $7, now(), $8, $9 FROM clusters WHERE id::text=$2 RETURNING id`,
			p.OrgID, in.ClusterID, in.Name, in.ScenarioIDs, in.Target, in.EgressAllow, in.IntervalSecs, p.Email, agentID).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusBadRequest, "unknown cluster")
		}
		if err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "schedule.create", "schedule/"+id, in)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func (s *Server) updateSchedule(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct{ Enabled bool }
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	// re-enabling re-approves under the current user
	if err := s.exec(r, p, "schedule.update", "schedule/"+id, `UPDATE schedules SET enabled=$2, approved_by = CASE WHEN $2 THEN $3 ELSE approved_by END WHERE id::text=$1`, id, in.Enabled, p.Email); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) deleteSchedule(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	if err := s.exec(r, p, "schedule.delete", "schedule/"+id, `DELETE FROM schedules WHERE id::text=$1`, id); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// --- API tokens (for CI and automation) ---

type Token struct {
	ID         string     `db:"id" json:"id"`
	Name       string     `db:"name" json:"name"`
	ExpiresAt  time.Time  `db:"expires_at" json:"expires_at"`
	LastUsedAt *time.Time `db:"last_used_at" json:"last_used_at"`
	CreatedAt  time.Time  `db:"created_at" json:"created_at"`
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[Token](s, r, p, `SELECT id, name, expires_at, last_used_at, created_at FROM tokens WHERE user_id=$1 AND kind='api' ORDER BY created_at DESC`, p.UserID)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Name string `json:"name"`
		Days int    `json:"days"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.Name = strings.TrimSpace(in.Name); in.Name == "" || len(in.Name) > 100 || in.Days < 1 || in.Days > 365 {
		return errf(http.StatusBadRequest, "name (up to 100 characters) and days (1-365) are required")
	}
	tok, th := NewToken("hft_")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `INSERT INTO tokens (org_id, user_id, kind, name, token_hash, expires_at) VALUES ($1,$2,'api',$3,$4,$5)`,
			p.OrgID, p.UserID, in.Name, th, time.Now().AddDate(0, 0, in.Days)); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "token.create", "token/"+in.Name, nil)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]string{"token": tok})
}

func (s *Server) deleteToken(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	if err := s.exec(r, p, "token.delete", "token/"+id, `DELETE FROM tokens WHERE id::text=$1 AND user_id=$2 AND kind='api'`, id, p.UserID); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// --- users ---

type User struct {
	ID        string    `db:"id" json:"id"`
	Email     string    `db:"email" json:"email"`
	Name      string    `db:"name" json:"name"`
	Role      string    `db:"role" json:"role"`
	Disabled  bool      `db:"disabled" json:"disabled"`
	CreatedAt time.Time `db:"created_at" json:"created_at"`
}

func (s *Server) listUsers(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[User](s, r, p, `SELECT id, email, name, role, disabled, created_at FROM users ORDER BY email`)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) createUser(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Email, Name, Password string
		Role                  Role
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	in.Email = strings.TrimSpace(in.Email)
	if !strings.Contains(in.Email, "@") || len(in.Email) > 254 || in.Name == "" || len(in.Name) > 200 || !in.Role.Valid() {
		return errf(http.StatusBadRequest, "email, name (up to 200 characters) and a valid role are required")
	}
	hash, err := HashPassword(in.Password, s.Cfg.Auth.PasswordMinLength)
	if err != nil {
		return err
	}
	var id string
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		err := tx.QueryRow(r.Context(), `INSERT INTO users (org_id, email, name, password_hash, role) VALUES ($1,$2,$3,$4,$5) RETURNING id`,
			p.OrgID, in.Email, in.Name, hash, in.Role).Scan(&id)
		if err != nil && strings.Contains(err.Error(), "duplicate key") {
			return errf(http.StatusConflict, "email already in use")
		}
		if err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "user.create", "user/"+id, map[string]any{"email": in.Email, "role": in.Role})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func (s *Server) updateUser(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Role     *Role `json:"role"`
		Disabled *bool `json:"disabled"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	if id == p.UserID {
		return errf(http.StatusBadRequest, "you cannot change your own role or disable yourself")
	}
	if in.Role != nil && !in.Role.Valid() {
		return errf(http.StatusBadRequest, "invalid role")
	}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `UPDATE users SET role=coalesce($2, role), disabled=coalesce($3, disabled) WHERE id::text=$1`, id, in.Role, in.Disabled)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNotFound
		}
		if in.Disabled != nil && *in.Disabled { // cut off live sessions immediately
			if _, err := tx.Exec(r.Context(), `DELETE FROM tokens WHERE user_id::text=$1`, id); err != nil {
				return err
			}
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "user.update", "user/"+id, in)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// --- notifiers ---

type Notifier struct {
	ID           string    `db:"id" json:"id"`
	Kind         string    `db:"kind" json:"kind"`
	Name         string    `db:"name" json:"name"`
	URL          string    `db:"url" json:"url"`
	OnlyBreaches bool      `db:"only_breaches" json:"only_breaches"`
	Format       string    `db:"format" json:"format"`
	Posture      bool      `db:"posture_alerts" json:"posture_alerts"`
	Enabled      bool      `db:"enabled" json:"enabled"`
	CreatedAt    time.Time `db:"created_at" json:"created_at"`
}

func (s *Server) listNotifiers(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[Notifier](s, r, p, `SELECT id, kind, name, url, only_breaches, format, posture_alerts, enabled, created_at FROM notifiers ORDER BY name`)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) createNotifier(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Name         string `json:"name"`
		URL          string `json:"url"`
		OnlyBreaches bool   `json:"only_breaches"`
		Format       string `json:"format"`
		Posture      *bool  `json:"posture_alerts"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.Format == "" {
		in.Format = "generic"
	}
	if !slices.Contains([]string{"generic", "slack", "teams"}, in.Format) {
		return errf(http.StatusBadRequest, "format must be generic, slack or teams")
	}
	posture := in.Posture == nil || *in.Posture
	u, err := url.Parse(in.URL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && (!s.Cfg.Workers.AllowPrivateWebhooks || u.Scheme != "http")) {
		return errf(http.StatusBadRequest, "url must be an absolute https URL")
	}
	if in.Name == "" {
		return errf(http.StatusBadRequest, "name is required")
	}
	var id string
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(r.Context(), `INSERT INTO notifiers (org_id, kind, name, url, only_breaches, format, posture_alerts) VALUES ($1,'webhook',$2,$3,$4,$5,$6) RETURNING id`,
			p.OrgID, in.Name, in.URL, in.OnlyBreaches, in.Format, posture).Scan(&id); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "notifier.create", "notifier/"+id, map[string]string{"name": in.Name, "host": u.Host})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func (s *Server) deleteNotifier(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	if err := s.exec(r, p, "notifier.delete", "notifier/"+id, `DELETE FROM notifiers WHERE id::text=$1`, id); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// --- org + audit ---

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

func (s *Server) getOrg(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var out struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		FourEyes bool   `json:"four_eyes"`
		Trust    bool   `json:"trust_enabled"`
		Slug     string `json:"trust_slug"`
	}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT id, name, four_eyes, trust_enabled, coalesce(trust_slug,'') FROM orgs WHERE id=$1`, p.OrgID).
			Scan(&out.ID, &out.Name, &out.FourEyes, &out.Trust, &out.Slug)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) updateOrg(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		FourEyes *bool   `json:"four_eyes"`
		Trust    *bool   `json:"trust_enabled"`
		Slug     *string `json:"trust_slug"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.Slug != nil && *in.Slug != "" && !slugRe.MatchString(*in.Slug) {
		return errf(http.StatusBadRequest, "trust_slug: 2-63 lowercase letters, digits or dashes")
	}
	// nil fields keep their value; an empty slug clears it
	err := s.exec(r, p, "org.update", "org", `UPDATE orgs SET four_eyes=coalesce($2, four_eyes), trust_enabled=coalesce($3, trust_enabled),
		trust_slug=CASE WHEN $4::text IS NULL THEN trust_slug ELSE nullif($4,'') END WHERE id=$1`, p.OrgID, in.FourEyes, in.Trust, in.Slug)
	if err != nil && strings.Contains(err.Error(), "duplicate key") {
		return errf(http.StatusConflict, "that trust page address is taken")
	}
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

type AuditEntry struct {
	ID     int64           `db:"id" json:"id"`
	At     time.Time       `db:"at" json:"at"`
	Actor  string          `db:"actor" json:"actor"`
	Action string          `db:"action" json:"action"`
	Object string          `db:"object" json:"object"`
	Detail json.RawMessage `db:"detail" json:"detail"`
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request, p *Principal) error {
	// ?before=<id> pages back through older entries, 500 at a time
	before, err := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64)
	if err != nil || before <= 0 {
		before = math.MaxInt64
	}
	out, err := collect[AuditEntry](s, r, p, `SELECT id, at, actor, action, object, detail FROM audit_log WHERE id < $1 ORDER BY id DESC LIMIT 500`, before)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}
