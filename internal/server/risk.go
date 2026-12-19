package server

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/blast"
	"github.com/Karthik-099/holdfast/pkg/risk"
)

type RiskPoint struct {
	Day   string `json:"day"`
	Score int    `json:"score"`
}

type AgentRisk struct {
	AgentID        string        `json:"agent_id"`
	Agent          string        `json:"agent"`
	Environment    string        `json:"environment"`
	Score          int           `json:"score"`
	Level          string        `json:"level"`
	Breakdown      []risk.Factor `json:"breakdown,omitempty"`
	InternetFacing bool          `json:"internet_facing"`
	DataTags       []string      `json:"data_tags"`
	Trend          []RiskPoint   `json:"trend"`
}

// agentRisk computes one agent's score now and stores it as today's snapshot. Every query filters by agent id, so
// it is correct in a tenant transaction and in a system one.
func agentRisk(ctx context.Context, tx pgx.Tx, agentID string) (*AgentRisk, error) {
	out := &AgentRisk{AgentID: agentID, DataTags: []string{}, Trend: []RiskPoint{}}
	var org string
	err := tx.QueryRow(ctx, `SELECT a.org_id::text, a.name, a.environment, coalesce(p.internet_facing, false), coalesce(p.data_tags, '{}')
		FROM agents a LEFT JOIN agent_risk_profiles p ON p.agent_id = a.id WHERE a.id::text=$1`, agentID).
		Scan(&org, &out.Agent, &out.Environment, &out.InternetFacing, &out.DataTags)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, err
	}
	in := risk.Inputs{Findings: map[string]int{}, Vulns: map[string]int{}, InternetFacing: out.InternetFacing,
		Production: out.Environment == "production", DataTags: out.DataTags, BlastWorst: "unknown"}
	count := func(q string, into map[string]int) error {
		rows, _ := tx.Query(ctx, q, agentID)
		defer rows.Close()
		for rows.Next() {
			var k string
			var n int
			if err := rows.Scan(&k, &n); err != nil {
				return err
			}
			into[k] += n
		}
		return rows.Err()
	}
	if err := count(`SELECT severity, count(*) FROM findings WHERE agent_id::text=$1 AND status='open' GROUP BY severity`, in.Findings); err != nil {
		return nil, err
	}
	if err := count(`SELECT CASE WHEN urgent THEN 'urgent' ELSE lower(severity) END, count(*) FROM vuln_matches
		WHERE agent_id::text=$1 AND status NOT IN ('mitigated','not_affected','accepted') GROUP BY 1`, in.Vulns); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM findings WHERE agent_id::text=$1 AND status='open' AND due_at < now()),
		(SELECT count(*) FROM canary_sightings WHERE org_id::text=$2 AND source = 'trace:' || $3 AND at > now() - interval '30 days')`,
		agentID, org, out.Agent).Scan(&in.Overdue, &in.Sightings); err != nil {
		return nil, err
	}
	// the agent's identity, as discovery saw it (the same match the run blast radius uses)
	var attrs map[string]any
	err = tx.QueryRow(ctx, `SELECT t.attributes FROM targets t JOIN agents a ON a.id::text = $1 AND t.org_id = a.org_id
		WHERE t.name = a.name OR t.ref = (a.config->>'sandbox.workload')
		ORDER BY (t.attributes ? 'permissions') DESC, t.last_seen DESC LIMIT 1`, agentID).Scan(&attrs)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if attrs != nil {
		worst := len(sevOrder)
		for _, g := range blast.Attr(attrs) {
			if i := slices.Index(sevOrder, g.Risk); i >= 0 && i < worst {
				worst = i
			}
		}
		if worst < len(sevOrder) {
			in.BlastWorst = sevOrder[worst]
		}
	}
	res := risk.Score(in)
	out.Score, out.Level, out.Breakdown = res.Score, res.Level, res.Breakdown
	if _, err := tx.Exec(ctx, `INSERT INTO risk_snapshots (agent_id, org_id, day, score, breakdown) VALUES ($1::uuid, $2::uuid, current_date, $3, $4)
		ON CONFLICT (agent_id, day) DO UPDATE SET score = EXCLUDED.score, breakdown = EXCLUDED.breakdown`, agentID, org, res.Score, res.Breakdown); err != nil {
		return nil, err
	}
	rows, _ := tx.Query(ctx, `SELECT to_char(day, 'YYYY-MM-DD'), score FROM risk_snapshots WHERE agent_id::text=$1 AND day > current_date - 30 ORDER BY day`, agentID)
	out.Trend, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (p RiskPoint, err error) {
		err = r.Scan(&p.Day, &p.Score)
		return p, err
	})
	return out, err
}

func (s *Server) getAgentRisk(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var out *AgentRisk
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		out, err = agentRisk(r.Context(), tx, r.PathValue("id"))
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// listRisk is every agent's current score and trend, riskiest first (dashboard).
func (s *Server) listRisk(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out := []AgentRisk{}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), `SELECT id::text FROM agents ORDER BY name LIMIT 1000`)
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, id := range ids {
			a, err := agentRisk(r.Context(), tx, id)
			if err != nil {
				return err
			}
			a.Breakdown = nil
			out = append(out, *a)
		}
		return nil
	})
	if err != nil {
		return err
	}
	slices.SortStableFunc(out, func(a, b AgentRisk) int { return b.Score - a.Score })
	return writeJSON(w, http.StatusOK, out)
}

var dataTagRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

func (s *Server) putRiskProfile(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		InternetFacing bool     `json:"internet_facing"`
		DataTags       []string `json:"data_tags"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if len(in.DataTags) > 20 {
		return errf(http.StatusBadRequest, "at most 20 data tags")
	}
	tags := []string{}
	for _, t := range in.DataTags {
		t = strings.ToLower(strings.TrimSpace(t))
		if !dataTagRe.MatchString(t) {
			return errf(http.StatusBadRequest, "data tag %q: lower-case letters, digits, - and _ only", truncate(t, 40))
		}
		if !slices.Contains(tags, t) {
			tags = append(tags, t)
		}
	}
	id := r.PathValue("id")
	var out *AgentRisk
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(r.Context(), `INSERT INTO agent_risk_profiles (agent_id, org_id, internet_facing, data_tags, updated_by)
			SELECT id, org_id, $2, $3, $4 FROM agents WHERE id::text=$1
			ON CONFLICT (agent_id) DO UPDATE SET internet_facing=EXCLUDED.internet_facing, data_tags=EXCLUDED.data_tags,
				updated_by=EXCLUDED.updated_by, updated_at=now()`, id, in.InternetFacing, tags, p.Email)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNotFound
		}
		if err := audit(r.Context(), tx, p.OrgID, p.Email, "agent.risk_profile", "agent/"+id, map[string]any{"internet_facing": in.InternetFacing, "data_tags": tags}); err != nil {
			return err
		}
		out, err = agentRisk(r.Context(), tx, id)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// SnapshotRisk stores today's score for every agent that has none yet (one replica at a time).
func (s *Server) SnapshotRisk(ctx context.Context) (int, error) {
	n := 0
	locked, off := s.featureSQLArgs()
	err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var got bool
		if err := tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(727019)`).Scan(&got); err != nil || !got {
			return err
		}
		rows, _ := tx.Query(ctx, `SELECT a.id::text FROM agents a WHERE NOT EXISTS
			(SELECT 1 FROM risk_snapshots r WHERE r.agent_id = a.id AND r.day = current_date) AND `+
			featureOnSQL("a.org_id", "'fix.risk'", 1), locked, off)
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		for _, id := range ids {
			if _, err := agentRisk(ctx, tx, id); err != nil {
				return err
			}
			n++
		}
		_, err = tx.Exec(ctx, `DELETE FROM risk_snapshots WHERE day < current_date - 400`)
		return err
	})
	return n, err
}

// riskAbove is the gate.max_risk check: the agent's current score when it exceeds max (0 disables the check).
func riskAbove(ctx context.Context, tx pgx.Tx, agentID string, max int) (int, bool, error) {
	if max <= 0 {
		return 0, false, nil
	}
	a, err := agentRisk(ctx, tx, agentID)
	if err != nil {
		return 0, false, err
	}
	return a.Score, a.Score > max, nil
}
