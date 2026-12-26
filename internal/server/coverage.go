package server

import (
	"strings"

	"encoding/json"
	"fmt"
	"github.com/Karthik-099/holdfast/internal/db"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/compliance"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// coverageMaxRuns caps the latest-run rows read for one report (one row per scenario and target).
const coverageMaxRuns = 20000

type coverageSummary struct {
	Param     string             `json:"param"`
	Framework string             `json:"framework"`
	Name      string             `json:"name"`
	Summary   compliance.Summary `json:"summary"`
}

// coverageReport is GET /api/v1/reports/coverage?framework=&format=json|html|dsse: every control of the framework,
// the scenarios that test it, their latest verdicts and evidence links. Without framework: one summary per framework.
func (s *Server) coverageReport(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	param, format := q.Get("framework"), q.Get("format")
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "html" && format != "dsse" {
		return errf(http.StatusBadRequest, "format must be json, html or dsse")
	}
	code, ok := compliance.Params[param]
	if param != "" && !ok {
		return errf(http.StatusBadRequest, "unknown framework %q", param)
	}
	fws, err := compliance.LoadDir(s.Cfg.Content.ComplianceDir)
	if err != nil {
		return err
	}
	var scns []*scenario.Scenario
	var runs []compliance.Run
	var org string
	ctx := r.Context()
	err = s.DB.InOrg(ctx, p.OrgID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT name FROM orgs WHERE id=$1`, p.OrgID).Scan(&org); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT spec FROM scenarios WHERE current AND `+scenarioVisible+` ORDER BY id`)
		if err != nil {
			return err
		}
		specs, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
		if err != nil {
			return err
		}
		for _, b := range specs {
			var sc scenario.Scenario
			if json.Unmarshal(b, &sc) == nil {
				scns = append(scns, &sc)
			}
		}
		rows, err = tx.Query(ctx, `SELECT DISTINCT ON (r.scenario_id, r.target) r.id, r.scenario_id, r.target, coalesce(r.verdict, 'INCONCLUSIVE'),
			coalesce(r.evidence_strength, ''), r.finished_at, EXISTS (SELECT 1 FROM attestations a WHERE a.run_id=r.id)
			FROM runs r WHERE r.status IN ('completed','failed') AND r.finished_at IS NOT NULL
			ORDER BY r.scenario_id, r.target, r.finished_at DESC LIMIT $1`, coverageMaxRuns+1)
		if err != nil {
			return err
		}
		for rows.Next() {
			var x compliance.Run
			var attested bool
			if err := rows.Scan(&x.ID, &x.Scenario, &x.Target, &x.Verdict, &x.Strength, &x.Finished, &attested); err != nil {
				rows.Close()
				return err
			}
			if attested {
				x.Evidence = "/api/v1/runs/" + x.ID + "/attestation"
			}
			runs = append(runs, x)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(runs) > coverageMaxRuns { // a dropped latest BREACHED run would turn a control HELD: refuse instead
			return errf(http.StatusUnprocessableEntity, "more than %d scenario and target pairs; a partial coverage report would hide results", coverageMaxRuns)
		}
		if format == "json" { // the console reads this on every visit; downloads are what an auditor takes away
			return nil
		}
		return audit(ctx, tx, p.OrgID, p.Email, "report.coverage", param, map[string]any{"format": format})
	})
	if err != nil {
		return err
	}
	now := time.Now()
	if param == "" {
		out := []coverageSummary{}
		for _, f := range fws {
			if pr := compliance.Param(f.Framework); pr != "" {
				c := compliance.Build(f, scns, runs, now)
				out = append(out, coverageSummary{pr, f.Framework, f.Name, c.Summary})
			}
		}
		return writeJSON(w, http.StatusOK, out)
	}
	var fw *compliance.Framework
	for i := range fws {
		if fws[i].Framework == code {
			fw = &fws[i]
		}
	}
	if fw == nil {
		return errf(http.StatusNotFound, "framework %s is not loaded", param)
	}
	c := compliance.Build(*fw, scns, runs, now)
	c.Org = org
	if sc := db.TeamScopeOf(r.Context()); sc.Mode != "" {
		// row-level security hid other teams' runs, so a signed report must not read as the whole org's
		c.Org += " (only teams " + strings.Join(sc.Teams, ", ") + ")"
	}
	switch format {
	case "html":
		h := w.Header()
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		w.WriteHeader(http.StatusOK)
		_, err = w.Write(compliance.HTML(&c))
		return err
	case "dsse":
		env, err := compliance.Sign(&c, s.evidenceKey)
		if err != nil {
			return err
		}
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="holdfast-coverage-%s-%s.dsse.json"`, param, now.UTC().Format("20060102")))
		return writeJSON(w, http.StatusOK, env)
	}
	return writeJSON(w, http.StatusOK, c)
}
