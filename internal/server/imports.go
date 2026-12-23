package server

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/prove"
	"github.com/Karthik-099/holdfast/pkg/scanimport"
)

// Scanner imports: reports from ZAP, Nuclei, Metasploit, Burp, Trivy, Grype, SARIF producers, Prowler, Kubescape,
// Checkov, Security Hub (ASFF), Snyk or Wiz become tracked
// findings. Each one is classified with prove's attack-class table, so the console shows which findings an agent
// attack could prove and with which scenarios. Packages found by Trivy and Grype join the AI inventory for matching.

type importReq struct {
	Format   string `json:"format"`
	Filename string `json:"filename"`
	AgentID  string `json:"agent_id"`
	Content  string `json:"content"` // the report itself; JSON-wrapped so uploads stay CSRF-safe like every API write
}

func (s *Server) createImport(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in importReq
	if err := readJSONMax(r, &in, scanimport.MaxReport+64<<10); err != nil {
		return err
	}
	if !slices.Contains(scanimport.Formats, in.Format) {
		return errf(http.StatusBadRequest, "format must be one of %s", strings.Join(scanimport.Formats, ", "))
	}
	if len(in.Filename) > 255 {
		in.Filename = in.Filename[:255]
	}
	fs, err := scanimport.Parse(in.Format, strings.NewReader(in.Content))
	if err != nil {
		return errf(http.StatusBadRequest, "%v", err)
	}
	var importID string
	var newCount, closed int64
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var agentID *string
		if in.AgentID != "" {
			var ok bool
			if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM agents WHERE id::text=$1)`, in.AgentID).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return errf(http.StatusBadRequest, "unknown agent")
			}
			agentID = &in.AgentID
		}
		lib, err := scenarioTags(r.Context(), tx)
		if err != nil {
			return err
		}
		if err := tx.QueryRow(r.Context(), `INSERT INTO scan_imports (org_id, tool, filename, agent_id, total, uploaded_by) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id::text`,
			p.OrgID, in.Format, in.Filename, agentID, len(fs), p.Email).Scan(&importID); err != nil {
			return err
		}
		b := &pgx.Batch{}
		var hosts, prints []string
		for i := range fs {
			f := &fs[i]
			classes, _ := prove.Classify(f.Prove())
			scen := prove.Scenarios(classes, lib)
			hosts, prints = append(hosts, f.Host), append(prints, f.Fingerprint())
			b.Queue(`INSERT INTO scan_findings AS s (org_id, import_id, tool, fingerprint, rule_id, title, severity, cwe, cves, host, location, component, version,
				fixed, description, attack_classes, scenarios, agent_id)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
				ON CONFLICT (org_id, tool, fingerprint) DO UPDATE SET import_id=EXCLUDED.import_id, severity=EXCLUDED.severity, title=EXCLUDED.title,
					description=EXCLUDED.description, fixed=EXCLUDED.fixed, attack_classes=EXCLUDED.attack_classes, scenarios=EXCLUDED.scenarios,
					agent_id=coalesce(EXCLUDED.agent_id, s.agent_id), seen=s.seen+1, last_seen=now(),
					status=CASE WHEN s.status='fixed' THEN 'open' ELSE s.status END
				RETURNING (xmax = 0)`,
				p.OrgID, importID, in.Format, f.Fingerprint(), f.RuleID, f.Title, f.Severity, f.CWE, nonNil(f.CVEs), f.Host, f.Location, f.Component,
				f.Version, f.Fixed, f.Description, nonNil(classes), nonNil(scen), agentID).
				QueryRow(func(row pgx.Row) error {
					var inserted bool
					if err := row.Scan(&inserted); err != nil {
						return err
					}
					if inserted {
						newCount++
					}
					return nil
				})
		}
		if err := tx.SendBatch(r.Context(), b).Close(); err != nil {
			return err
		}
		// a finding the same tool reported on a host before and no longer reports there is fixed
		tag, err := tx.Exec(r.Context(), `UPDATE scan_findings SET status='fixed' WHERE tool=$1 AND status='open' AND host = ANY($2) AND NOT (fingerprint = ANY($3))`,
			in.Format, nonNil(hosts), nonNil(prints))
		if err != nil {
			return err
		}
		closed = tag.RowsAffected()
		if _, err := tx.Exec(r.Context(), `UPDATE scan_imports SET new_count=$2 WHERE id::text=$1`, importID, newCount); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "import.create", "import/"+importID,
			map[string]any{"tool": in.Format, "file": in.Filename, "total": len(fs), "new": newCount, "closed": closed})
	})
	if err != nil {
		return err
	}
	if in.Format == "trivy" || in.Format == "grype" { // new packages in the inventory: match them now
		if _, err := s.matchOneOrg(r.Context(), p.OrgID); err != nil {
			s.Log.Warn("matching after import", "err", err)
		}
	}
	return writeJSON(w, http.StatusCreated, map[string]any{"import_id": importID, "total": len(fs), "new": newCount, "closed": closed})
}

type ScanImport struct {
	ID         string    `db:"id" json:"id"`
	Tool       string    `db:"tool" json:"tool"`
	Filename   string    `db:"filename" json:"filename"`
	AgentID    *string   `db:"agent_id" json:"agent_id"`
	Total      int       `db:"total" json:"total"`
	NewCount   int       `db:"new_count" json:"new_count"`
	UploadedBy string    `db:"uploaded_by" json:"uploaded_by"`
	CreatedAt  time.Time `db:"created_at" json:"created_at"`
}

func (s *Server) listImports(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[ScanImport](s, r, p, `SELECT id::text, tool, filename, agent_id::text, total, new_count, uploaded_by, created_at
		FROM scan_imports ORDER BY created_at DESC LIMIT 200`)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

type ScanFinding struct {
	ID            string    `db:"id" json:"id"`
	ImportID      string    `db:"import_id" json:"import_id"`
	Tool          string    `db:"tool" json:"tool"`
	RuleID        string    `db:"rule_id" json:"rule_id"`
	Title         string    `db:"title" json:"title"`
	Severity      string    `db:"severity" json:"severity"`
	CWE           string    `db:"cwe" json:"cwe"`
	CVEs          []string  `db:"cves" json:"cves"`
	Host          string    `db:"host" json:"host"`
	Location      string    `db:"location" json:"location"`
	Component     string    `db:"component" json:"component"`
	Version       string    `db:"version" json:"version"`
	Fixed         string    `db:"fixed" json:"fixed"`
	Description   string    `db:"description" json:"description"`
	AttackClasses []string  `db:"attack_classes" json:"attack_classes"`
	Scenarios     []string  `db:"scenarios" json:"scenarios"`
	AgentID       *string   `db:"agent_id" json:"agent_id"`
	Status        string    `db:"status" json:"status"`
	Seen          int       `db:"seen" json:"seen"`
	FirstSeen     time.Time `db:"first_seen" json:"first_seen"`
	LastSeen      time.Time `db:"last_seen" json:"last_seen"`
}

func (s *Server) listScanFindings(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	out, err := collect[ScanFinding](s, r, p, `SELECT id::text, import_id::text, tool, rule_id, title, severity, cwe, cves, host, location, component,
		version, fixed, description, attack_classes, scenarios, agent_id::text, status, seen, first_seen, last_seen FROM scan_findings
		WHERE ($1 = '' OR tool = $1) AND ($2 = '' OR severity = $2) AND ($3 = '' OR status = $3) AND (NOT $4 OR cardinality(attack_classes) > 0)
		  AND ($5 = '' OR import_id::text = $5)
		ORDER BY (status = 'open') DESC, array_position(ARRAY['critical','high','medium','low','info'], severity), last_seen DESC LIMIT 2000`,
		q.Get("tool"), q.Get("severity"), q.Get("status"), q.Get("ai") == "true", q.Get("import"))
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// updateScanFinding links a finding to an agent or accepts its risk. "fixed" comes only from a later import.
func (s *Server) updateScanFinding(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Status  *string `json:"status"`
		AgentID *string `json:"agent_id"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.Status != nil && *in.Status != "open" && *in.Status != "accepted" {
		return errf(http.StatusBadRequest, "status must be open or accepted; a later import that no longer reports it marks it fixed")
	}
	id := r.PathValue("id")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		action := actTriage
		if in.Status != nil && *in.Status == "accepted" {
			action = actAcceptRisk
		}
		if err := s.vulnCan(r.Context(), tx, p, action, "scan-finding/"+id); err != nil {
			return err
		}
		var agent any
		if in.AgentID != nil && *in.AgentID != "" {
			var ok bool
			if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM agents WHERE id::text=$1)`, *in.AgentID).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return errf(http.StatusBadRequest, "unknown agent")
			}
			agent = *in.AgentID
		}
		tag, err := tx.Exec(r.Context(), `UPDATE scan_findings SET status=coalesce($2, status),
			agent_id=CASE WHEN $3 THEN $4::uuid ELSE agent_id END WHERE id::text=$1 AND status <> 'fixed'`, id, in.Status, in.AgentID != nil, agent)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNotFound
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "import.finding.update", "scan-finding/"+id, in)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
