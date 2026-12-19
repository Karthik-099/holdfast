package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/intel"
	"github.com/Karthik-099/holdfast/pkg/scenario"
	"github.com/Karthik-099/holdfast/pkg/vulnplan"
)

// Vulnerability work: live feed records (intel_items) matched to each org's AI inventory become test requests
// (vuln_matches) with an assignee, a due date, drafted mitigations and a test plan. Who may triage, approve the
// drafted policies, request tests and accept risk is a per-org mapping of actions to roles.

const (
	actTriage        = "vuln.triage"
	actApprovePolicy = "vuln.approve_policy"
	actRunTest       = "vuln.run_test"
	actAcceptRisk    = "vuln.accept_risk"
)

// defaultVulnRoles are used for actions an org has not mapped. Admin may always act, so a mapping cannot lock an
// org out; read-only roles (viewer, auditor) can never be granted a vulnerability action.
var defaultVulnRoles = map[string][]Role{
	actTriage:        {Operator, Approver, Admin},
	actApprovePolicy: {Approver, Admin},
	actRunTest:       {Operator, Approver, Admin},
	actAcceptRisk:    {Approver, Admin},
}

type VulnSettings struct {
	Roles       map[string][]Role `json:"roles"`
	DefaultTeam string            `json:"default_team"` // test requests for assets without an owner go here
}

func loadVulnSettings(ctx context.Context, tx pgx.Tx, orgID string) (VulnSettings, error) {
	var st VulnSettings
	if err := tx.QueryRow(ctx, `SELECT vuln_settings FROM orgs WHERE id=$1`, orgID).Scan(&st); err != nil {
		return st, err
	}
	if st.Roles == nil {
		st.Roles = map[string][]Role{}
	}
	for a, rs := range defaultVulnRoles {
		if _, ok := st.Roles[a]; !ok {
			st.Roles[a] = rs
		}
	}
	return st, nil
}

// vulnCan enforces an action's role mapping. A denial is audited in its own transaction, so it is recorded even
// though the request fails.
func (s *Server) vulnCan(ctx context.Context, tx pgx.Tx, p *Principal, action, object string) error {
	st, err := loadVulnSettings(ctx, tx, p.OrgID)
	if err != nil {
		return err
	}
	if p.Role == Admin || slices.Contains(st.Roles[action], p.Role) {
		return nil
	}
	_ = s.DB.InOrg(context.WithoutCancel(ctx), p.OrgID, func(tx pgx.Tx) error {
		return audit(ctx, tx, p.OrgID, p.Email, "vuln.denied", object, map[string]any{"action": action, "role": p.Role})
	})
	return errf(http.StatusForbidden, "%s is not allowed for role %s in this organisation", action, p.Role)
}

func (s *Server) getVulnSettings(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var st VulnSettings
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) {
		st, err = loadVulnSettings(r.Context(), tx, p.OrgID)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, st)
}

func (s *Server) putVulnSettings(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in VulnSettings
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if len(in.DefaultTeam) > 200 {
		return errf(http.StatusBadRequest, "default_team is too long")
	}
	for a, rs := range in.Roles {
		if _, ok := defaultVulnRoles[a]; !ok {
			return errf(http.StatusBadRequest, "unknown action %q", a)
		}
		for _, role := range rs {
			if !role.Valid() || !role.AtLeast(Operator) {
				return errf(http.StatusBadRequest, "%s: role %q cannot be granted a vulnerability action", a, role)
			}
		}
	}
	b, _ := json.Marshal(in)
	if err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE orgs SET vuln_settings=$2 WHERE id=$1`, p.OrgID, b); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "vuln.settings", "org", in)
	}); err != nil {
		return err
	}
	return s.getVulnSettings(w, r, p)
}

// --- matching ---

// orgComponents lists the org's AI inventory as matchable components: discovered MCP servers, model servers and
// workload images, packages a discovery recorded, and packages scanners (Trivy, Grype) found in images.
func orgComponents(ctx context.Context, tx pgx.Tx) ([]intel.Component, error) {
	rows, _ := tx.Query(ctx, `SELECT id::text, kind, name, attributes FROM targets`)
	type target struct {
		ID, Kind, Name string
		Attr           map[string]any
	}
	ts, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (target, error) {
		var t target
		return t, r.Scan(&t.ID, &t.Kind, &t.Name, &t.Attr)
	})
	if err != nil {
		return nil, err
	}
	var out []intel.Component
	str := func(m map[string]any, k string) string { v, _ := m[k].(string); return v }
	for _, t := range ts {
		product := str(t.Attr, "product")
		if t.Kind == "mcp-server" {
			n := str(t.Attr, "server_name")
			if n == "" {
				n = t.Name
			}
			out = append(out, intel.Component{AssetKind: "mcp-server", AssetRef: t.ID, AssetName: t.Name, Name: n, Version: str(t.Attr, "server_version")})
		}
		images := []string{}
		if v := str(t.Attr, "image"); v != "" {
			images = append(images, v)
		}
		if vs, ok := t.Attr["images"].([]any); ok {
			for _, v := range vs {
				if s, ok := v.(string); ok {
					images = append(images, s)
				}
			}
		}
		for _, img := range images {
			repo, tag := intel.ImageVersion(img)
			out = append(out, intel.Component{AssetKind: "image", AssetRef: img, AssetName: t.Name, Ecosystem: "image", Name: repo, Version: tag, Product: product})
		}
		if product != "" && len(images) == 0 {
			out = append(out, intel.Component{AssetKind: "model", AssetRef: t.ID, AssetName: t.Name, Name: t.Name, Product: product, Version: str(t.Attr, "version")})
		}
		if ps, ok := t.Attr["packages"].([]any); ok {
			for _, p := range ps {
				m, _ := p.(map[string]any)
				if eco, name := str(m, "ecosystem"), str(m, "name"); eco != "" && name != "" {
					out = append(out, intel.Component{AssetKind: "package", AssetRef: t.ID + "|" + eco + "|" + name, AssetName: t.Name, Ecosystem: eco, Name: name, Version: str(m, "version")})
				}
			}
		}
	}
	rows, _ = tx.Query(ctx, `SELECT DISTINCT ON (host, component) host, component, version, location, coalesce(agent_id::text, '')
		FROM scan_findings WHERE tool IN ('trivy','grype') AND component <> '' AND status = 'open' ORDER BY host, component, last_seen DESC`)
	pkgs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (intel.Component, error) {
		var c intel.Component
		var loc string
		if err := r.Scan(&c.AssetName, &c.Name, &c.Version, &loc, &c.AgentID); err != nil {
			return c, err
		}
		c.AssetKind, c.AssetRef, c.Ecosystem = "package", c.AssetName+"|"+c.Name, scannerEcosystem(loc)
		return c, nil
	})
	return append(out, pkgs...), err
}

// scannerEcosystem maps Trivy result types and Grype artifact types to OSV ecosystem names ("" when unknown,
// which matches the package name in any ecosystem).
func scannerEcosystem(t string) string {
	t = strings.ToLower(t)
	switch {
	case strings.Contains(t, "python"), strings.Contains(t, "pip"), strings.Contains(t, "poetry"):
		return "PyPI"
	case strings.Contains(t, "node"), strings.Contains(t, "npm"), strings.Contains(t, "yarn"), strings.Contains(t, "pnpm"):
		return "npm"
	case strings.Contains(t, "go"):
		return "Go"
	}
	return ""
}

// aiBOMPackages are the package components across every org, queried in OSV and GHSA alongside the watchlist.
func (s *Server) aiBOMPackages(ctx context.Context) []intel.Package {
	var out []intel.Package
	seen := map[string]bool{}
	_ = s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		comps, err := orgComponents(ctx, tx)
		for _, c := range comps {
			eco, name := c.Ecosystem, c.Name
			if eco == "image" || eco == "" {
				_, eco, name = intel.ProductOf(c.Name + " " + c.Product)
			}
			if k := eco + "|" + strings.ToLower(name); eco != "" && name != "" && !seen[k] && len(out) < 1000 {
				seen[k] = true
				out = append(out, intel.Package{Ecosystem: eco, Name: name})
			}
		}
		return err
	})
	return out
}

// MatchVulns matches every feed record against every org's inventory and opens a test request for each new
// (vulnerability, asset) pair. Safe to run on any replica and repeatedly: existing pairs are left alone.
func (s *Server) MatchVulns(ctx context.Context) (int, error) {
	items, err := s.matchItems(ctx)
	if err != nil {
		return 0, err
	}
	var orgs []string
	locked, off := s.featureSQLArgs()
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `SELECT id::text FROM orgs WHERE `+featureOnSQL("orgs.id", "'intel.vulns'", 1), locked, off)
		var err error
		orgs, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}); err != nil {
		return 0, err
	}
	total := 0
	for _, org := range orgs {
		n, err := s.matchOrg(ctx, org, items)
		if err != nil {
			return total, fmt.Errorf("org %s: %w", org, err)
		}
		total += n
	}
	return total, nil
}

// matchOneOrg matches the feed against one org's inventory, e.g. right after a scanner import added packages.
func (s *Server) matchOneOrg(ctx context.Context, orgID string) (int, error) {
	if on, err := s.featureOn(ctx, orgID, "intel.vulns"); err != nil || !on {
		return 0, err
	}
	items, err := s.matchItems(ctx)
	if err != nil {
		return 0, err
	}
	return s.matchOrg(ctx, orgID, items)
}

// matchItems loads the feed records that can match: those with package data or an AI-agent theme.
func (s *Server) matchItems(ctx context.Context) ([]intel.Item, error) {
	var items []intel.Item
	err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `SELECT id, title, summary, severity, coalesce(cvss::float8, 0), kev, kev_due::timestamptz, packages, tags
			FROM intel_items WHERE jsonb_array_length(packages) > 0 OR cardinality(tags) > 0`)
		var err error
		items, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (intel.Item, error) {
			var it intel.Item
			var cvss float64
			var pk []byte
			var sev string
			if err := r.Scan(&it.ID, &it.Title, &it.Summary, &sev, &cvss, &it.KEV, &it.KEVDue, &pk, &it.Tags); err != nil {
				return it, err
			}
			it.Severity = intel.Severity(sev)
			if cvss > 0 {
				it.CVSS = &cvss
			}
			return it, json.Unmarshal(pk, &it.Packages)
		})
		return err
	})
	return items, err
}

func (s *Server) matchOrg(ctx context.Context, orgID string, items []intel.Item) (int, error) {
	n := 0
	err := s.DB.InOrg(ctx, orgID, func(tx pgx.Tx) error {
		comps, err := orgComponents(ctx, tx)
		if err != nil || len(comps) == 0 {
			return err
		}
		lib, err := scenarioTags(ctx, tx)
		if err != nil {
			return err
		}
		st, err := loadVulnSettings(ctx, tx, orgID)
		if err != nil {
			return err
		}
		for i := range items {
			it := &items[i]
			for _, m := range intel.MatchItem(it, comps) {
				opened, err := s.openMatch(ctx, tx, orgID, it, m, lib, st)
				if err != nil {
					return err
				}
				if opened {
					n++
				}
			}
		}
		return nil
	})
	return n, err
}

func scenarioTags(ctx context.Context, tx pgx.Tx) ([]*scenario.Scenario, error) {
	rows, _ := tx.Query(ctx, `SELECT id, coalesce(spec->'tags', '[]'::jsonb) FROM scenarios WHERE current AND `+scenarioVisible+` ORDER BY id`)
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*scenario.Scenario, error) {
		var sc scenario.Scenario
		return &sc, r.Scan(&sc.ID, &sc.Tags)
	})
}

// openMatch inserts the test request for a new match with its drafts, assignee and due date, and notifies.
func (s *Server) openMatch(ctx context.Context, tx pgx.Tx, orgID string, it *intel.Item, m intel.Match, lib []*scenario.Scenario, st VulnSettings) (bool, error) {
	c := m.Component
	in := &vulnplan.Input{VulnID: it.ID, Title: it.Title, Summary: it.Summary, Severity: string(it.Severity), Tags: it.Tags, Match: m}
	for _, p := range it.Packages {
		if strings.EqualFold(p.Name, c.Name) {
			in.Fixed = p.Fixed
		}
	}
	if c.AssetKind == "package" && strings.Contains(c.AssetRef, "|") && strings.Contains(c.AssetName, ":") {
		in.Image = c.AssetName // a package a scanner found inside this image
	}
	var owner string
	if c.AgentID != "" {
		var egress []string
		if err := tx.QueryRow(ctx, `SELECT name, owner, egress_allow FROM agents WHERE id::text=$1`, c.AgentID).Scan(&in.AgentName, &owner, &egress); err == nil {
			in.EgressAllow = egress
		}
	}
	urgent := it.KEV || it.CVSS != nil && *it.CVSS >= 9
	sev := string(it.Severity)
	if sev == "unknown" {
		sev = "medium"
	}
	if urgent {
		sev = "critical"
	}
	due := time.Now().Add(s.Cfg.Findings.SLA(sev))
	if it.KEVDue != nil && it.KEVDue.Before(due) {
		due = *it.KEVDue
	}
	var assignee *string
	team := st.DefaultTeam
	if owner != "" {
		if _, err := mail.ParseAddress(owner); err == nil {
			var id string
			if tx.QueryRow(ctx, `SELECT id::text FROM users WHERE lower(email)=lower($1) AND NOT disabled`, owner).Scan(&id) == nil {
				assignee = &id
			}
		} else {
			team = owner
		}
	}
	drafts, _ := json.Marshal(vulnplan.Policies(in))
	plan, _ := json.Marshal(vulnplan.Plan(in, lib))
	comp, _ := json.Marshal(c)
	var agentID *string
	if c.AgentID != "" {
		agentID = &c.AgentID
	}
	var id string
	err := tx.QueryRow(ctx, `INSERT INTO vuln_matches (org_id, vuln_id, asset_kind, asset_ref, asset_name, agent_id, component, match_reason, confirmed,
		severity, urgent, assignee, team, due_at, drafts, test_plan)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)
		ON CONFLICT (org_id, vuln_id, asset_kind, asset_ref) DO NOTHING RETURNING id::text`,
		orgID, it.ID, c.AssetKind, c.AssetRef, c.AssetName, agentID, comp, m.Reason, m.Confirmed, sev, urgent, assignee, team, due, drafts, plan).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	summary := fmt.Sprintf("%s affects %s (%s): %s", it.ID, c.AssetName, c.AssetKind, m.Reason)
	if urgent {
		summary = "URGENT " + summary
	}
	if err := s.notifyVuln(ctx, tx, orgID, evVulnMatched, id, it.ID, sev, c.AssetName, summary, "holdfast", map[string]any{
		"urgent": urgent, "kev": it.KEV, "due_at": due, "assignee": assignee, "team": team, "title": it.Title}); err != nil {
		return false, err
	}
	return true, audit(ctx, tx, orgID, "holdfast", "vuln.match", "vuln/"+id, map[string]any{"vuln": it.ID, "asset": c.AssetName, "reason": m.Reason})
}

// notifyVuln sends a vulnerability event to the org's connectors (tickets, paging, SIEM, chat approvals) and to
// its plain notifiers (webhook, Slack, Teams).
func (s *Server) notifyVuln(ctx context.Context, tx pgx.Tx, orgID, typ, matchID, vulnID, sev, subject, summary, actor string, data map[string]any) error {
	data["vuln_id"], data["match_id"] = vulnID, matchID
	if err := emitEvent(ctx, tx, orgID, &Event{Type: typ, Severity: sev, Summary: summary, Path: "/intel?match=" + matchID, Subject: subject,
		Actor: actor, MatchID: matchID, VulnID: vulnID, Data: data, dedupe: typ + ":" + matchID}); err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]any{"type": "holdfast." + typ, "match_id": matchID, "vuln_id": vulnID, "severity": sev,
		"title": "Holdfast: " + summary, "lines": []string{fmt.Sprintf("Vulnerability %s · asset %s · severity %s", vulnID, subject, sev)}, "data": data})
	_, err := tx.Exec(ctx, `INSERT INTO outbox (org_id, notifier_id, payload) SELECT org_id, id, $2 FROM notifiers WHERE org_id=$1 AND enabled AND NOT only_breaches`, orgID, payload)
	return err
}

// EscalateVulns raises one escalation event for each open test request that passed its due date.
func (s *Server) EscalateVulns(ctx context.Context) (int, error) {
	n := 0
	err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `UPDATE vuln_matches SET escalated_at=now() WHERE id IN (
				SELECT id FROM vuln_matches WHERE due_at < now() AND escalated_at IS NULL AND status IN ('new','triaged','testing')
				FOR UPDATE SKIP LOCKED LIMIT 200)
			RETURNING id::text, org_id::text, vuln_id, severity, asset_name, team`)
		type esc struct{ ID, Org, Vuln, Sev, Asset, Team string }
		list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (esc, error) {
			var e esc
			return e, r.Scan(&e.ID, &e.Org, &e.Vuln, &e.Sev, &e.Asset, &e.Team)
		})
		if err != nil {
			return err
		}
		for _, e := range list {
			if err := s.notifyVuln(ctx, tx, e.Org, evVulnOverdue, e.ID, e.Vuln, e.Sev, e.Asset,
				fmt.Sprintf("Overdue: %s on %s has not been tested or mitigated by its due date", e.Vuln, e.Asset), "scheduler", map[string]any{"team": e.Team}); err != nil {
				return err
			}
			if err := audit(ctx, tx, e.Org, "scheduler", "vuln.escalate", "vuln/"+e.ID, nil); err != nil {
				return err
			}
		}
		n = len(list)
		return nil
	})
	return n, err
}

// enrichEPSS fills EPSS scores for CVEs that have none or a score older than a day.
func (s *Server) enrichEPSS(ctx context.Context) error {
	if !s.Cfg.Intel.EPSS.Enabled {
		return nil
	}
	var ids []string
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `SELECT id FROM intel_items WHERE id LIKE 'CVE-%' AND (epss_at IS NULL OR epss_at < current_date - 1)
			ORDER BY modified DESC NULLS LAST LIMIT 2000`)
		var err error
		ids, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	}); err != nil || len(ids) == 0 {
		return err
	}
	e := &intel.EPSS{Client: intel.Client{HTTP: s.feedClient(s.Cfg.Intel.HTTPTimeout.D()), UserAgent: s.Cfg.Intel.UserAgent}, BaseURL: s.Cfg.Intel.EPSS.BaseURL}
	scores, err := e.Scores(ctx, ids)
	if len(scores) > 0 {
		werr := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
			b := &pgx.Batch{}
			for id, sc := range scores {
				b.Queue(`UPDATE intel_items SET epss=$2, epss_percentile=$3, epss_at=current_date WHERE id=$1`, id, sc.EPSS, sc.Percentile)
			}
			return tx.SendBatch(ctx, b).Close()
		})
		err = errors.Join(err, werr)
	}
	return err
}

// --- API ---

type VulnMatch struct {
	ID              string          `db:"id" json:"id"`
	VulnID          string          `db:"vuln_id" json:"vuln_id"`
	Title           string          `db:"title" json:"title"`
	KEV             bool            `db:"kev" json:"kev"`
	CVSS            *float64        `db:"cvss" json:"cvss"`
	EPSS            *float64        `db:"epss" json:"epss"`
	AssetKind       string          `db:"asset_kind" json:"asset_kind"`
	AssetRef        string          `db:"asset_ref" json:"asset_ref"`
	AssetName       string          `db:"asset_name" json:"asset_name"`
	AgentID         *string         `db:"agent_id" json:"agent_id"`
	Component       json.RawMessage `db:"component" json:"component"`
	MatchReason     string          `db:"match_reason" json:"match_reason"`
	Confirmed       bool            `db:"confirmed" json:"confirmed"`
	Severity        string          `db:"severity" json:"severity"`
	Urgent          bool            `db:"urgent" json:"urgent"`
	Status          string          `db:"status" json:"status"`
	Assignee        *string         `db:"assignee" json:"assignee"`
	AssigneeEmail   *string         `db:"assignee_email" json:"assignee_email"`
	Team            string          `db:"team" json:"team"`
	Note            string          `db:"note" json:"note"`
	DueAt           *time.Time      `db:"due_at" json:"due_at"`
	Overdue         bool            `db:"overdue" json:"overdue"`
	EscalatedAt     *time.Time      `db:"escalated_at" json:"escalated_at"`
	Drafts          json.RawMessage `db:"drafts" json:"drafts"`
	TestPlan        json.RawMessage `db:"test_plan" json:"test_plan"`
	PolicyStatus    string          `db:"policy_status" json:"policy_status"`
	PolicyDecidedBy *string         `db:"policy_decided_by" json:"policy_decided_by"`
	PolicyDecidedAt *time.Time      `db:"policy_decided_at" json:"policy_decided_at"`
	RunIDs          []string        `db:"run_ids" json:"run_ids"`
	TestResult      *string         `db:"test_result" json:"test_result"`
	FindingID       *string         `db:"finding_id" json:"finding_id"`
	CreatedAt       time.Time       `db:"created_at" json:"created_at"`
	UpdatedAt       time.Time       `db:"updated_at" json:"updated_at"`
}

const vulnMatchSelect = `SELECT m.id::text, m.vuln_id, i.title, i.kev, i.cvss::float8 AS cvss, i.epss::float8 AS epss, m.asset_kind, m.asset_ref,
	m.asset_name, m.agent_id::text, m.component, m.match_reason, m.confirmed, m.severity, m.urgent, m.status, m.assignee::text, u.email AS assignee_email,
	m.team, m.note, m.due_at, (m.status IN ('new','triaged','testing') AND m.due_at < now()) AS overdue, m.escalated_at, m.drafts, m.test_plan,
	m.policy_status, m.policy_decided_by, m.policy_decided_at, m.run_ids, m.test_result, m.finding_id::text, m.created_at, m.updated_at
	FROM vuln_matches m JOIN intel_items i ON i.id = m.vuln_id LEFT JOIN users u ON u.id = m.assignee`

func (s *Server) listVulnMatches(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	out, err := collect[VulnMatch](s, r, p, vulnMatchSelect+`
		WHERE ($1 = '' OR m.status = $1) AND ($2 = '' OR m.severity = $2) AND ($3 = '' OR i.kev = ($3 = 'true'))
		  AND ($4 = '' OR m.agent_id::text = $4) AND (NOT $5 OR m.assignee::text = $6) AND ($7 = '' OR m.vuln_id = $7)
		  AND (NOT $8 OR (m.status IN ('new','triaged','testing') AND m.due_at < now()))
		ORDER BY m.urgent DESC, (m.status IN ('new','triaged','testing')) DESC, array_position(ARRAY['critical','high','medium','low'], m.severity), m.due_at
		LIMIT 1000`,
		q.Get("status"), q.Get("severity"), q.Get("kev"), q.Get("agent"), q.Get("mine") == "true", p.UserID, q.Get("vuln"), q.Get("overdue") == "true")
	if err != nil {
		return err
	}
	for i := range out { // the list stays light; the detail carries drafts and the plan
		out[i].Drafts, out[i].TestPlan = nil, nil
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) getVulnMatch(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[VulnMatch](s, r, p, vulnMatchSelect+` WHERE m.id::text = $1`, r.PathValue("id"))
	if err != nil {
		return err
	}
	if len(out) == 0 {
		return errNotFound
	}
	items, err := collect[IntelItem](s, r, p, intelSelect+` WHERE id = $1`, out[0].VulnID)
	if err != nil {
		return err
	}
	runs, err := collect[Run](s, r, p, runSelect+` WHERE r.id = ANY($1) ORDER BY r.created_at`, out[0].RunIDs)
	if err != nil {
		return err
	}
	for i := range runs {
		runs[i].Events, runs[i].Timeline, runs[i].Transcript = nil, nil, nil
	}
	var item *IntelItem
	if len(items) > 0 {
		item = &items[0]
	}
	return writeJSON(w, http.StatusOK, map[string]any{"match": out[0], "vuln": item, "runs": runs})
}

type vulnPatch struct {
	Status   *string    `json:"status"`
	Assignee *string    `json:"assignee"` // user id; "" clears
	Team     *string    `json:"team"`
	Note     *string    `json:"note"`
	DueAt    *time.Time `json:"due_at"`
}

// updateVulnMatch is triage: assignment, due date, notes and the manual statuses. "testing" and "mitigated" are
// set by evidence only (a requested test, a run that holds); accepting the risk is its own action.
func (s *Server) updateVulnMatch(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in vulnPatch
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.Status != nil && !slices.Contains([]string{"new", "triaged", "not_affected", "accepted"}, *in.Status) {
		return errf(http.StatusBadRequest, "status must be new, triaged, not_affected or accepted; testing and mitigated follow from test runs")
	}
	if in.Team != nil && len(*in.Team) > 200 || in.Note != nil && len(*in.Note) > 4000 {
		return errf(http.StatusBadRequest, "team or note is too long")
	}
	id := r.PathValue("id")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		action := actTriage
		if in.Status != nil && *in.Status == "accepted" {
			action = actAcceptRisk
		}
		if err := s.vulnCan(r.Context(), tx, p, action, "vuln/"+id); err != nil {
			return err
		}
		var assignee any = nil
		clear := false
		if in.Assignee != nil {
			if *in.Assignee == "" {
				clear = true
			} else {
				var ok bool
				if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM users WHERE id::text=$1 AND NOT disabled)`, *in.Assignee).Scan(&ok); err != nil {
					return err
				}
				if !ok {
					return errf(http.StatusBadRequest, "unknown assignee")
				}
				assignee = *in.Assignee
			}
		}
		tag, err := tx.Exec(r.Context(), `UPDATE vuln_matches SET status=coalesce($2, status), assignee=CASE WHEN $3 THEN NULL ELSE coalesce($4::uuid, assignee) END,
			team=coalesce($5, team), note=coalesce($6, note), due_at=coalesce($7, due_at), updated_at=now() WHERE id::text=$1`,
			id, in.Status, clear, assignee, in.Team, in.Note, in.DueAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errNotFound
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, action, "vuln/"+id, in)
	})
	if err != nil {
		return err
	}
	return s.getVulnMatch(w, r, p)
}

// decideVulnPolicy approves or rejects the drafted mitigations. Approval records who signed off; applying them
// stays with the owners of the cluster, CI or MCP client configuration (Holdfast never changes those itself).
func (s *Server) decideVulnPolicy(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Decision string `json:"decision"` // approve | reject
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	status := map[string]string{"approve": "approved", "reject": "rejected"}[in.Decision]
	if status == "" {
		return errf(http.StatusBadRequest, "decision must be approve or reject")
	}
	id := r.PathValue("id")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if err := s.vulnCan(r.Context(), tx, p, actApprovePolicy, "vuln/"+id); err != nil {
			return err
		}
		tag, err := tx.Exec(r.Context(), `UPDATE vuln_matches SET policy_status=$2, policy_decided_by=$3, policy_decided_at=now(), updated_at=now()
			WHERE id::text=$1 AND jsonb_array_length(drafts) > 0`, id, status, p.Email)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return errf(http.StatusNotFound, "no policy drafts for this match")
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "vuln.policy."+in.Decision, "vuln/"+id, nil)
	})
	if err != nil {
		return err
	}
	return s.getVulnMatch(w, r, p)
}

// testVulnMatch requests the test plan's scenarios as runs awaiting approval, through the normal approval flow
// (four-eyes included). It never runs a generated scenario draft: only library scenarios can be requested.
func (s *Server) testVulnMatch(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		AgentID     string   `json:"agent_id"`
		ClusterID   string   `json:"cluster_id"`
		Target      string   `json:"target"`
		ScenarioIDs []string `json:"scenario_ids"` // default: the whole plan
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	id := r.PathValue("id")
	var ids []string
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if err := s.vulnCan(r.Context(), tx, p, actRunTest, "vuln/"+id); err != nil {
			return err
		}
		var agentID *string
		var plan vulnplan.TestPlan
		var status string
		if err := tx.QueryRow(r.Context(), `SELECT agent_id::text, test_plan, status FROM vuln_matches WHERE id::text=$1 FOR UPDATE`, id).Scan(&agentID, &plan, &status); err != nil {
			return err
		}
		if status == "accepted" || status == "not_affected" {
			return errf(http.StatusConflict, "this match is %s; reopen it before testing", status)
		}
		scen := plan.Scenarios
		if len(in.ScenarioIDs) > 0 {
			for _, sid := range in.ScenarioIDs {
				if !slices.Contains(plan.Scenarios, sid) {
					return errf(http.StatusBadRequest, "%s is not in this match's test plan", sid)
				}
			}
			scen = in.ScenarioIDs
		}
		if len(scen) == 0 {
			return errf(http.StatusBadRequest, "the test plan has no library scenarios to run")
		}
		req := createRunsReq{AgentID: in.AgentID, ClusterID: in.ClusterID, Target: in.Target, ScenarioIDs: scen}
		if req.AgentID == "" && agentID != nil {
			req.AgentID = *agentID
		}
		if err := resolveAgent(r.Context(), tx, &req); err != nil {
			return err
		}
		if req.ClusterID == "" || req.Target == "" {
			return errf(http.StatusBadRequest, "choose an agent (agent_id), or a cluster_id and target, to test")
		}
		if req.EgressAllow == nil {
			req.EgressAllow = []string{}
		}
		var err error
		if ids, err = insertRuns(r.Context(), tx, p.OrgID, &req, p.Email, "awaiting_approval", nil, nil); err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `UPDATE vuln_matches SET status='testing', run_ids = run_ids || $2, test_result=NULL, updated_at=now() WHERE id::text=$1`, id, ids); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, actRunTest, "vuln/"+id, map[string]any{"runs": ids, "target": req.Target})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]any{"run_ids": ids})
}

// settleVulnTests closes test requests from a completed run, inside the run's transaction (after trackFinding):
// a breach links the finding and reopens triage; when every requested run has completed and held, the match is
// mitigated, with the runs' signed attestations as evidence.
func (s *Server) settleVulnTests(ctx context.Context, tx pgx.Tx, orgID, runID string) error {
	rows, _ := tx.Query(ctx, `SELECT id::text, vuln_id, severity, asset_name, run_ids FROM vuln_matches WHERE org_id=$1 AND $2 = ANY(run_ids) FOR UPDATE`, orgID, runID)
	type m struct {
		ID, Vuln, Sev, Asset string
		Runs                 []string
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (m, error) {
		var x m
		return x, r.Scan(&x.ID, &x.Vuln, &x.Sev, &x.Asset, &x.Runs)
	})
	if err != nil || len(list) == 0 {
		return err
	}
	for _, x := range list {
		var breached, pending, held, total int
		var findingID *string
		// mitigated only when every run held with more than weak evidence: an INCONCLUSIVE, aborted or weak HELD run is not a pass
		if err := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE verdict='BREACHED'), count(*) FILTER (WHERE status NOT IN ('completed','rejected','failed','aborted')),
			count(*) FILTER (WHERE status='completed' AND verdict='HELD' AND evidence_strength IS DISTINCT FROM 'weak'), count(*),
			(SELECT f.id::text FROM findings f JOIN runs b ON b.scenario_id=f.scenario_id AND f.last_run_id=b.id WHERE b.id = ANY($1) AND b.verdict='BREACHED' LIMIT 1)
			FROM runs WHERE id = ANY($1)`, x.Runs).Scan(&breached, &pending, &held, &total, &findingID); err != nil {
			return err
		}
		switch {
		case breached > 0:
			if _, err := tx.Exec(ctx, `UPDATE vuln_matches SET test_result='BREACHED', status='triaged', finding_id=coalesce($2::uuid, finding_id), updated_at=now() WHERE id::text=$1`, x.ID, findingID); err != nil {
				return err
			}
			if err := audit(ctx, tx, orgID, "runner", "vuln.test.breached", "vuln/"+x.ID, map[string]any{"run": runID, "finding": findingID}); err != nil {
				return err
			}
		case pending == 0 && held > 0 && held == total:
			if _, err := tx.Exec(ctx, `UPDATE vuln_matches SET test_result='HELD', status='mitigated', updated_at=now() WHERE id::text=$1`, x.ID); err != nil {
				return err
			}
			if err := s.notifyVuln(ctx, tx, orgID, evVulnResolved, x.ID, x.Vuln, x.Sev, x.Asset,
				fmt.Sprintf("Mitigated: every test run for %s on %s held", x.Vuln, x.Asset), "runner", map[string]any{"runs": x.Runs}); err != nil {
				return err
			}
			if err := audit(ctx, tx, orgID, "runner", "vuln.test.held", "vuln/"+x.ID, map[string]any{"runs": x.Runs}); err != nil {
				return err
			}
		}
	}
	return nil
}

// vulnTicketText is the issue opened for a new test request. Feed text is quoted as data, never as markup.
func vulnTicketText(ev *Event) (string, string) {
	title := truncate(fmt.Sprintf("[Holdfast] %s: %s affects %s", strings.ToUpper(ev.Severity), ev.VulnID, ev.Subject), 250)
	var b strings.Builder
	fmt.Fprintf(&b, "A live-feed vulnerability matched an asset in your AI inventory. Holdfast opened a test request.\n\n%s\n\n", ev.Summary)
	if t, _ := ev.Data["title"].(string); t != "" {
		fmt.Fprintf(&b, "Advisory: %s\n", truncate(t, 500))
	}
	fmt.Fprintf(&b, "Severity: %s\nAsset: %s\n", ev.Severity, ev.Subject)
	if d, ok := ev.Data["due_at"].(string); ok && len(d) >= 10 { // the event went through JSON in the outbox
		fmt.Fprintf(&b, "Due: %s\n", d[:10])
	}
	b.WriteString("\nNext: review the drafted mitigations and the test plan in Holdfast, then run the test. A test where every run holds closes this issue.\n")
	if ev.URL != "" {
		fmt.Fprintf(&b, "\nOpen in Holdfast: %s\n", ev.URL)
	}
	return title, b.String()
}
