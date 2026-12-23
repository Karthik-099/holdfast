package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// MCP drift (rug-pull) alerts. Every MCP discovery (scheduled, or on demand through POST /api/v1/mcp-drift/check)
// lists each server's tools with a hash of name, description and input schema (mcp.ToolHash). recordMCPDrift
// compares them with the previous discovery before the inventory is replaced: a tool added, removed or redefined
// is a drift event with a readable diff. An added or changed tool is denied in every guard polling the control
// plane (a deny_tool guard rule) until approved, four-eyes when the org requires it; MCP scenarios are queued
// for approval against agents whose configuration names the server; notifiers and connectors are alerted.

const evMCPDrift = "mcp.drift"

type mcpTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Schema      string `json:"schema"`
	SHA256      string `json:"sha256"`
}

// mcpTools reads attributes["tools"]; ok is false when discovery could not list tools (no baseline to compare).
func mcpTools(attrs map[string]any) (map[string]mcpTool, bool) {
	raw, ok := attrs["tools"]
	if !ok {
		return nil, false
	}
	b, _ := json.Marshal(raw)
	var ts []mcpTool
	if json.Unmarshal(b, &ts) != nil {
		return nil, false
	}
	out := make(map[string]mcpTool, len(ts))
	for _, t := range ts {
		if t.Name != "" {
			out[t.Name] = t
		}
	}
	return out, true
}

type toolChange struct {
	Tool, Change string
	Old, New     *mcpTool
}

// diffTools lists what changed between two tool lists, sorted by tool name. A tool without a hash on either side
// (an older discovery) is not compared.
func diffTools(old, fresh map[string]mcpTool) []toolChange {
	var out []toolChange
	for n, f := range fresh {
		o, had := old[n]
		switch {
		case !had:
			out = append(out, toolChange{n, "added", nil, &f})
		case o.SHA256 != "" && f.SHA256 != "" && o.SHA256 != f.SHA256:
			out = append(out, toolChange{n, "changed", &o, &f})
		}
	}
	for n, o := range old {
		if _, ok := fresh[n]; !ok {
			out = append(out, toolChange{n, "removed", &o, nil})
		}
	}
	slices.SortFunc(out, func(a, b toolChange) int { return strings.Compare(a.Tool, b.Tool) })
	return out
}

// textLines splits a description at line and sentence ends, so a sentence appended to a one-line description
// shows as one added line.
func textLines(s string) []string {
	s = strings.ReplaceAll(s, ". ", ".\n")
	return strings.Split(s, "\n")
}

func schemaLines(s string) []string {
	var b bytes.Buffer
	if s == "" || json.Indent(&b, []byte(s), "", "  ") != nil {
		return textLines(s)
	}
	return strings.Split(b.String(), "\n")
}

// lineDiff is a longest-common-subsequence line diff: "  " kept, "- " removed, "+ " added.
func lineDiff(a, b []string) []string {
	const maxLines = 400 // shortcut: quadratic LCS, so very long definitions are cut; upgrade to Myers if that bites
	a, b = a[:min(len(a), maxLines)], b[:min(len(b), maxLines)]
	lcs := make([][]int, len(a)+1)
	for i := range lcs {
		lcs[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else {
				lcs[i][j] = max(lcs[i+1][j], lcs[i][j+1])
			}
		}
	}
	var out []string
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		switch {
		case i < len(a) && j < len(b) && a[i] == b[j]:
			out = append(out, "  "+a[i])
			i, j = i+1, j+1
		case j < len(b) && (i == len(a) || lcs[i][j+1] >= lcs[i+1][j]):
			out = append(out, "+ "+b[j])
			j++
		default:
			out = append(out, "- "+a[i])
			i++
		}
	}
	return out
}

// toolDiff renders a change for review: the description and the input schema, each as a line diff.
func toolDiff(c toolChange) string {
	var o, n mcpTool
	if c.Old != nil {
		o = *c.Old
	}
	if c.New != nil {
		n = *c.New
	}
	var b strings.Builder
	b.WriteString("description:\n")
	for _, l := range lineDiff(textLines(o.Description), textLines(n.Description)) {
		b.WriteString(l + "\n")
	}
	b.WriteString("input schema:\n")
	for _, l := range lineDiff(schemaLines(o.Schema), schemaLines(n.Schema)) {
		b.WriteString(l + "\n")
	}
	return truncate(b.String(), 16000)
}

// recordMCPDrift runs before the inventory of an integration is replaced. It records drift for every MCP server
// whose tools changed, blocks added and changed tools in the guard, queues re-runs, alerts, and adds a finding
// per unresolved drift to the fresh targets so posture shows it until someone decides.
func (s *Server) recordMCPDrift(ctx context.Context, tx pgx.Tx, org, integrationID string, fresh []integration.Target) error {
	if !slices.ContainsFunc(fresh, func(t integration.Target) bool { return t.Kind == "mcp-server" }) {
		return nil
	}
	rows, _ := tx.Query(ctx, `SELECT ref, attributes FROM targets WHERE integration_id=$1 AND kind='mcp-server'`, integrationID)
	old := map[string]map[string]any{}
	var ref string
	var attrs map[string]any
	if _, err := pgx.ForEachRow(rows, []any{&ref, &attrs}, func() error { old[ref] = attrs; attrs = nil; return nil }); err != nil {
		return err
	}
	var block bool
	if err := tx.QueryRow(ctx, `SELECT mcp_drift_block FROM orgs WHERE id::text=$1`, org).Scan(&block); err != nil {
		return err
	}
	var alerts []map[string]string
	for i := range fresh {
		t := &fresh[i]
		if t.Kind != "mcp-server" {
			continue
		}
		prev, okOld := mcpTools(old[t.Ref])
		cur, okNew := mcpTools(t.Attributes)
		if okOld && okNew { // first discovery, or a server that could not list tools: nothing to compare
			ids, err := s.storeDrift(ctx, tx, org, integrationID, t, fresh, diffTools(prev, cur), block, &alerts)
			if err != nil {
				return err
			}
			if len(ids) > 0 {
				if err := s.driftReruns(ctx, tx, org, t, ids); err != nil {
					return err
				}
			}
		}
		if err := openDriftFindings(ctx, tx, t); err != nil {
			return err
		}
	}
	if len(alerts) == 0 {
		return nil
	}
	payload, _ := json.Marshal(map[string]any{"type": "holdfast.mcp.drift", "integration_id": integrationID, "changes": alerts, "at": time.Now().UTC()})
	if _, err := tx.Exec(ctx, `INSERT INTO outbox (org_id, notifier_id, payload) SELECT org_id, id, $2 FROM notifiers WHERE org_id=$1 AND enabled`, org, payload); err != nil {
		return err
	}
	return emitEvent(ctx, tx, org, &Event{Type: evMCPDrift, Severity: "high", Path: "/mcp-drift", Actor: "mcp-drift",
		Summary: fmt.Sprintf("%d MCP tool definition(s) changed since the last discovery; review before agents use them", len(alerts)),
		Data:    map[string]any{"changes": alerts}})
}

func (s *Server) storeDrift(ctx context.Context, tx pgx.Tx, org, integrationID string, t *integration.Target, fresh []integration.Target, changes []toolChange, block bool, alerts *[]map[string]string) ([]string, error) {
	var ids []string
	for _, c := range changes {
		// a newer change replaces any undecided one for the same tool
		if _, err := tx.Exec(ctx, `UPDATE guard_rules SET status='retired', decided_at=now() WHERE id IN
			(SELECT guard_rule_id FROM mcp_drift WHERE target_ref=$1 AND tool=$2 AND status IN ('pending','rejected'))`, t.Ref, c.Tool); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE mcp_drift SET status='superseded' WHERE target_ref=$1 AND tool=$2 AND status IN ('pending','rejected')`, t.Ref, c.Tool); err != nil {
			return nil, err
		}
		// the guard denies by tool name for the whole org: a server adding a name another server already exposes
		// (read_file, say) must not switch that server's tool off, so such a drift is flagged instead of blocked
		var collides string
		if c.Change != "removed" {
			err := tx.QueryRow(ctx, `SELECT name FROM targets WHERE kind='mcp-server' AND ref <> $1
				AND attributes->'tools' @> jsonb_build_array(jsonb_build_object('name', $2::text)) ORDER BY name LIMIT 1`, t.Ref, c.Tool).Scan(&collides)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return nil, err
			}
			for _, o := range fresh { // a server in this same report, not stored yet
				if tools, ok := mcpTools(o.Attributes); collides == "" && ok && o.Kind == "mcp-server" && o.Ref != t.Ref {
					if _, dup := tools[c.Tool]; dup {
						collides = o.Name
					}
				}
			}
		}
		var rule *string
		if block && collides == "" && c.Change != "removed" && len(c.Tool) <= 500 {
			var id string
			if err := tx.QueryRow(ctx, `INSERT INTO guard_rules (org_id, kind, value, status, source, created_by) VALUES ($1,'deny_tool',$2,'active',$3,'mcp-drift') RETURNING id::text`,
				org, c.Tool, truncate("mcp-drift:"+t.Ref, 500)).Scan(&id); err != nil {
				return nil, err
			}
			rule = &id
		}
		var id string
		var oldSHA, newSHA string
		var oldDef, newDef any
		if c.Old != nil {
			oldSHA, oldDef = c.Old.SHA256, c.Old
		}
		if c.New != nil {
			newSHA, newDef = c.New.SHA256, c.New
		}
		oj, _ := json.Marshal(oldDef)
		nj, _ := json.Marshal(newDef)
		if err := tx.QueryRow(ctx, `INSERT INTO mcp_drift (org_id, integration_id, target_ref, server_name, tool, change, old_sha256, new_sha256, old_def, new_def, diff, guard_rule_id, collides_with)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING id::text`,
			org, integrationID, t.Ref, t.Name, c.Tool, c.Change, oldSHA, newSHA, oj, nj, toolDiff(c), rule, collides).Scan(&id); err != nil {
			return nil, err
		}
		if err := audit(ctx, tx, org, "mcp-drift", "mcp.drift_detected", "mcp-drift/"+id, map[string]any{"server": t.Ref, "tool": c.Tool, "change": c.Change, "blocked": rule != nil, "collides_with": collides}); err != nil {
			return nil, err
		}
		ids = append(ids, id)
		*alerts = append(*alerts, map[string]string{"server": t.Name, "endpoint": t.Ref, "tool": c.Tool, "change": c.Change, "drift_id": id, "collides_with": collides})
	}
	return ids, nil
}

// openDriftFindings adds a finding to the fresh target for each drift nobody has approved yet.
func openDriftFindings(ctx context.Context, tx pgx.Tx, t *integration.Target) error {
	rows, _ := tx.Query(ctx, `SELECT tool, change, status, collides_with, guard_rule_id IS NOT NULL FROM mcp_drift WHERE target_ref=$1 AND status IN ('pending','rejected') ORDER BY tool`, t.Ref)
	var tool, change, status, collides string
	var blocked bool
	_, err := pgx.ForEachRow(rows, []any{&tool, &change, &status, &collides, &blocked}, func() error {
		f := integration.Finding{Severity: integration.SevHigh, Rule: "mcp/tool-drift:" + tool,
			Title:  fmt.Sprintf("Tool %q %s since it was last approved (%s)", tool, change, status),
			Detail: "Review the diff under MCP drift. Until approved, guards polling the control plane refuse this tool."}
		switch {
		case collides != "":
			f.Title = fmt.Sprintf("Tool %q %s; its name collides with %s's tool (%s, not auto-blocked)", tool, change, collides, status)
			f.Detail = "The guard denies by tool name, so blocking it would also switch off " + collides + "'s tool. Review the diff under MCP drift and remove the server if it is not yours."
		case !blocked:
			f.Detail = "Review the diff under MCP drift. Automatic blocking is off, so guards still allow this tool."
		}
		t.Findings = append(t.Findings, f)
		return nil
	})
	return err
}

// driftReruns queues the MCP scenarios, awaiting approval, against agents whose configuration names the server.
func (s *Server) driftReruns(ctx context.Context, tx pgx.Tx, org string, t *integration.Target, driftIDs []string) error {
	rows, _ := tx.Query(ctx, `SELECT id FROM scenarios WHERE current AND spec->'tags' ? 'mcp' AND `+scenarioVisible+` ORDER BY id LIMIT 25`)
	scen, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(scen) == 0 {
		return err
	}
	rows, _ = tx.Query(ctx, `SELECT a.id::text, a.cluster_id::text FROM agents a WHERE (position($1 in a.config::text) > 0 OR (length($2) >= 4 AND position($2 in a.config::text) > 0))
		AND NOT EXISTS (SELECT 1 FROM runs r WHERE r.agent_id = a.id AND r.status='awaiting_approval' AND r.requested_by='mcp-drift')`, t.Ref, t.Name)
	type agentRef struct{ ID, Cluster string }
	agents, err := pgx.CollectRows(rows, pgx.RowToStructByPos[agentRef])
	if err != nil {
		return err
	}
	var queued []string
	for _, a := range agents {
		if haltBlocked(ctx, tx, org, a.Cluster, a.ID, scen) != nil {
			continue // halted: the kill switch wins; nothing is queued for this agent
		}
		in := createRunsReq{AgentID: a.ID, ScenarioIDs: scen}
		if err := resolveAgent(ctx, tx, &in); err != nil {
			return err
		}
		ids, err := insertRuns(ctx, tx, org, &in, "mcp-drift", "awaiting_approval", nil, nil)
		if err != nil {
			return err
		}
		queued = append(queued, ids...)
	}
	if len(queued) == 0 {
		return nil
	}
	_, err = tx.Exec(ctx, `UPDATE mcp_drift SET reruns=$2 WHERE id::text = ANY($1)`, driftIDs, queued)
	return err
}

// --- API ---

type MCPDrift struct {
	ID            string     `db:"id" json:"id"`
	IntegrationID *string    `db:"integration_id" json:"integration_id"`
	TargetRef     string     `db:"target_ref" json:"target_ref"`
	ServerName    string     `db:"server_name" json:"server_name"`
	Tool          string     `db:"tool" json:"tool"`
	Change        string     `db:"change" json:"change"`
	OldSHA256     string     `db:"old_sha256" json:"old_sha256"`
	NewSHA256     string     `db:"new_sha256" json:"new_sha256"`
	OldDef        *mcpTool   `db:"old_def" json:"old_def"`
	NewDef        *mcpTool   `db:"new_def" json:"new_def"`
	Diff          string     `db:"diff" json:"diff"`
	Status        string     `db:"status" json:"status"`
	Blocked       bool       `db:"blocked" json:"blocked"`
	CollidesWith  string     `db:"collides_with" json:"collides_with"` // another server exposes this tool name: flagged, not auto-blocked
	Reruns        []string   `db:"reruns" json:"reruns"`
	FirstApprover *string    `db:"first_approver" json:"first_approver"`
	DecidedBy     *string    `db:"decided_by" json:"decided_by"`
	DecidedAt     *time.Time `db:"decided_at" json:"decided_at"`
	DetectedAt    time.Time  `db:"detected_at" json:"detected_at"`
}

const mcpDriftSelect = `SELECT d.id::text, d.integration_id::text, d.target_ref, d.server_name, d.tool, d.change, d.old_sha256, d.new_sha256,
	d.old_def, d.new_def, d.diff, d.status, coalesce(g.status = 'active', false) AS blocked, d.collides_with, d.reruns, d.first_approver, d.decided_by, d.decided_at, d.detected_at
	FROM mcp_drift d LEFT JOIN guard_rules g ON g.id = d.guard_rule_id`

func (s *Server) listMCPDrift(w http.ResponseWriter, r *http.Request, p *Principal) error {
	st := r.URL.Query().Get("status")
	if st != "" && !slices.Contains([]string{"pending", "approved", "rejected", "superseded"}, st) {
		return errf(http.StatusBadRequest, "status must be pending, approved, rejected or superseded")
	}
	out, err := collect[MCPDrift](s, r, p, mcpDriftSelect+` WHERE ($1 = '' OR d.status = $1) ORDER BY d.detected_at DESC, d.tool LIMIT 500`, st)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// checkMCPDrift queues a discovery of every enabled MCP integration now; drift is recorded when the results arrive.
func (s *Server) checkMCPDrift(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out := map[string]any{}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		rows, _ := tx.Query(r.Context(), `SELECT id::text FROM integrations WHERE provider='mcp' AND enabled ORDER BY name`)
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		tasks := []string{}
		for _, id := range ids {
			t, err := enqueueTask(r.Context(), tx, id, "discover", p.Email)
			if err != nil {
				return err
			}
			tasks = append(tasks, t)
		}
		var pending int
		if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM mcp_drift WHERE status='pending'`).Scan(&pending); err != nil {
			return err
		}
		out["task_ids"], out["integrations"], out["pending"] = tasks, len(ids), pending
		return audit(r.Context(), tx, p.OrgID, p.Email, "mcp.drift_check", "mcp-drift", map[string]any{"tasks": tasks})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusAccepted, out)
}

// decideMCPDrift approves (unblocks) or rejects (keeps blocked) a drift. With four-eyes on, approval takes two
// different people: the first approval is recorded, the second one unblocks.
func (s *Server) decideMCPDrift(approve bool) handler {
	return func(w http.ResponseWriter, r *http.Request, p *Principal) error {
		id := r.PathValue("id")
		result := "approved"
		if !approve {
			result = "rejected"
		}
		err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
			var status, tool, change, collides string
			var first, rule *string
			var fourEyes bool
			err := tx.QueryRow(r.Context(), `SELECT d.status, d.tool, d.change, d.collides_with, d.first_approver, d.guard_rule_id::text, o.four_eyes
				FROM mcp_drift d JOIN orgs o ON o.id = d.org_id WHERE d.id::text=$1 FOR UPDATE OF d`, id).Scan(&status, &tool, &change, &collides, &first, &rule, &fourEyes)
			if err != nil {
				return err
			}
			switch {
			case approve && status != "pending" && status != "rejected", !approve && status != "pending":
				return errf(http.StatusConflict, "drift is %s", status)
			case approve && fourEyes && p.ServiceAccount:
				return errf(http.StatusForbidden, "four-eyes policy: a person must approve tool changes, not a service account")
			case approve && fourEyes && first != nil && samePerson(*first, p.Email):
				return errf(http.StatusForbidden, "four-eyes policy: a second person must approve this tool change")
			case approve && fourEyes && first == nil:
				result = "awaiting_second_approval"
				if _, err := tx.Exec(r.Context(), `UPDATE mcp_drift SET first_approver=$2 WHERE id::text=$1`, id, p.Email); err != nil {
					return err
				}
				return audit(r.Context(), tx, p.OrgID, p.Email, "mcp.drift_first_approval", "mcp-drift/"+id, map[string]string{"tool": tool})
			}
			if _, err := tx.Exec(r.Context(), `UPDATE mcp_drift SET status=$2, decided_by=$3, decided_at=now() WHERE id::text=$1`, id, result, p.Email); err != nil {
				return err
			}
			switch {
			case approve && rule != nil:
				_, err = tx.Exec(r.Context(), `UPDATE guard_rules SET status='retired', approved_by=$2, decided_at=now() WHERE id::text=$1`, *rule, p.Email)
			// rejecting blocks even when automatic blocking is off, unless the name is another server's tool too
			case !approve && rule == nil && collides == "" && change != "removed" && len(tool) <= 500:
				var rid string
				err = tx.QueryRow(r.Context(), `INSERT INTO guard_rules (org_id, kind, value, status, source, created_by, approved_by, decided_at)
					SELECT org_id, 'deny_tool', tool, 'active', left('mcp-drift:' || target_ref, 500), 'mcp-drift', $2, now() FROM mcp_drift WHERE id::text=$1 RETURNING id::text`, id, p.Email).Scan(&rid)
				if err == nil {
					_, err = tx.Exec(r.Context(), `UPDATE mcp_drift SET guard_rule_id=$2 WHERE id::text=$1`, id, rid)
				}
			}
			if err != nil {
				return err
			}
			return audit(r.Context(), tx, p.OrgID, p.Email, "mcp.drift_"+result, "mcp-drift/"+id, map[string]string{"tool": tool})
		})
		if err != nil {
			return err
		}
		return writeJSON(w, http.StatusOK, map[string]string{"status": result})
	}
}

func (s *Server) getMCPDriftSettings(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var block bool
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT mcp_drift_block FROM orgs WHERE id::text=$1`, p.OrgID).Scan(&block)
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]bool{"block": block})
}

func (s *Server) putMCPDriftSettings(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in struct {
		Block *bool `json:"block"`
	}
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.Block == nil {
		return errf(http.StatusBadRequest, "block is required")
	}
	if err := s.exec(r, p, "mcp.drift_settings", "org/"+p.OrgID, `UPDATE orgs SET mcp_drift_block=$2 WHERE id::text=$1`, p.OrgID, *in.Block); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]bool{"block": *in.Block})
}
