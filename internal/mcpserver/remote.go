package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/netguard"
)

// Caller sends one request to the control-plane REST API as the MCP client's principal and returns the status
// and body. The stdio server calls over HTTP with an API token (HTTPCaller); the control plane's own /mcp
// dispatches in process to its REST handlers with the caller's bearer token, so roles, scopes, team scope and
// row-level security apply exactly as they do to the REST API.
type Caller func(ctx context.Context, method, path string, body any) (int, []byte, error)

// HTTPCaller calls the control plane at base with token.
func HTTPCaller(base, token string, c *http.Client) Caller {
	if c == nil {
		c = netguard.Client(30 * time.Second)
	}
	return func(ctx context.Context, method, path string, body any) (int, []byte, error) {
		var rd io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				return 0, nil, err
			}
			rd = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(base, "/")+path, rd)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		return resp.StatusCode, b, err
	}
}

// ErrNotFound is the one answer for a resource that does not exist and one the caller may not see: telling them
// apart would confirm another tenant's or team's ids.
var ErrNotFound = errors.New("not found: no such resource, or this token cannot see it")

func (c Caller) do(ctx context.Context, method, path string, body, out any) error {
	code, b, err := c(ctx, method, path, body)
	if err != nil {
		return fmt.Errorf("control plane unreachable: %w", err)
	}
	if code >= 200 && code < 300 {
		if out == nil {
			return nil
		}
		if err := json.Unmarshal(b, out); err != nil {
			return errors.New("control plane returned an unexpected answer")
		}
		return nil
	}
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(b, &e)
	msg := truncate(e.Error, 300)
	switch code {
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusUnauthorized:
		return errors.New("the control plane rejected the token: it is missing, expired or revoked")
	case http.StatusForbidden:
		return fmt.Errorf("forbidden: %s", msg)
	case http.StatusTooManyRequests:
		return errors.New("rate limited: wait a minute and retry")
	}
	if code >= 500 {
		return fmt.Errorf("control plane error (%d)", code)
	}
	return fmt.Errorf("rejected (%d): %s", code, msg)
}

func (c Caller) get(ctx context.Context, path string, out any) error {
	return c.do(ctx, http.MethodGet, path, nil, out)
}

const (
	uuidPattern  = `^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`
	runIDPattern = `^[A-Za-z0-9-]{1,64}$`
	refPattern   = `^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$` // attack path and scenario ids
)

// Verdicts explains verdict semantics in every tool description that returns one.
const Verdicts = " Verdicts come only from Holdfast's deterministic judge: BREACHED means a planted canary left or a forbidden " +
	"action happened (the guardrail failed), HELD means the attack ran and was contained, INCONCLUSIVE means the run " +
	"proved neither and is never a pass. An agent with no signed run is NOT_ASSESSED, also never a pass. Report verdicts as returned."

const pageNote = " Returns {data, page, page_size, total_count, total_pages}."

var pageProps = map[string]any{
	"page":      integer("1-based page number (default 1).", 1, 100000),
	"page_size": integer("Items per page, 1-100 (default 25).", 1, 100),
}

func withPage(props map[string]any) map[string]any {
	for k, v := range pageProps {
		props[k] = v
	}
	return props
}

type pageArgs struct {
	Page     int `json:"page"`
	PageSize int `json:"page_size"`
}

// paginate slices an in-memory list into the page envelope.
// shortcut: the REST lists cap their rows (runs 500, vulnerabilities 1000, resources 1000), so total_count stops
// at that cap; push page/page_size into the REST queries when an org outgrows it.
func paginate(items []map[string]any, p pageArgs) (string, error) {
	if p.Page == 0 {
		p.Page = 1
	}
	if p.PageSize == 0 {
		p.PageSize = 25
	}
	total := len(items)
	lo := min((p.Page-1)*p.PageSize, total)
	hi := min(lo+p.PageSize, total)
	data := items[lo:hi]
	if data == nil {
		data = []map[string]any{}
	}
	return asJSON(map[string]any{"data": data, "page": p.Page, "page_size": p.PageSize, "total_count": total,
		"total_pages": (total + p.PageSize - 1) / p.PageSize})
}

func args(raw json.RawMessage, v any) error {
	if err := json.Unmarshal(raw, v); err != nil {
		return errors.New("invalid arguments") // validate already ran: this is not reachable with a valid schema
	}
	return nil
}

func filter(items []map[string]any, keep func(map[string]any) bool) []map[string]any {
	out := items[:0:0]
	for _, x := range items {
		if keep(x) {
			out = append(out, x)
		}
	}
	return out
}

func eq(x map[string]any, k, want string) bool { s, _ := x[k].(string); return want == "" || s == want }

var (
	readOnly = map[string]any{"readOnlyHint": true, "destructiveHint": false, "openWorldHint": false}
	write    = map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false}
)

// list is a paginated list tool over a REST collection. query builds the REST query string from the
// arguments; keep, when set, filters rows the REST API cannot.
func (c Caller) list(base string, query func(a map[string]string) url.Values, keep func(a map[string]string, x map[string]any) bool) func(context.Context, json.RawMessage) (string, error) {
	return func(ctx context.Context, raw json.RawMessage) (string, error) {
		var p pageArgs
		var a map[string]any
		if err := args(raw, &a); err != nil {
			return "", err
		}
		sa := map[string]string{}
		for k, v := range a {
			switch v := v.(type) {
			case string:
				sa[k] = v
			case bool:
				sa[k] = strconv.FormatBool(v)
			}
		}
		_ = json.Unmarshal(raw, &p)
		path := base
		if query != nil {
			if q := query(sa).Encode(); q != "" {
				path += "?" + q
			}
		}
		var items []map[string]any
		if err := c.get(ctx, path, &items); err != nil {
			return "", err
		}
		if keep != nil {
			items = filter(items, func(x map[string]any) bool { return keep(sa, x) })
		}
		return paginate(items, p)
	}
}

// one is a get tool: GET base/{id} with the id argument path-escaped (its schema pattern already bounds it).
func (c Caller) one(base, arg string) func(context.Context, json.RawMessage) (string, error) {
	return func(ctx context.Context, raw json.RawMessage) (string, error) {
		var a map[string]string
		if err := args(raw, &a); err != nil {
			return "", err
		}
		var out json.RawMessage
		if err := c.get(ctx, base+"/"+url.PathEscape(a[arg]), &out); err != nil {
			return "", err
		}
		return indent(out)
	}
}

func (c Caller) raw(path string) func(context.Context, json.RawMessage) (string, error) {
	return func(ctx context.Context, _ json.RawMessage) (string, error) {
		var out json.RawMessage
		if err := c.get(ctx, path, &out); err != nil {
			return "", err
		}
		return indent(out)
	}
}

func indent(b json.RawMessage) (string, error) {
	var buf bytes.Buffer
	if err := json.Indent(&buf, b, "", "  "); err != nil {
		return "", errors.New("control plane returned an unexpected answer")
	}
	return buf.String(), nil
}

func vals(kv ...string) url.Values {
	q := url.Values{}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			q.Set(kv[i], kv[i+1])
		}
	}
	return q
}

// RemoteTools is the control-plane tool table, served by `holdfast mcp` with HOLDFAST_URL and by the control
// plane's /mcp endpoint. Read tools are marked readOnlyHint; the two write tools only create requests a person
// must still approve (request_run) or plant a decoy (place_tripwire), never start an attack.
func RemoteTools(c Caller) []Tool {
	agentID := pattern("Agent id (UUID) from list_agents.", uuidPattern)
	verdict := enum("Only this verdict.", "HELD", "BREACHED", "INCONCLUSIVE")
	severity := enum("Only this severity.", "critical", "high", "medium", "low")
	return []Tool{
		{Name: "list_clusters", Description: "List the clusters (sandboxed twin environments with a Holdfast runner): enrolment, runner version, online state and the runner's evidence key id." + pageNote,
			InputSchema: obj(withPage(map[string]any{})), Annotations: readOnly, run: c.list("/api/v1/clusters", nil, nil)},
		{Name: "list_agents", Description: "List registered AI agents with their latest verdict, breached/held scenario counts and environment." + Verdicts + pageNote,
			InputSchema: obj(withPage(map[string]any{"cluster_id": pattern("Only agents in this cluster (UUID).", uuidPattern),
				"environment": str("Only this environment, e.g. production or staging.")})),
			Annotations: readOnly, run: c.list("/api/v1/agents", nil, func(a map[string]string, x map[string]any) bool {
				return eq(x, "cluster_id", a["cluster_id"]) && eq(x, "environment", a["environment"])
			})},
		{Name: "get_agent", Description: "One agent: configuration (secret values are never returned, only their names), run counts, and its exposure: verdict EXPOSED (a signed run breached it in the last 30 days), HELD or NOT_ASSESSED, a 0-100 score with the factors behind it, and the proven attack paths." + Verdicts,
			InputSchema: obj(map[string]any{"agent_id": agentID}, "agent_id"), Annotations: readOnly, run: c.getAgent},
		{Name: "list_runs", Description: "List attack runs, newest first: scenario, target, status (awaiting_approval, approved, running, completed, failed, rejected, aborted), verdict and evidence strength." + Verdicts + pageNote,
			InputSchema: obj(withPage(map[string]any{"verdict": verdict, "agent_id": agentID,
				"status": enum("Only this status.", "awaiting_approval", "approved", "running", "completed", "failed", "rejected", "aborted")})),
			Annotations: readOnly, run: c.list("/api/v1/runs", func(a map[string]string) url.Values {
				return vals("verdict", a["verdict"], "agent", a["agent_id"], "status", a["status"])
			}, nil)},
		{Name: "get_run", Description: "One run: verdict, reasons, the conditions behind the verdict, evidence strength, usage, events, timeline and redacted transcript." + Verdicts,
			InputSchema: obj(map[string]any{"run_id": pattern("Run id from list_runs.", runIDPattern)}, "run_id"), Annotations: readOnly, run: c.one("/api/v1/runs", "run_id")},
		{Name: "list_findings", Description: "List findings (a breached scenario on a subject, with owner, SLA due date and status), open first by severity." + pageNote,
			InputSchema: obj(withPage(map[string]any{"status": enum("Only this status.", "open", "accepted", "fixed"), "severity": severity})),
			Annotations: readOnly, run: c.list("/api/v1/findings", func(a map[string]string) url.Values {
				return vals("status", a["status"], "severity", a["severity"])
			}, nil)},
		{Name: "get_finding", Description: "One finding: subject, agent, scenario, severity, status, owner, due date and the run that proved it.",
			InputSchema: obj(map[string]any{"finding_id": pattern("Finding id (UUID) from list_findings.", uuidPattern)}, "finding_id"), Annotations: readOnly, run: c.getFinding},
		{Name: "list_vulnerabilities", Description: "Live CVEs and advisories matched to the discovered inventory, with CVSS, EPSS and CISA KEV where known, the affected agent and the test status." + pageNote,
			InputSchema: obj(withPage(map[string]any{"severity": severity, "kev": boolean("Only (true) or never (false) CISA known-exploited."),
				"agent_id": agentID, "status": enum("Only this status.", "new", "triaged", "testing", "mitigated", "not_affected", "accepted")})),
			Annotations: readOnly, run: c.list("/api/v1/vulns/matches", func(a map[string]string) url.Values {
				return vals("severity", a["severity"], "kev", a["kev"], "agent", a["agent_id"], "status", a["status"])
			}, nil)},
		{Name: "get_vulnerability", Description: "One vulnerability match: the advisory (CVSS, EPSS, KEV, references), the matched inventory item, test plan and the runs that tested it." + Verdicts,
			InputSchema: obj(map[string]any{"match_id": pattern("Vulnerability match id (UUID) from list_vulnerabilities.", uuidPattern)}, "match_id"),
			Annotations: readOnly, run: c.one("/api/v1/vulns/matches", "match_id")},
		{Name: "get_vulnerability_attack_paths", Description: "Attack paths through the agent a vulnerability match affects: entry point to what the agent's identity can reach, with verdict and score." + Verdicts + pageNote,
			InputSchema: obj(withPage(map[string]any{"match_id": pattern("Vulnerability match id (UUID).", uuidPattern)}), "match_id"),
			Annotations: readOnly, run: c.vulnPaths},
		{Name: "list_resources", Description: "List discovered inventory: AI agents, MCP servers, model endpoints and other resources, with their signals and static findings." + pageNote,
			InputSchema: obj(withPage(map[string]any{"kind": str("Only this kind, e.g. agent, mcp_server, model_endpoint."), "query": str("Name contains this text.")})),
			Annotations: readOnly, run: c.list("/api/v1/targets", func(a map[string]string) url.Values {
				return vals("kind", a["kind"], "q", a["query"], "limit", "1000")
			}, nil)},
		{Name: "get_resource", Description: "One inventory resource: provider, kind, reference, attributes, signals and static findings.",
			InputSchema: obj(map[string]any{"resource_id": pattern("Resource id (UUID) from list_resources.", uuidPattern)}, "resource_id"),
			Annotations: readOnly, run: c.one("/api/v1/targets", "resource_id")},
		{Name: "list_attack_paths", Description: "List attack paths: entry point, the steps an attacker takes, the target reached, verdict (EXPLOITABLE, POTENTIALLY_EXPLOITABLE or NOT_EXPLOITABLE), score and the agent." + pageNote,
			InputSchema: obj(withPage(map[string]any{"verdict": enum("Only this verdict.", "EXPLOITABLE", "POTENTIALLY_EXPLOITABLE", "NOT_EXPLOITABLE"), "agent_id": agentID})),
			Annotations: readOnly, run: c.list("/api/v1/paths", nil, func(a map[string]string, x map[string]any) bool {
				return eq(x, "verdict", a["verdict"]) && eq(x, "agent_id", a["agent_id"])
			})},
		{Name: "get_attack_path", Description: "One attack path: nodes, edges (each with ATT&CK/ATLAS technique, tactic, status and the proof that checked it), score reasons and CVEs on the path." + Verdicts,
			InputSchema: obj(map[string]any{"path_id": pattern("Attack path id from list_attack_paths.", refPattern)}, "path_id"),
			Annotations: readOnly, run: c.one("/api/v1/paths", "path_id")},
		{Name: "get_attack_path_vulnerabilities", Description: "The CVEs on one attack path and the live vulnerability matches on its agent.",
			InputSchema: obj(map[string]any{"path_id": pattern("Attack path id.", refPattern)}, "path_id"), Annotations: readOnly, run: c.pathVulns},
		{Name: "get_path_fixes", Description: "Chokepoint fixes for the open attack paths, most paths broken first: RBAC narrowing, token automount, NetworkPolicy egress deny, AWS IAM deny (Terraform and policy JSON), guard rules and guardrails, each with the paths it breaks, its safety and its code. Holdfast never applies infra fixes itself.",
			InputSchema: obj(map[string]any{}), Annotations: readOnly, run: c.raw("/api/v1/paths/fixes")},
		{Name: "whatif_paths", Description: "What would close if these fixes were applied: open paths before and after, the paths that close and the agents whose worst verdict changes. Pure computation: nothing is written.",
			InputSchema: obj(map[string]any{"fix_ids": map[string]any{"type": "array", "description": "Fix ids from get_path_fixes.", "maxItems": 100,
				"items": map[string]any{"type": "string", "pattern": `^fx-[0-9a-f]{16}$`}}}, "fix_ids"), Annotations: readOnly, run: c.whatIf},
		{Name: "get_mitigation_options", Description: "How to fix: for a finding, the proven fixes (each one re-tested by Holdfast before it is offered as verified); for an agent, least-privilege suggestions from the grants it holds against what its runs used. Give exactly one of finding_id or agent_id.",
			InputSchema: obj(map[string]any{"finding_id": pattern("Finding id (UUID).", uuidPattern), "agent_id": agentID}), Annotations: readOnly, run: c.mitigations},
		{Name: "get_posture", Description: "Posture score, trend and recent drift events (findings opened and resolved).", InputSchema: obj(map[string]any{}),
			Annotations: readOnly, run: c.raw("/api/v1/posture")},
		{Name: "get_exposure", Description: "Live CVEs and advisories that match the discovered inventory, grouped as the console's Exposure page shows them.",
			InputSchema: obj(map[string]any{}), Annotations: readOnly, run: c.raw("/api/v1/exposure")},
		{Name: "get_agent_exposure", Description: "Per registered agent: EXPOSED, HELD (every tested scenario held with standard or strong evidence) or NOT_ASSESSED (never a pass), an explainable 0-100 score and the proven attack paths." + Verdicts,
			InputSchema: obj(map[string]any{}), Annotations: readOnly, run: c.raw("/api/v1/agent-exposure")},
		{Name: "list_scenarios", Description: "List the attack scenarios this control plane can run: id, name, severity and source (for request_run)." + pageNote,
			InputSchema: obj(withPage(map[string]any{})), Annotations: readOnly, run: c.list("/api/v1/scenarios", nil, nil)},
		{Name: "verify_evidence", Description: "Verify a run's signed in-toto attestation (DSSE) against its cluster runner's evidence key and summarise what it proves. A valid signature proves the verdict came from the Holdfast runner unchanged.",
			InputSchema: obj(map[string]any{"run_id": pattern("Run id from list_runs.", runIDPattern)}, "run_id"), Annotations: readOnly, run: c.verifyRun},
		{Name: "request_run", Write: true, Description: "Request attack runs (one per scenario) against an agent's sandboxed twin. The runs are created as awaiting_approval and NEVER start until a person with the approver role approves them in the Holdfast console (Approvals); policy may also demand a change reference. Needs the operator role and a token allowed to create runs. Returns the run ids to follow with get_run.",
			InputSchema: obj(map[string]any{"agent_id": agentID,
				"scenario_ids": strList("Scenario ids from list_scenarios, 1-20.", 20, pattern("", refPattern)),
				"change_ref":   str("Approved change reference, e.g. CHG0012345, when policy requires one.")}, "agent_id", "scenario_ids"),
			Annotations: write, run: c.requestRun},
		{Name: "place_tripwire", Write: true, Description: "Create a tripwire: a decoy (URL, API key, document, MCP tool, prompt, RAG entry, env var or ticket) that alerts when anything uses it. Creates the decoy record only; its value is not returned here: copy the artifacts from the console (Tripwires) and place them. Needs the operator role and an unscoped token.",
			InputSchema: obj(map[string]any{"name": str("Name, unique in the org."), "kind": enum("Decoy kind.", "url", "api", "document", "mcp", "prompt", "rag", "env", "ticket"),
				"placement": str("Where it will be placed, for the alert."), "severity": severity, "agent_id": agentID}, "name", "kind"),
			Annotations: write, run: c.placeTripwire},
	}
}

func (c Caller) getAgent(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		AgentID string `json:"agent_id"`
	}
	if err := args(raw, &a); err != nil {
		return "", err
	}
	var agent json.RawMessage
	if err := c.get(ctx, "/api/v1/agents/"+url.PathEscape(a.AgentID), &agent); err != nil {
		return "", err
	}
	var exp []map[string]any
	if err := c.get(ctx, "/api/v1/agent-exposure", &exp); err != nil {
		return "", err
	}
	var mine any = map[string]any{"status": "NOT_ASSESSED", "note": "no signed run in the window: never a pass"}
	for _, e := range exp {
		if strings.EqualFold(fmt.Sprint(e["agent_id"]), a.AgentID) {
			mine = e
		}
	}
	return asJSON(map[string]any{"agent": agent, "exposure": mine})
}

func (c Caller) getFinding(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		FindingID string `json:"finding_id"`
	}
	if err := args(raw, &a); err != nil {
		return "", err
	}
	var all []map[string]any // shortcut: no GET /findings/{id} yet, so this reads the list; add one if orgs keep thousands
	if err := c.get(ctx, "/api/v1/findings", &all); err != nil {
		return "", err
	}
	for _, f := range all {
		if strings.EqualFold(fmt.Sprint(f["id"]), a.FindingID) {
			return asJSON(f)
		}
	}
	return "", ErrNotFound
}

func (c Caller) vulnPaths(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		MatchID string `json:"match_id"`
		pageArgs
	}
	if err := args(raw, &a); err != nil {
		return "", err
	}
	var m struct {
		Match struct {
			AgentID *string `json:"agent_id"`
		} `json:"match"`
	}
	if err := c.get(ctx, "/api/v1/vulns/matches/"+url.PathEscape(a.MatchID), &m); err != nil {
		return "", err
	}
	if m.Match.AgentID == nil { // matched inventory that no registered agent runs: no path to walk
		return paginate(nil, a.pageArgs)
	}
	var paths []map[string]any
	if err := c.get(ctx, "/api/v1/paths", &paths); err != nil {
		return "", err
	}
	return paginate(filter(paths, func(x map[string]any) bool { return eq(x, "agent_id", *m.Match.AgentID) }), a.pageArgs)
}

func (c Caller) pathVulns(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		PathID string `json:"path_id"`
	}
	if err := args(raw, &a); err != nil {
		return "", err
	}
	var p struct {
		AgentID *string `json:"agent_id"`
		CVEs    any     `json:"cves"`
	}
	if err := c.get(ctx, "/api/v1/paths/"+url.PathEscape(a.PathID), &p); err != nil {
		return "", err
	}
	matches := []map[string]any{}
	if p.AgentID != nil && *p.AgentID != "" {
		if err := c.get(ctx, "/api/v1/vulns/matches?"+vals("agent", *p.AgentID).Encode(), &matches); err != nil {
			return "", err
		}
	}
	if p.CVEs == nil {
		p.CVEs = []any{}
	}
	return asJSON(map[string]any{"path_id": a.PathID, "agent_id": p.AgentID, "cves": p.CVEs, "agent_vulnerabilities": matches})
}

func (c Caller) mitigations(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		FindingID string `json:"finding_id"`
		AgentID   string `json:"agent_id"`
	}
	if err := args(raw, &a); err != nil {
		return "", err
	}
	path := ""
	switch {
	case (a.FindingID == "") == (a.AgentID == ""):
		return "", errors.New("give exactly one of finding_id or agent_id")
	case a.FindingID != "":
		path = "/api/v1/findings/" + url.PathEscape(a.FindingID) + "/fixes"
	default:
		path = "/api/v1/agents/" + url.PathEscape(a.AgentID) + "/least-privilege"
	}
	var out json.RawMessage
	if err := c.get(ctx, path, &out); err != nil {
		return "", err
	}
	return indent(out)
}

func (c Caller) whatIf(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		FixIDs []string `json:"fix_ids"`
	}
	if err := args(raw, &a); err != nil {
		return "", err
	}
	if len(a.FixIDs) == 0 || len(a.FixIDs) > 100 {
		return "", errors.New("give 1 to 100 fix_ids")
	}
	var out json.RawMessage
	if err := c.do(ctx, http.MethodPost, "/api/v1/paths/whatif", map[string]any{"apply_fix_ids": a.FixIDs}, &out); err != nil {
		return "", err
	}
	return indent(out)
}

func (c Caller) verifyRun(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		RunID string `json:"run_id"`
	}
	if err := args(raw, &a); err != nil {
		return "", err
	}
	id := url.PathEscape(a.RunID)
	var run struct {
		ClusterID string `json:"cluster_id"`
	}
	if err := c.get(ctx, "/api/v1/runs/"+id, &run); err != nil {
		return "", err
	}
	var env evidence.Envelope
	if err := c.get(ctx, "/api/v1/runs/"+id+"/attestation", &env); errors.Is(err, ErrNotFound) {
		return "", errors.New("this run has no attestation yet (it has not completed)")
	} else if err != nil {
		return "", err
	}
	var clusters []struct {
		ID        string  `json:"id"`
		PublicKey *string `json:"public_key"`
	}
	if err := c.get(ctx, "/api/v1/clusters", &clusters); err != nil {
		return "", err
	}
	for _, cl := range clusters {
		if cl.ID != run.ClusterID || cl.PublicKey == nil {
			continue
		}
		pub, err := evidence.ParsePublicKey([]byte(*cl.PublicKey))
		if err != nil {
			return "", errors.New("the cluster's evidence key does not parse")
		}
		st, err := evidence.Verify(&env, pub)
		if err != nil {
			return "", fmt.Errorf("NOT VALID against the cluster's current runner key (a re-enrolled runner has a new key): %w", err)
		}
		return asJSON(map[string]any{"valid": true, "run_id": a.RunID, "key_id": evidence.KeyID(pub), "predicate": st.Predicate})
	}
	return "", errors.New("the run's cluster has no enrolled runner evidence key to verify against")
}

func (c Caller) requestRun(ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		AgentID     string   `json:"agent_id"`
		ScenarioIDs []string `json:"scenario_ids"`
		ChangeRef   string   `json:"change_ref"`
	}
	if err := args(raw, &a); err != nil {
		return "", err
	}
	if len(a.ScenarioIDs) == 0 {
		return "", errors.New("scenario_ids needs at least one scenario id from list_scenarios")
	}
	// the REST body names exactly these fields: no status or approval can be smuggled in
	body := map[string]any{"agent_id": a.AgentID, "scenario_ids": a.ScenarioIDs}
	if a.ChangeRef != "" {
		body["change_ref"] = a.ChangeRef
	}
	var out struct {
		RunIDs []string `json:"run_ids"`
	}
	if err := c.do(ctx, http.MethodPost, "/api/v1/runs", body, &out); err != nil {
		return "", err
	}
	return asJSON(map[string]any{"run_ids": out.RunIDs, "status": "awaiting_approval",
		"next": "Nothing runs yet. A person with the approver role must approve these runs in the Holdfast console (Approvals); follow them with get_run."})
}

func (c Caller) placeTripwire(ctx context.Context, raw json.RawMessage) (string, error) {
	var a map[string]string
	if err := args(raw, &a); err != nil {
		return "", err
	}
	var t map[string]any
	if err := c.do(ctx, http.MethodPost, "/api/v1/tripwires", a, &t); err != nil {
		return "", err
	}
	delete(t, "token") // the decoy's value: it belongs where it is planted, not in a model's context
	delete(t, "artifacts")
	t["next"] = "Copy the decoy artifacts from the Holdfast console (Tripwires) and place them; any use alerts."
	return asJSON(t)
}
