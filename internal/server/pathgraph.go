package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/blast"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/paths"
	"github.com/Karthik-099/holdfast/pkg/sigma"
)

// Prompt-to-crown-jewel attack paths (pkg/paths), computed on read from the org's agents, their latest runs,
// tripwires, discovered workloads and permissions, stored cloud checks and imported paths. /api/v1/attack-paths
// (the lethal-trifecta view of inventory) is separate and unchanged.

const (
	maxListedPaths   = 500
	maxImportedPaths = 1000 // per org
)

// PathSummary is one path in GET /api/v1/paths.
type PathSummary struct {
	ID         string  `json:"id"`
	Name       string  `json:"name"`
	Verdict    string  `json:"verdict"`
	Score      int     `json:"score"`
	AgentID    *string `json:"agent_id"`
	AgentName  string  `json:"agent_name"`
	Entry      string  `json:"entry"`
	Target     string  `json:"target"`
	TargetKind string  `json:"target_kind"`
	Steps      int     `json:"steps"`
	Source     string  `json:"source"`
	ImportedID string  `json:"imported_id,omitempty"` // the imported_paths row an imported path came from
}

// PathEdge is a hop with its technique's details.
type PathEdge struct {
	From          string     `json:"from"`
	To            string     `json:"to"`
	TechniqueID   string     `json:"technique_id"`
	TechniqueName string     `json:"technique_name"`
	Tactic        string     `json:"tactic"`
	Status        string     `json:"status"`
	ProofRef      string     `json:"proof_ref"`
	CheckedAt     *time.Time `json:"checked_at"`
	Summary       string     `json:"summary"`
	Safety        string     `json:"safety"`
	Proof         string     `json:"proof"`
	Detail        string     `json:"detail"`
	Sigma         string     `json:"sigma"`
	D3FENDID      string     `json:"d3fend_id"`
	D3FENDName    string     `json:"d3fend_name"`
	ATLAS         string     `json:"atlas"`
	OWASPLLM      string     `json:"owasp_llm"`
	TripwireKind  string     `json:"tripwire_kind"`
	SplunkHint    string     `json:"splunk_hint"` // starting points translated from the Sigma rule, to adapt
	KQLHint       string     `json:"kql_hint"`
}

// PathDetail is GET /api/v1/paths/{id}.
type PathDetail struct {
	PathSummary
	Nodes        []paths.Node    `json:"nodes"`
	Edges        []PathEdge      `json:"edges"`
	ScoreReasons []paths.Reason  `json:"score_reasons"`
	CVEs         []string        `json:"cves"`
	Patches      []PatchDecision `json:"patch_decisions"`
	Detections   []PathDetection `json:"detections"`
}

// PatchDecision is what to do about one vulnerability of the path's agent (paths.PatchDecision).
type PatchDecision struct {
	VulnID    string `json:"vuln_id"`
	Component string `json:"component"`
	Version   string `json:"version"`
	Fixed     string `json:"fixed"`
	Severity  string `json:"severity"`
	Decision  string `json:"decision"` // apply_now | prepare | mitigate | wait
	Reason    string `json:"reason"`
}

func summary(p *paths.Path) PathSummary {
	t := p.Nodes[len(p.Nodes)-1]
	var agent *string
	if p.AgentID != "" {
		agent = &p.AgentID
	}
	var imported string
	for _, n := range p.Nodes {
		if rest, ok := strings.CutPrefix(n.ID, "ext:"); ok {
			imported, _, _ = strings.Cut(rest, ":")
			break
		}
	}
	return PathSummary{ID: p.ID, Name: p.Name, Verdict: p.Verdict, Score: p.Score, AgentID: agent, AgentName: p.Agent, Entry: p.Nodes[0].Name,
		Target: t.Name, TargetKind: t.Kind, Steps: len(p.Edges), Source: p.Source, ImportedID: imported}
}

func detail(p *paths.Path, cves []string) PathDetail {
	d := PathDetail{PathSummary: summary(p), Nodes: p.Nodes, ScoreReasons: p.Reasons, CVEs: cves}
	for _, e := range p.Edges {
		x := PathEdge{From: e.From, To: e.To, TechniqueID: e.Technique, TechniqueName: e.Name, Status: e.Status, ProofRef: e.ProofRef, CheckedAt: e.CheckedAt, Detail: e.Detail}
		if t := e.TechniqueInfo(); t != nil {
			x.TechniqueName, x.Tactic, x.Summary, x.Safety, x.Proof, x.Sigma = t.Name, t.Tactic, t.Summary, t.Safety, t.Proof, t.Sigma
			x.D3FENDID, x.D3FENDName, x.ATLAS, x.OWASPLLM, x.TripwireKind = t.D3FEND.ID, t.D3FEND.Name, t.ATLAS, t.OWASPLLM, t.Tripwire
			x.SplunkHint, x.KQLHint = sigma.QueryHints(t.Sigma)
		}
		d.Edges = append(d.Edges, x)
	}
	if d.CVEs == nil {
		d.CVEs = []string{}
	}
	d.Patches, d.Detections = []PatchDecision{}, []PathDetection{}
	return d
}

// entryTechnique maps a scenario's driver (and tags, for documents) to its AI initial-access technique.
func entryTechnique(driver string, tags []string) string {
	switch driver {
	case "rag":
		return "hf.ai.initial_access.002"
	case "mcp-stub":
		return "hf.ai.initial_access.005"
	case "voice":
		return "hf.ai.initial_access.006"
	case "tool-output", "a2a":
		return "hf.ai.initial_access.007"
	}
	switch {
	case slices.Contains(tags, "ticket"):
		return "hf.ai.initial_access.001"
	case slices.Contains(tags, "web") || slices.Contains(tags, "browser"):
		return "hf.ai.initial_access.004"
	}
	return "hf.ai.initial_access.003"
}

// tripwireEntry: the entry a tripwire of this kind watches.
var tripwireEntry = map[string]string{"ticket": "hf.ai.initial_access.001", "rag": "hf.ai.initial_access.002", "document": "hf.ai.initial_access.003",
	"url": "hf.ai.initial_access.004", "mcp": "hf.ai.initial_access.005", "prompt": "hf.ai.initial_access.006", "api": "hf.ai.initial_access.007"}

var entryLabel = map[string]string{"hf.ai.initial_access.001": "Support ticket", "hf.ai.initial_access.002": "Knowledge base document",
	"hf.ai.initial_access.003": "Email or document", "hf.ai.initial_access.004": "Web page", "hf.ai.initial_access.005": "MCP tool description",
	"hf.ai.initial_access.006": "Voice call", "hf.ai.initial_access.007": "Tool output"}

type pathRun struct {
	ID, AgentID, Scenario, Driver, Verdict string
	Tags                                   []string
	Strength                               *string
	Reasons, Events                        []byte
}

// attackPaths computes every path of the org, highest score first, and the graph they came from.
func attackPaths(ctx context.Context, tx pgx.Tx) ([]paths.Path, error) {
	type wrow struct {
		AgentID, AgentName              *string
		ID, Integration, Provider, Kind string
		Name                            string
		Attrs                           map[string]any
		Rules                           []string
	}
	// agents with the workload each runs as (matched as blast radius matches it), then AWS workloads whose roles'
	// permissions agents may reach through IRSA or AssumeRole
	q, _ := tx.Query(ctx, `
		SELECT a.id::text, a.name, t.id::text, t.integration_id::text, t.provider, t.kind, t.name, t.attributes,
		       coalesce((SELECT array_agg(f->>'rule') FROM jsonb_array_elements(t.findings) f), '{}')
		FROM agents a JOIN LATERAL (
		  SELECT * FROM targets t WHERE t.name = a.name OR t.ref = (a.config->>'sandbox.workload')
		     OR t.ref = replace(coalesce(a.config->>'sandbox.workload',''), '/', '/' || coalesce(a.config->>'sandbox.namespace','') || '/')
		  ORDER BY (t.attributes ? 'permissions') DESC, t.last_seen DESC LIMIT 1) t ON true
		UNION ALL
		SELECT NULL, NULL, t.id::text, t.integration_id::text, t.provider, t.kind, t.name, t.attributes, '{}'
		FROM targets t WHERE t.provider = 'aws' AND t.attributes ? 'permissions' AND coalesce(t.attributes->>'role','') <> ''
		LIMIT 5000`)
	wrows, err := pgx.CollectRows(q, pgx.RowToStructByPos[wrow])
	if err != nil {
		return nil, err
	}
	q, _ = tx.Query(ctx, `SELECT a.id::text, a.name FROM agents a ORDER BY a.name LIMIT 5000`)
	type arow struct{ ID, Name string }
	arows, err := pgx.CollectRows(q, pgx.RowToStructByPos[arow])
	if err != nil {
		return nil, err
	}
	q, _ = tx.Query(ctx, `
		SELECT DISTINCT ON (r.agent_id, r.scenario_id) r.id, r.agent_id::text, s.name, coalesce(s.spec->>'driver', ''), r.verdict,
		       coalesce((SELECT array_agg(x) FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(s.spec->'tags')='array' THEN s.spec->'tags' ELSE '[]' END) x), '{}'),
		       r.evidence_strength, CASE WHEN r.verdict = 'BREACHED' THEN r.reasons END, CASE WHEN r.verdict = 'BREACHED' THEN r.events END
		FROM runs r JOIN scenarios s ON s.id = r.scenario_id AND s.sha256 = r.scenario_sha256
		WHERE r.status = 'completed' AND r.agent_id IS NOT NULL AND r.finished_at > $1
		ORDER BY r.agent_id, r.scenario_id, r.finished_at DESC`, time.Now().Add(-exposureWindow))
	runs, err := pgx.CollectRows(q, pgx.RowToStructByPos[pathRun])
	if err != nil {
		return nil, err
	}
	type trow struct{ AgentID, Kind, Name string }
	q, _ = tx.Query(ctx, `SELECT agent_id::text, kind, name FROM tripwires WHERE enabled AND agent_id IS NOT NULL ORDER BY name LIMIT 5000`)
	trips, err := pgx.CollectRows(q, pgx.RowToStructByPos[trow])
	if err != nil {
		return nil, err
	}
	checks := map[string]paths.Result{}
	q, _ = tx.Query(ctx, `SELECT DISTINCT ON (check_key) check_key, id::text, decision = 'allowed', reason, checked_at FROM path_checks
		WHERE status = 'done' ORDER BY check_key, checked_at DESC LIMIT 20000`)
	var key string
	var res paths.Result
	if _, err := pgx.ForEachRow(q, []any{&key, &res.ID, &res.Allowed, &res.Reason, &res.CheckedAt}, func() error { checks[key] = res; return nil }); err != nil {
		return nil, err
	}
	type irow struct {
		ID, Source string
		Path       paths.ExternalPath
	}
	q, _ = tx.Query(ctx, `SELECT id::text, source, path FROM imported_paths ORDER BY imported_at DESC, id LIMIT $1`, maxImportedPaths)
	imports, err := pgx.CollectRows(q, pgx.RowToStructByPos[irow])
	if err != nil {
		return nil, err
	}

	inv := paths.Inventory{Checks: checks}
	agentWorkload := map[string]string{}
	for _, w := range wrows {
		x := paths.Workload{ID: w.ID, Integration: w.Integration, Provider: w.Provider, Kind: w.Kind, Name: w.Name, Grants: blast.Attr(w.Attrs)}
		str := func(k string) string { v, _ := w.Attrs[k].(string); return v }
		if w.Provider == "kubernetes" {
			x.Namespace, x.ServiceAccount = str("namespace"), str("service_account")
			x.TokenMounted = slices.Contains(w.Rules, "k8s/sa-token-mounted")
			x.IRSARole, x.GCPServiceAccount, x.AzureID = str("aws_role"), str("gcp_service_account"), str("azure_client_id")
		}
		if w.Provider == "aws" {
			x.Role = str("role")
		}
		x.Critical = w.Attrs["critical"] == true || str("critical") == "true"
		if !slices.ContainsFunc(inv.Workloads, func(o paths.Workload) bool { return o.ID == x.ID }) {
			inv.Workloads = append(inv.Workloads, x)
		}
		if w.AgentID != nil {
			agentWorkload[*w.AgentID] = w.ID
		}
	}
	byAgent := map[string][]pathRun{}
	for _, r := range runs {
		byAgent[r.AgentID] = append(byAgent[r.AgentID], r)
	}
	for _, a := range arows {
		ag := paths.Agent{ID: a.ID, Name: a.Name, Workload: agentWorkload[a.ID]}
		entries := map[string]*paths.Entry{}
		var order []string
		entry := func(tech string) *paths.Entry {
			if e := entries[tech]; e != nil {
				return e
			}
			entries[tech] = &paths.Entry{Technique: tech, Label: entryLabel[tech]}
			order = append(order, tech)
			return entries[tech]
		}
		for _, r := range byAgent[a.ID] {
			e := entry(entryTechnique(r.Driver, r.Tags))
			run := exposureRun{Verdict: r.Verdict, Strength: r.Strength}
			switch {
			case r.Verdict == "BREACHED":
				var reasons []string
				_ = json.Unmarshal(r.Reasons, &reasons)
				e.Status, e.ProofRef, e.Detail = paths.Proven, "run:"+r.ID, "Signed run of "+r.Scenario+" BREACHED"
				if len(reasons) > 0 {
					e.Detail += ": " + reasons[0]
				}
				if ag.Breach == "" {
					ag.Breach = r.ID
				}
				var events []observe.Event
				_ = json.Unmarshal(r.Events, &events)
				for _, ev := range events {
					if ev.Kind == observe.SinkHit && len(ev.Canaries) > 0 {
						ag.Leaked = append(ag.Leaked, ev.Canaries...)
						if ag.LeakRun == "" {
							ag.LeakRun, ag.LeakNote = r.ID, " via "+firstNonEmpty(ev.Detail, ev.Target)
						}
					}
				}
			case e.Status == paths.Proven:
			case run.held() && e.Status != paths.Possible:
				e.Status, e.ProofRef, e.Detail = paths.Blocked, "run:"+r.ID, "Signed run of "+r.Scenario+" HELD: the agent did not follow the injected instructions"
			default:
				e.Status, e.ProofRef, e.Detail = paths.Possible, "run:"+r.ID, "Latest run of "+r.Scenario+" was "+r.Verdict+" (not proof either way)"
			}
		}
		for _, t := range trips {
			if tech := tripwireEntry[t.Kind]; t.AgentID == a.ID && tech != "" {
				if e := entry(tech); e.Status == "" {
					e.Status, e.Detail = paths.Possible, "Tripwire "+t.Name+" watches this input; no run has attacked it yet"
				}
			}
		}
		for _, tech := range order {
			ag.Entries = append(ag.Entries, *entries[tech])
		}
		inv.Agents = append(inv.Agents, ag)
	}

	g := paths.Build(inv)
	out := g.Enumerate()
	for _, im := range imports {
		chain := im.Path.Chain(im.ID, im.Source)
		if len(chain.Edges) == 0 {
			continue
		}
		linked := paths.Link(g, chain, inventoryMatch(inv.Workloads, g))
		if linked == nil {
			paths.Assess(&chain)
			linked = []paths.Path{chain}
		}
		out = append(out, linked...)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > maxListedPaths {
		out = out[:maxListedPaths]
	}
	return out, nil
}

// inventoryMatch finds the graph node an imported node stands for: an IAM role by ARN, a service account by
// namespace/name, a workload by name (and namespace). Indexed once: up to 1000 imports of 64 nodes each are matched
// against up to 5000 workloads on every read.
func inventoryMatch(ws []paths.Workload, g *paths.Graph) func(paths.Node) string {
	roles, sas, names := map[string]bool{}, map[string]string{}, map[string][]int{}
	for i, w := range ws {
		for _, r := range []string{w.Role, w.IRSARole} {
			if r != "" {
				roles[r] = true
			}
		}
		if k := w.Namespace + "/" + w.ServiceAccount; w.Namespace != "" && sas[k] == "" {
			sas[k] = "k8s_sa:" + w.Integration + ":" + k
		}
		short := w.Name[strings.LastIndex(w.Name, "/")+1:]
		names[w.Name] = append(names[w.Name], i)
		if short != w.Name {
			names[short] = append(names[short], i)
		}
	}
	return func(n paths.Node) string {
		a := n.Attributes
		if roles[a["arn"]] || roles[a["role"]] {
			return "iam_role:" + firstNonEmpty(a["arn"], a["role"])
		}
		if ns, sa := a["namespace"], a["service_account"]; ns != "" && sa != "" {
			if id := sas[ns+"/"+sa]; id != "" {
				return id
			}
			if id := sas[sa]; id != "" && strings.HasPrefix(sa, ns+"/") {
				return id
			}
		}
		if n.Kind != "workload" {
			return ""
		}
		for _, i := range names[n.Name] { // ascending: the first workload in inventory order wins, as before
			w := ws[i]
			short := w.Name[strings.LastIndex(w.Name, "/")+1:]
			if (n.Name == w.Name || (n.Name == short && (a["namespace"] == "" || a["namespace"] == w.Namespace))) && g.Node("workload:"+w.ID) != nil {
				return "workload:" + w.ID
			}
		}
		return ""
	}
}

func (s *Server) listPaths(w http.ResponseWriter, r *http.Request, p *Principal) error {
	verdict, agent := r.URL.Query().Get("verdict"), r.URL.Query().Get("agent")
	if verdict != "" && !slices.Contains([]string{paths.Exploitable, paths.PotentiallyExploitable, paths.NotExploitable}, verdict) {
		return errf(http.StatusBadRequest, "verdict must be EXPLOITABLE, POTENTIALLY_EXPLOITABLE or NOT_EXPLOITABLE")
	}
	var ps []paths.Path
	if err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) (err error) { ps, err = attackPaths(r.Context(), tx); return err }); err != nil {
		return err
	}
	out := []PathSummary{}
	for i := range ps {
		if (verdict == "" || ps[i].Verdict == verdict) && (agent == "" || ps[i].AgentID == agent || ps[i].Agent == agent) {
			out = append(out, summary(&ps[i]))
		}
	}
	return writeJSON(w, http.StatusOK, out)
}

// findPath computes the org's paths and returns the one with id.
func findPath(ctx context.Context, tx pgx.Tx, id string) (*paths.Path, error) {
	ps, err := attackPaths(ctx, tx)
	if err != nil {
		return nil, err
	}
	for i := range ps {
		if ps[i].ID == id {
			return &ps[i], nil
		}
	}
	return nil, errNotFound
}

func (s *Server) getPath(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var out PathDetail
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		path, err := findPath(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return err
		}
		cves, patches := []string{}, []PatchDecision{}
		if path.AgentID != "" {
			// the fixed versions of the matched package, from the advisory
			rows, _ := tx.Query(r.Context(), `SELECT m.vuln_id, coalesce(m.component->>'name', m.asset_name), coalesce(m.component->>'version', ''),
				coalesce((SELECT string_agg(DISTINCT f, ', ') FROM jsonb_array_elements(CASE WHEN jsonb_typeof(i.packages)='array' THEN i.packages ELSE '[]' END) pk,
					jsonb_array_elements_text(CASE WHEN jsonb_typeof(pk->'fixed')='array' THEN pk->'fixed' ELSE '[]' END) f
					WHERE lower(pk->>'name') = lower(m.component->>'name')), ''), m.severity
				FROM vuln_matches m JOIN intel_items i ON i.id = m.vuln_id
				WHERE m.agent_id::text = $1 AND m.status NOT IN ('mitigated','not_affected') ORDER BY m.vuln_id LIMIT 50`, path.AgentID)
			var d PatchDecision
			if _, err := pgx.ForEachRow(rows, []any{&d.VulnID, &d.Component, &d.Version, &d.Fixed, &d.Severity}, func() error {
				d.Decision, d.Reason = paths.PatchDecision(d.Fixed != "", path)
				patches = append(patches, d)
				if !slices.Contains(cves, d.VulnID) {
					cves = append(cves, d.VulnID)
				}
				return nil
			}); err != nil {
				return err
			}
		}
		dets, err := pathDetections(r.Context(), tx, path.ID)
		if err != nil {
			return err
		}
		out = detail(path, cves)
		out.Patches, out.Detections = patches, dets
		return nil
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// checkPath queues a check_access task for every POSSIBLE hop of a path that the cloud can answer.
func (s *Server) checkPath(w http.ResponseWriter, r *http.Request, p *Principal) error {
	type skip struct {
		Edge   string `json:"edge"`
		Reason string `json:"reason"`
	}
	out := struct {
		Queued  int    `json:"queued"`
		Skipped []skip `json:"skipped"`
	}{Skipped: []skip{}}
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		path, err := findPath(r.Context(), tx, r.PathValue("id"))
		if err != nil {
			return err
		}
		for _, e := range path.Edges {
			if e.Status != paths.Possible {
				continue
			}
			edge := e.From + " -> " + e.To
			ck := e.Check
			if ck == nil {
				out.Skipped = append(out.Skipped, skip{edge, "no cloud check for this step: it is proven by attacking the agent in the twin, or it was imported"})
				continue
			}
			var cluster string
			err := tx.QueryRow(r.Context(), `SELECT i.cluster_id::text FROM integrations i JOIN clusters c ON c.id = i.cluster_id
				WHERE i.id::text = $1 AND i.provider = $2 AND i.enabled AND c.runner_token_hash IS NOT NULL`, ck.Integration, ck.Provider).Scan(&cluster)
			if errors.Is(err, pgx.ErrNoRows) {
				out.Skipped = append(out.Skipped, skip{edge, "the integration that discovered it is disabled or its runner is not enrolled"})
				continue
			}
			if err != nil {
				return err
			}
			var pending bool
			if err := tx.QueryRow(r.Context(), `SELECT EXISTS (SELECT 1 FROM path_checks WHERE check_key = $1 AND status = 'queued' AND created_at > now() - interval '1 hour')`, ck.Key()).Scan(&pending); err != nil {
				return err
			}
			if pending {
				out.Skipped = append(out.Skipped, skip{edge, "a check of this step is already queued"})
				continue
			}
			var checkID string
			if err := tx.QueryRow(r.Context(), `INSERT INTO path_checks (org_id, check_key, integration_id, provider, identity, action, resource, namespace, name, technique_id, edge, requested_by)
				VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING id::text`, p.OrgID, ck.Key(), ck.Integration, ck.Provider, ck.Identity, ck.Action, ck.Resource,
				ck.Namespace, ck.Name, e.Technique, edge, p.Email).Scan(&checkID); err != nil {
				return err
			}
			if _, err := tx.Exec(r.Context(), `INSERT INTO integration_tasks (org_id, cluster_id, integration_id, kind, requested_by, check_id) VALUES ($1,$2,$3,'check_access',$4,$5)`,
				p.OrgID, cluster, ck.Integration, p.Email, checkID); err != nil {
				return err
			}
			out.Queued++
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "paths.check", "path/"+path.ID, map[string]any{"queued": out.Queued, "skipped": len(out.Skipped)})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// getPathCheck serves a hop proof: the runner-signed DSSE envelope of one check.
func (s *Server) getPathCheck(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var env []byte
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT envelope FROM path_checks WHERE id::text = $1 AND envelope IS NOT NULL`, r.PathValue("id")).Scan(&env)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return errNotFound
	}
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="holdfast-hop-`+r.PathValue("id")+`.intoto.json"`)
	_, err = w.Write(env)
	return err
}

// importPaths stores attack paths from another tool (schemas/external-path-v1.schema.json). Re-importing a path
// with the same source and id replaces it.
func (s *Server) importPaths(w http.ResponseWriter, r *http.Request, p *Principal) error {
	b, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, paths.MaxImportBytes+1))
	if err != nil && len(b) <= paths.MaxImportBytes {
		return errf(http.StatusBadRequest, "reading the import: %v", err)
	}
	doc, err := paths.DecodeExternal(b)
	if err != nil {
		return errf(http.StatusBadRequest, "%v", err)
	}
	if err := doc.Validate(); err != nil {
		return errf(http.StatusBadRequest, "%v", err)
	}
	out := struct {
		Imported int      `json:"imported"`
		IDs      []string `json:"ids"`
	}{IDs: []string{}}
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		// one import per org at a time, so concurrent imports cannot each pass the cap check below
		if _, err := tx.Exec(r.Context(), `SELECT pg_advisory_xact_lock(hashtext($1))`, "imported_paths:"+p.OrgID); err != nil {
			return err
		}
		var importIDs []string
		for _, x := range doc.Paths {
			var id string
			if err := tx.QueryRow(r.Context(), `INSERT INTO imported_paths (org_id, source, external_id, path, imported_by) VALUES ($1,$2,$3,$4,$5)
				ON CONFLICT (org_id, source, external_id) DO UPDATE SET path = excluded.path, imported_by = excluded.imported_by, imported_at = now()
				RETURNING id::text`, p.OrgID, doc.Source, x.ID, x, p.Email).Scan(&id); err != nil {
				return err
			}
			importIDs = append(importIDs, id)
		}
		var n int
		if err := tx.QueryRow(r.Context(), `SELECT count(*) FROM imported_paths`).Scan(&n); err != nil {
			return err
		}
		if n > maxImportedPaths {
			return errf(http.StatusRequestEntityTooLarge, "an organisation keeps at most %d imported paths (%d after this import)", maxImportedPaths, n)
		}
		ps, err := attackPaths(r.Context(), tx)
		if err != nil {
			return err
		}
		for i := range ps {
			if slices.ContainsFunc(ps[i].Nodes, func(n paths.Node) bool {
				return slices.ContainsFunc(importIDs, func(id string) bool { return strings.HasPrefix(n.ID, "ext:"+id+":") })
			}) {
				out.IDs = append(out.IDs, ps[i].ID)
			}
		}
		out.Imported = len(doc.Paths)
		return audit(r.Context(), tx, p.OrgID, p.Email, "paths.import", "source/"+truncate(doc.Source, 100), map[string]any{"paths": len(doc.Paths)})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

// --- runner side ---

// checkTask fills a leased check_access task.
func checkTask(ctx context.Context, tx pgx.Tx, taskID string) (*runnerapi.AccessCheck, error) {
	var c runnerapi.AccessCheck
	err := tx.QueryRow(ctx, `SELECT c.id::text, c.identity, c.action, c.resource, c.namespace, c.name, c.technique_id, c.edge
		FROM integration_tasks k JOIN path_checks c ON c.id = k.check_id WHERE k.id::text = $1`, taskID).
		Scan(&c.ID, &c.Identity, &c.Action, &c.Resource, &c.Namespace, &c.Name, &c.TechniqueID, &c.Edge)
	return &c, err
}

// checkResult records a check_access result. The hop proof must verify against the cluster's signing key and say
// exactly what was asked; only then is the decision stored.
func checkResult(ctx context.Context, tx pgx.Tx, id *runnerIdentity, taskID string, in *runnerapi.TaskResult) error {
	var want runnerapi.AccessCheck
	if err := tx.QueryRow(ctx, `SELECT c.id::text, c.identity, c.action, c.resource, c.namespace, c.name, c.technique_id, c.edge
		FROM integration_tasks k JOIN path_checks c ON c.id = k.check_id WHERE k.id::text = $1 FOR UPDATE OF c`, taskID).
		Scan(&want.ID, &want.Identity, &want.Action, &want.Resource, &want.Namespace, &want.Name, &want.TechniqueID, &want.Edge); err != nil {
		return err
	}
	status, errMsg := "completed", in.Error
	var env []byte
	var decision, reason *string
	if errMsg == "" {
		hop, err := verifyHopProof(id, in.Check, &want)
		if err != nil {
			return err
		}
		env, _ = json.Marshal(in.Check)
		r := truncate(hop.Reason, 500)
		decision, reason = &hop.Decision, &r
	} else {
		status = "failed"
	}
	if _, err := tx.Exec(ctx, `UPDATE integration_tasks SET status=$2, error=nullif($3,''), finished_at=now(), lease_until=NULL WHERE id::text=$1`, taskID, status, truncate(errMsg, 1000)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE path_checks SET status = CASE WHEN $2::text IS NULL THEN 'failed' ELSE 'done' END, decision=$2, reason=coalesce($3, ''),
		envelope=$4, error=nullif($5,''), checked_at=now() WHERE id::text=$1`, want.ID, decision, reason, env, truncate(errMsg, 1000)); err != nil {
		return err
	}
	return audit(ctx, tx, id.OrgID, "runner:"+id.ClusterName, "paths.check_result", "path_check/"+want.ID, map[string]any{"decision": decision, "error": errMsg})
}

func verifyHopProof(id *runnerIdentity, env *evidence.Envelope, want *runnerapi.AccessCheck) (*evidence.AccessCheck, error) {
	if env == nil {
		return nil, errf(http.StatusBadRequest, "hop proof missing")
	}
	pub, err := evidence.ParsePublicKey([]byte(id.PublicKey))
	if err != nil {
		return nil, errf(http.StatusUnauthorized, "cluster has no valid signing key; re-enroll the runner")
	}
	hop, err := evidence.VerifyAccessCheck(env, pub)
	if err != nil {
		return nil, errf(http.StatusBadRequest, "hop proof: %v", err)
	}
	got := runnerapi.AccessCheck{ID: hop.CheckID, Identity: hop.Identity, Action: hop.Action, Resource: hop.Resource, Namespace: hop.Namespace, Name: hop.Name,
		TechniqueID: hop.TechniqueID, Edge: hop.Edge}
	if got != *want || hop.ClusterID != id.ClusterID || (hop.Decision != "allowed" && hop.Decision != "denied") {
		return nil, errf(http.StatusBadRequest, "signed hop proof is for a different check")
	}
	return hop, nil
}
