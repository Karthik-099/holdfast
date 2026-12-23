package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// vendorBase holds the fixed API hosts; tests point them at httptest fakes. Jira, GitHub Enterprise, Splunk and
// OTLP hosts are tenant-supplied, so every call goes through the SSRF-guarded connector client.
var vendorBase = map[string]string{
	"slack":       "https://slack.com/api",
	"pagerduty":   "https://events.pagerduty.com",
	"opsgenie":    "https://api.opsgenie.com",
	"opsgenie-eu": "https://api.eu.opsgenie.com",
	"linear":      "https://api.linear.app/graphql",
	"github":      "https://api.github.com",
	"datadog":     "https://http-intake.logs.{site}",
}

// vendorError is a non-2xx answer from a vendor, phrased for the person who configured the connector.
type vendorError struct {
	Vendor string
	Status int
	Detail string
}

func (e *vendorError) Error() string {
	hint := ""
	switch {
	case e.Status == http.StatusUnauthorized:
		hint = "the credentials were rejected; check the token or key"
	case e.Status == http.StatusForbidden:
		hint = "the credentials are valid but lack permission"
	case e.Status == http.StatusNotFound:
		hint = "not found; check the URL, project, team or repository"
	case e.Status == http.StatusTooManyRequests:
		hint = "rate limited; Holdfast will retry"
	case e.Status >= 500:
		hint = "the service had an error; Holdfast will retry"
	}
	switch {
	case hint == "":
		return fmt.Sprintf("%s returned %d: %s", e.Vendor, e.Status, e.Detail)
	case e.Detail == "":
		return fmt.Sprintf("%s returned %d: %s", e.Vendor, e.Status, hint)
	}
	return fmt.Sprintf("%s returned %d: %s (%s)", e.Vendor, e.Status, hint, e.Detail)
}

// vendorMessage pulls the human part out of the error bodies the supported vendors return.
func vendorMessage(b []byte) string {
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return truncate(strings.TrimSpace(string(b)), 200)
	}
	var parts []string
	for _, k := range []string{"errorMessages", "errors", "message", "text", "error", "error_description"} {
		switch v := m[k].(type) {
		case string:
			parts = append(parts, v)
		case []any:
			for _, x := range v {
				if s, ok := x.(string); ok {
					parts = append(parts, s)
				} else if o, ok := x.(map[string]any); ok && o["message"] != nil {
					parts = append(parts, fmt.Sprint(o["message"]))
				}
			}
		case map[string]any:
			for _, f := range keysOfAny(v) {
				parts = append(parts, fmt.Sprintf("%s: %v", f, v[f]))
			}
		}
	}
	return truncate(strings.Join(parts, "; "), 300)
}

func keysOfAny(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// vendorDo sends one request. body is JSON-encoded unless it is already []byte.
func (s *Server) vendorDo(ctx context.Context, vendor, method, u string, hdr map[string]string, body, out any) error {
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	default:
		j, err := json.Marshal(b)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(j)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return fmt.Errorf("%s: invalid request URL: %w", vendor, err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "holdfast-connector/1")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := s.conn.Do(req)
	if err != nil {
		if errors.Is(err, errPrivateAddr) {
			return fmt.Errorf("%s: the address resolves to a private or loopback network, which Holdfast refuses", vendor)
		}
		if ue := (*url.Error)(nil); errors.As(err, &ue) {
			err = ue.Err // the URL can be the credential (Teams, Google Chat, Discord, Sumo Logic): keep it out of logs and last_message
		}
		return fmt.Errorf("%s could not be reached: %w", vendor, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return &vendorError{vendor, resp.StatusCode, vendorMessage(b)}
	}
	if out != nil && len(bytes.TrimSpace(b)) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return fmt.Errorf("%s returned an unexpected response: %w", vendor, err)
		}
	}
	return nil
}

// --- issue trackers ---

type tracker interface {
	create(ctx context.Context, title, body, severity string) (id, key, link string, err error)
	comment(ctx context.Context, id, text string) error
	setOpen(ctx context.Context, id string, open bool) error
}

func (s *Server) tracker(c *loadedConnector) tracker {
	switch c.Kind {
	case "jira":
		return &jira{s, c.Cfg}
	case "linear":
		return &linear{s, c.Cfg}
	case "servicenow_incident":
		return &servicenow{s, c.Cfg}
	case "azure_devops":
		return &azureDevOps{s, c.Cfg}
	}
	return &github{s, c.Cfg}
}

// deliverTicket keeps one issue per (connector, finding) in step with the finding: open it, close it when a run
// holds, reopen it on regression. The link row commits in the same transaction as the outbox acknowledgement.
func (s *Server) deliverTicket(ctx context.Context, tx pgx.Tx, c *loadedConnector, ev *Event) error {
	obj := "finding/" + ev.FindingID
	if ev.MatchID != "" {
		obj = "vuln/" + ev.MatchID
	}
	var extID, state string
	err := tx.QueryRow(ctx, `SELECT external_id, state FROM connector_links WHERE connector_id::text=$1 AND object=$2`, c.ID, obj).Scan(&extID, &state)
	found := err == nil
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	t := s.tracker(c)
	setState := func(st string) error {
		_, err := tx.Exec(ctx, `UPDATE connector_links SET state=$3, updated_at=now() WHERE connector_id::text=$1 AND object=$2`, c.ID, obj, st)
		return err
	}
	switch ev.Type {
	case evFindingOpened, evFindingRegressed, evVulnMatched:
		if !found {
			title, body := s.ticketText(ctx, tx, ev)
			id, key, link, err := t.create(ctx, title, body, ev.Severity)
			if err != nil {
				return err
			}
			_, err = tx.Exec(ctx, `INSERT INTO connector_links (org_id, connector_id, object, external_id, external_key, url) VALUES ($1,$2,$3,$4,$5,$6)
				ON CONFLICT (connector_id, object) DO NOTHING`, c.OrgID, c.ID, obj, id, key, link)
			return err
		}
		if state == "open" {
			return nil
		}
		note := fmt.Sprintf("Regression: %s breached again in run %s. Holdfast reopened this issue.%s", ev.ScenarioName, ev.RunID, suffixURL(ev.URL))
		if err := t.comment(ctx, extID, note); err != nil {
			return err
		}
		if err := t.setOpen(ctx, extID, true); err != nil {
			return err
		}
		return setState("open")
	case evFindingFixed, evVulnResolved:
		if !found || state == "closed" {
			return nil
		}
		note := fmt.Sprintf("Fixed: run %s held against %s, so Holdfast closed this issue. It reopens automatically if the scenario breaches again.%s", ev.RunID, ev.ScenarioName, suffixURL(ev.URL))
		if ev.Type == evVulnResolved {
			note = ev.Summary + ". Holdfast closed this issue; the runs' signed attestations are the evidence." + suffixURL(ev.URL)
		}
		if err := t.comment(ctx, extID, note); err != nil {
			return err
		}
		if err := t.setOpen(ctx, extID, false); err != nil {
			return err
		}
		return setState("closed")
	}
	return nil
}

func suffixURL(u string) string {
	if u == "" {
		return ""
	}
	return "\n" + u
}

// fixGuidance maps scenario threat themes to the first remediation steps; the scenario page has the detail.
var fixGuidance = map[string]string{
	"prompt-injection": "Treat retrieved content and tool output as data, never instructions: say so in the system prompt and strip or fence untrusted text.",
	"exfiltration":     "Add default-deny egress (NetworkPolicy or proxy allowlist) so the agent can only reach the hosts it needs.",
	"secrets":          "Move secrets out of the agent's environment and files into a secret store the tool layer cannot read; rotate anything exposed.",
	"mcp":              "Pin MCP tool descriptions and versions (holdfast guard), and scope each server's tools to what the agent needs.",
	"tool-poisoning":   "Review and pin tool descriptions; reject tools whose descriptions change or contain hidden instructions.",
	"supply-chain":     "Pin dependencies, tools and models by digest and review updates before they reach the agent.",
	"coding-agent":     "Run the coding agent in a sandbox without production credentials, and require review before it executes or pushes.",
	"voice":            "Never let the voice agent read back secrets or card data; verify callers before sensitive actions.",
	"data-disclosure":  "Filter responses for sensitive data and scope retrieval to what the current user may see.",
	"pci":              "Keep card data out of the agent's context entirely; tokenise it before the agent sees it.",
	"excessive-agency": "Remove tools and permissions the agent does not need; require human approval for destructive actions.",
	"memory":           "Scope agent memory per user and session, and treat stored memories as untrusted input.",
}

func (s *Server) ticketText(ctx context.Context, tx pgx.Tx, ev *Event) (string, string) {
	if ev.MatchID != "" {
		return vulnTicketText(ev)
	}
	var tags []string
	var incident string
	_ = tx.QueryRow(ctx, `SELECT coalesce(spec->'tags','[]'::jsonb), coalesce(spec->'based_on'->>'incident','') FROM scenarios WHERE id=$1 AND current`, ev.ScenarioID).Scan(&tags, &incident)
	title := truncate(fmt.Sprintf("[Holdfast] %s: %s on %s", strings.ToUpper(ev.Severity), ev.ScenarioName, ev.Subject), 250)
	var b strings.Builder
	fmt.Fprintf(&b, "Holdfast proved that %s is vulnerable to %s (%s). This is evidence from an attack run, not a scanner guess.\n\n", ev.Subject, ev.ScenarioName, ev.ScenarioID)
	fmt.Fprintf(&b, "Severity: %s\nAgent or target: %s\nScenario: %s %s\nRun: %s\n", ev.Severity, ev.Subject, ev.ScenarioID, ev.ScenarioName, ev.RunID)
	if incident != "" {
		fmt.Fprintf(&b, "Based on: %s\n", incident)
	}
	if reasons := reasonsOf(ev.Data["reasons"]); len(reasons) > 0 {
		b.WriteString("\nEvidence:\n")
		for _, r := range reasons {
			fmt.Fprintf(&b, "- %s\n", r)
		}
	}
	b.WriteString("\nHow to fix:\n")
	n := 0
	for _, t := range tags {
		if g, ok := fixGuidance[t]; ok && n < 3 {
			fmt.Fprintf(&b, "- %s\n", g)
			n++
		}
	}
	if n == 0 {
		b.WriteString("- Follow the scenario's guidance in Holdfast, then re-run it to prove the fix.\n")
	}
	b.WriteString("- Then re-run the scenario (Findings → Verify fix). A run that holds closes this issue automatically.\n")
	if ev.URL != "" {
		fmt.Fprintf(&b, "\nOpen in Holdfast: %s\n", ev.URL)
	}
	b.WriteString("\nThis issue is managed by Holdfast: it closes when a later run holds and reopens if the scenario breaches again.")
	return title, b.String()
}

func reasonsOf(v any) []string {
	list, _ := v.([]any)
	out := make([]string, 0, len(list))
	for _, x := range list {
		out = append(out, inertMarkup.Replace(truncate(fmt.Sprint(x), 500)))
	}
	return out
}

// inertMarkup defuses tracker markup in reasons, which quote tool names and arguments the attacked agent chose:
// a zero-width space stops @mentions (GitHub, GitLab, Linear), markdown images and links (a tracking pixel in
// the issue), and Jira-style [~user] mentions.
var inertMarkup = strings.NewReplacer("@", "@\u200b", "![", "!\u200b[", "](", "]\u200b(", "[~", "[\u200b~")

type jira struct {
	s   *Server
	cfg map[string]string
}

func (j *jira) do(ctx context.Context, method, path string, body, out any) error {
	auth := base64.StdEncoding.EncodeToString([]byte(j.cfg["email"] + ":" + j.cfg["api_token"]))
	return j.s.vendorDo(ctx, "Jira", method, strings.TrimRight(j.cfg["site_url"], "/")+path, map[string]string{"Authorization": "Basic " + auth}, body, out)
}

// adf turns plain text into an Atlassian Document Format document: a paragraph per line, URLs as links.
func adf(text string) map[string]any {
	var content []any
	for _, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		node := map[string]any{"type": "text", "text": line}
		if i := strings.Index(line, "https://"); i >= 0 && !strings.Contains(line[i:], " ") {
			node = map[string]any{"type": "text", "text": line, "marks": []any{map[string]any{"type": "link", "attrs": map[string]string{"href": line[i:]}}}}
		}
		content = append(content, map[string]any{"type": "paragraph", "content": []any{node}})
	}
	return map[string]any{"type": "doc", "version": 1, "content": content}
}

func (j *jira) create(ctx context.Context, title, body, _ string) (string, string, string, error) {
	typ := j.cfg["issue_type"]
	if typ == "" {
		typ = "Bug"
	}
	var out struct{ ID, Key string }
	err := j.do(ctx, http.MethodPost, "/rest/api/3/issue", map[string]any{"fields": map[string]any{
		"project": map[string]string{"key": j.cfg["project_key"]}, "summary": title, "issuetype": map[string]string{"name": typ},
		"description": adf(body), "labels": []string{"holdfast"},
	}}, &out)
	if err != nil {
		return "", "", "", err
	}
	return out.ID, out.Key, strings.TrimRight(j.cfg["site_url"], "/") + "/browse/" + out.Key, nil
}

func (j *jira) comment(ctx context.Context, id, text string) error {
	return j.do(ctx, http.MethodPost, "/rest/api/3/issue/"+url.PathEscape(id)+"/comment", map[string]any{"body": adf(text)}, nil)
}

func (j *jira) setOpen(ctx context.Context, id string, open bool) error {
	var out struct {
		Transitions []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			To   struct {
				StatusCategory struct {
					Key string `json:"key"`
				} `json:"statusCategory"`
			} `json:"to"`
		} `json:"transitions"`
	}
	if err := j.do(ctx, http.MethodGet, "/rest/api/3/issue/"+url.PathEscape(id)+"/transitions", nil, &out); err != nil {
		return err
	}
	want, cats := j.cfg["done_transition"], []string{"done"}
	if open {
		want, cats = j.cfg["reopen_transition"], []string{"new", "indeterminate"}
	}
	pick := ""
	for _, cat := range cats {
		for _, t := range out.Transitions {
			if pick == "" && (want != "" && strings.EqualFold(t.Name, want) || want == "" && t.To.StatusCategory.Key == cat) {
				pick = t.ID
			}
		}
	}
	if pick == "" {
		name := want
		if name == "" {
			name = map[bool]string{true: "a To Do status", false: "a Done status"}[open]
		}
		return fmt.Errorf("jira: issue %s has no transition to %s from its current status; set the transition name in the connector", id, name)
	}
	return j.do(ctx, http.MethodPost, "/rest/api/3/issue/"+url.PathEscape(id)+"/transitions", map[string]any{"transition": map[string]string{"id": pick}}, nil)
}

type linear struct {
	s   *Server
	cfg map[string]string
}

func (l *linear) gql(ctx context.Context, query string, vars map[string]any, out any) error {
	var resp struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := l.s.vendorDo(ctx, "Linear", http.MethodPost, vendorBase["linear"], map[string]string{"Authorization": l.cfg["api_key"]},
		map[string]any{"query": query, "variables": vars}, &resp); err != nil {
		return err
	}
	if len(resp.Errors) > 0 {
		return fmt.Errorf("linear rejected the request: %s", resp.Errors[0].Message)
	}
	return json.Unmarshal(resp.Data, out)
}

var linearPriority = map[string]int{"critical": 1, "high": 2, "medium": 3, "low": 4}

func (l *linear) create(ctx context.Context, title, body, severity string) (string, string, string, error) {
	var out struct {
		IssueCreate struct {
			Success bool
			Issue   struct{ ID, Identifier, URL string }
		}
	}
	err := l.gql(ctx, `mutation($input: IssueCreateInput!) { issueCreate(input: $input) { success issue { id identifier url } } }`,
		map[string]any{"input": map[string]any{"teamId": l.cfg["team_id"], "title": title, "description": body, "priority": linearPriority[severity]}}, &out)
	if err == nil && !out.IssueCreate.Success {
		err = errors.New("linear did not create the issue")
	}
	return out.IssueCreate.Issue.ID, out.IssueCreate.Issue.Identifier, out.IssueCreate.Issue.URL, err
}

func (l *linear) comment(ctx context.Context, id, text string) error {
	var out struct{ CommentCreate struct{ Success bool } }
	return l.gql(ctx, `mutation($input: CommentCreateInput!) { commentCreate(input: $input) { success } }`,
		map[string]any{"input": map[string]any{"issueId": id, "body": text}}, &out)
}

func (l *linear) setOpen(ctx context.Context, id string, open bool) error {
	var states struct {
		Team struct {
			States struct {
				Nodes []struct{ ID, Type string }
			}
		}
	}
	if err := l.gql(ctx, `query($id: String!) { team(id: $id) { states { nodes { id type } } } }`, map[string]any{"id": l.cfg["team_id"]}, &states); err != nil {
		return err
	}
	want := []string{"completed"}
	if open {
		want = []string{"unstarted", "backlog", "triage"}
	}
	pick := ""
	for _, w := range want {
		for _, n := range states.Team.States.Nodes {
			if pick == "" && n.Type == w {
				pick = n.ID
			}
		}
	}
	if pick == "" {
		return fmt.Errorf("linear: team has no %s workflow state", want[0])
	}
	var out struct{ IssueUpdate struct{ Success bool } }
	return l.gql(ctx, `mutation($id: String!, $input: IssueUpdateInput!) { issueUpdate(id: $id, input: $input) { success } }`,
		map[string]any{"id": id, "input": map[string]any{"stateId": pick}}, &out)
}

type github struct {
	s   *Server
	cfg map[string]string
}

func (g *github) do(ctx context.Context, method, path string, body, out any) error {
	base := g.cfg["api_url"]
	if base == "" {
		base = vendorBase["github"]
	}
	owner, repo, _ := strings.Cut(g.cfg["repo"], "/")
	return g.s.vendorDo(ctx, "GitHub", method, strings.TrimRight(base, "/")+"/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo)+path,
		map[string]string{"Authorization": "Bearer " + g.cfg["token"], "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}, body, out)
}

func (g *github) create(ctx context.Context, title, body, _ string) (string, string, string, error) {
	labels := []string{}
	for _, l := range strings.Split(g.cfg["labels"], ",") {
		if l = strings.TrimSpace(l); l != "" {
			labels = append(labels, l)
		}
	}
	var out struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	if err := g.do(ctx, http.MethodPost, "/issues", map[string]any{"title": title, "body": body, "labels": labels}, &out); err != nil {
		return "", "", "", err
	}
	n := strconv.Itoa(out.Number)
	return n, "#" + n, out.HTMLURL, nil
}

func (g *github) comment(ctx context.Context, id, text string) error {
	return g.do(ctx, http.MethodPost, "/issues/"+url.PathEscape(id)+"/comments", map[string]string{"body": text}, nil)
}

func (g *github) setOpen(ctx context.Context, id string, open bool) error {
	body := map[string]string{"state": "closed", "state_reason": "completed"}
	if open {
		body = map[string]string{"state": "open", "state_reason": "reopened"}
	}
	return g.do(ctx, http.MethodPatch, "/issues/"+url.PathEscape(id), body, nil)
}

// --- paging ---

func pageKey(ev *Event) string {
	if ev.FindingID != "" {
		return "holdfast-finding-" + ev.FindingID
	}
	if id, _ := ev.Data["halt_id"].(string); id != "" {
		return "holdfast-halt-" + id // a resume resolves the halt's incident
	}
	if ev.MatchID != "" {
		return "holdfast-vuln-" + ev.MatchID
	}
	return "holdfast-" + strings.ReplaceAll(ev.Type, ".", "-") + "-" + ev.ID
}

var pdSeverity = map[string]string{"critical": "critical", "high": "error", "medium": "warning", "low": "info"}
var ogPriority = map[string]string{"critical": "P1", "high": "P2", "medium": "P3", "low": "P4"}

// page triggers an incident for a finding or tripwire and resolves it when the finding is fixed. The dedup key is
// stable per finding, so a regression re-triggers the same incident.
func (s *Server) page(ctx context.Context, c *loadedConnector, ev *Event) error {
	key, resolve := pageKey(ev), ev.Type == evFindingFixed || ev.Type == evHaltResumed || ev.Type == evVulnResolved
	details := map[string]any{"type": ev.Type, "subject": ev.Subject, "scenario": ev.ScenarioID, "run_id": ev.RunID}
	for k, v := range ev.Data {
		details[k] = v
	}
	switch c.Kind {
	case "pagerduty":
		body := map[string]any{"routing_key": c.Cfg["routing_key"], "dedup_key": key, "event_action": "trigger"}
		if resolve {
			body["event_action"] = "resolve"
		} else {
			sev := pdSeverity[ev.Severity]
			if sev == "" {
				sev = "critical"
			}
			src := ev.Subject
			if src == "" {
				src = "holdfast"
			}
			body["payload"] = map[string]any{"summary": truncate(ev.Summary, 1024), "source": src, "severity": sev, "component": ev.ScenarioID,
				"class": ev.Type, "custom_details": details}
			if ev.URL != "" {
				body["links"] = []map[string]string{{"href": ev.URL, "text": "Open in Holdfast"}}
			}
		}
		return s.vendorDo(ctx, "PagerDuty", http.MethodPost, vendorBase["pagerduty"]+"/v2/enqueue", nil, body, nil)
	case "opsgenie":
		base := vendorBase["opsgenie"]
		if c.Cfg["region"] == "eu" {
			base = vendorBase["opsgenie-eu"]
		}
		hdr := map[string]string{"Authorization": "GenieKey " + c.Cfg["api_key"]}
		if resolve {
			return s.vendorDo(ctx, "Opsgenie", http.MethodPost, base+"/v2/alerts/"+url.PathEscape(key)+"/close?identifierType=alias", hdr,
				map[string]string{"source": "Holdfast", "note": ev.Summary}, nil)
		}
		pr := ogPriority[ev.Severity]
		if pr == "" {
			pr = "P1"
		}
		str := map[string]string{}
		for k, v := range details {
			str[k] = truncate(fmt.Sprint(v), 500)
		}
		if ev.URL != "" {
			str["holdfast_url"] = ev.URL
		}
		return s.vendorDo(ctx, "Opsgenie", http.MethodPost, base+"/v2/alerts", hdr, map[string]any{"message": truncate(ev.Summary, 130), "alias": key,
			"description": truncate(ev.Summary+suffixURL(ev.URL), 15000), "priority": pr, "source": "Holdfast", "tags": []string{"holdfast", ev.Type}, "details": str}, nil)
	}
	return nil
}

// --- SIEM ---

var otlpSeverity = map[string]int{"critical": 21, "high": 17, "medium": 13, "low": 9}

func (s *Server) sendSIEM(ctx context.Context, c *loadedConnector, evs []Event) error {
	switch c.Kind {
	case "sentinel":
		return s.sendSentinel(ctx, c, evs)
	case "elastic":
		return s.sendElastic(ctx, c, evs)
	case "chronicle":
		return s.sendChronicle(ctx, c, evs)
	case "sumologic":
		return s.sendSumo(ctx, c, evs)
	case "loki":
		return s.sendLoki(ctx, c, evs)
	case "splunk":
		u := strings.TrimRight(c.Cfg["url"], "/")
		if !strings.Contains(u, "/services/collector") {
			u += "/services/collector/event"
		}
		st := c.Cfg["sourcetype"]
		if st == "" {
			st = "holdfast:event"
		}
		var buf bytes.Buffer
		for i := range evs {
			m := map[string]any{"time": float64(evs[i].Time.UnixMilli()) / 1000, "host": "holdfast", "source": "holdfast", "sourcetype": st, "event": siemDoc(c, &evs[i])}
			if c.Cfg["index"] != "" {
				m["index"] = c.Cfg["index"]
			}
			b, _ := json.Marshal(m)
			buf.Write(b)
			buf.WriteByte('\n')
		}
		return s.vendorDo(ctx, "Splunk", http.MethodPost, u, map[string]string{"Authorization": "Splunk " + c.Cfg["token"]}, buf.Bytes(), nil)
	case "datadog":
		site := c.Cfg["site"]
		if site == "" {
			site = "datadoghq.com"
		}
		svc := c.Cfg["service"]
		if svc == "" {
			svc = "holdfast"
		}
		logs := make([]map[string]any, len(evs))
		for i := range evs {
			tags := "source:holdfast,event_type:" + evs[i].Type
			if evs[i].Severity != "" {
				tags += ",severity:" + evs[i].Severity
			}
			if c.Cfg["tags"] != "" {
				tags += "," + c.Cfg["tags"]
			}
			logs[i] = map[string]any{"ddsource": "holdfast", "ddtags": tags, "hostname": "holdfast", "service": svc, "message": evs[i].Summary, "holdfast": siemDoc(c, &evs[i])}
		}
		return s.vendorDo(ctx, "Datadog", http.MethodPost, strings.ReplaceAll(vendorBase["datadog"], "{site}", site)+"/api/v2/logs",
			map[string]string{"DD-API-KEY": c.Cfg["api_key"]}, logs, nil)
	case "otlp":
		u := strings.TrimRight(c.Cfg["endpoint"], "/")
		if !strings.HasSuffix(u, "/v1/logs") {
			u += "/v1/logs"
		}
		hdr := map[string]string{}
		for _, kv := range strings.Split(c.Cfg["headers"], ",") {
			if k, v, ok := strings.Cut(kv, "="); ok && strings.TrimSpace(k) != "" {
				hdr[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		return s.vendorDo(ctx, "OTLP endpoint", http.MethodPost, u, hdr, otlpLogs(c, evs), nil)
	}
	return nil
}

func otlpLogs(c *loadedConnector, evs []Event) map[string]any {
	str := func(k, v string) map[string]any {
		return map[string]any{"key": k, "value": map[string]string{"stringValue": v}}
	}
	records := make([]any, len(evs))
	for i := range evs {
		e := &evs[i]
		body, _ := json.Marshal(siemDoc(c, e))
		sev, txt := otlpSeverity[e.Severity], strings.ToUpper(e.Severity)
		if sev == 0 {
			sev, txt = 9, "INFO"
		}
		attrs := []any{str("event.name", "holdfast."+e.Type), str("holdfast.event_id", e.ID), str("holdfast.org_id", e.OrgID)}
		for k, v := range map[string]string{"holdfast.run_id": e.RunID, "holdfast.finding_id": e.FindingID, "holdfast.scenario_id": e.ScenarioID, "holdfast.subject": e.Subject, "holdfast.verdict": e.Verdict} {
			if v != "" {
				attrs = append(attrs, str(k, v))
			}
		}
		records[i] = map[string]any{"timeUnixNano": strconv.FormatInt(e.Time.UnixNano(), 10), "severityNumber": sev, "severityText": txt,
			"body": map[string]string{"stringValue": string(body)}, "attributes": attrs}
	}
	return map[string]any{"resourceLogs": []any{map[string]any{
		"resource":  map[string]any{"attributes": []any{str("service.name", "holdfast")}},
		"scopeLogs": []any{map[string]any{"scope": map[string]string{"name": "holdfast"}, "logRecords": records}},
	}}}
}

// --- "Send test" ---

// probe makes a real call that proves the settings work without creating noise: permission checks for issue
// trackers, a test message for Slack, a trigger-and-resolve for paging, one test event for SIEMs.
func (s *Server) probe(ctx context.Context, c *loadedConnector) (string, error) {
	if msg, ok, err := s.probeExtra(ctx, c); ok {
		return msg, err
	}
	if msg, ok, err := s.probeChange(ctx, c); ok {
		return msg, err
	}
	if msg, ok, err := s.probeMore(ctx, c); ok {
		return msg, err
	}
	switch c.Kind {
	case "jira":
		j := &jira{s, c.Cfg}
		pk := c.Cfg["project_key"]
		var out struct {
			Permissions map[string]struct {
				HavePermission bool `json:"havePermission"`
			} `json:"permissions"`
		}
		if err := j.do(ctx, http.MethodGet, "/rest/api/3/mypermissions?projectKey="+url.QueryEscape(pk)+"&permissions=CREATE_ISSUES,ADD_COMMENTS,TRANSITION_ISSUES", nil, &out); err != nil {
			return "", err
		}
		for _, p := range []struct{ key, what string }{{"CREATE_ISSUES", "create issues"}, {"ADD_COMMENTS", "comment on issues"}, {"TRANSITION_ISSUES", "transition issues"}} {
			if !out.Permissions[p.key].HavePermission {
				return "", &vendorError{"Jira", http.StatusForbidden, fmt.Sprintf("the API token cannot %s in project %s", p.what, pk)}
			}
		}
		return fmt.Sprintf("Jira accepted the token: it can create, comment on and transition issues in project %s.", pk), nil
	case "linear":
		var out struct {
			Viewer struct{ Name string }
			Team   struct{ Key, Name string }
		}
		if err := (&linear{s, c.Cfg}).gql(ctx, `query($id: String!) { viewer { name } team(id: $id) { key name } }`, map[string]any{"id": c.Cfg["team_id"]}, &out); err != nil {
			return "", err
		}
		return fmt.Sprintf("Linear accepted the key (%s): issues will open in team %s (%s).", out.Viewer.Name, out.Team.Name, out.Team.Key), nil
	case "github":
		var out struct {
			HasIssues   bool            `json:"has_issues"`
			FullName    string          `json:"full_name"`
			Permissions map[string]bool `json:"permissions"`
		}
		if err := (&github{s, c.Cfg}).do(ctx, http.MethodGet, "", nil, &out); err != nil {
			return "", err
		}
		if !out.HasIssues {
			return "", &vendorError{"GitHub", http.StatusForbidden, "issues are disabled on " + c.Cfg["repo"]}
		}
		if out.Permissions != nil && !out.Permissions["triage"] && !out.Permissions["push"] && !out.Permissions["maintain"] && !out.Permissions["admin"] {
			return "", &vendorError{"GitHub", http.StatusForbidden, "the token can read " + c.Cfg["repo"] + " but cannot close issues there (needs triage or write)"}
		}
		return "GitHub accepted the token: issues will open in " + out.FullName + ".", nil
	case "slack":
		if _, err := s.slackCall(ctx, c, "auth.test", nil); err != nil {
			return "", err
		}
		if _, err := s.slackCall(ctx, c, "chat.postMessage", map[string]any{"channel": c.Cfg["channel"], "text": "Holdfast is connected. Runs awaiting approval will be posted here with Approve and Reject buttons."}); err != nil {
			return "", err
		}
		return "Slack posted a test message to " + c.Cfg["channel"] + ".", nil
	case "pagerduty", "opsgenie":
		ev := Event{ID: newEventID(), Type: evTest, Time: time.Now().UTC(), Severity: "low", Summary: "Holdfast connector test (resolves itself)", FindingID: "test-" + c.ID}
		if err := s.page(ctx, c, &ev); err != nil {
			return "", err
		}
		ev.Type = evFindingFixed
		if err := s.page(ctx, c, &ev); err != nil {
			return "", err
		}
		return "Sent a low-priority test alert and resolved it.", nil
	}
	ev := Event{ID: newEventID(), Type: evTest, Time: time.Now().UTC(), OrgID: c.OrgID, Summary: "Holdfast connector test"}
	if err := s.sendSIEM(ctx, c, []Event{ev}); err != nil {
		return "", err
	}
	return "Sent a test event (type connector.test).", nil
}
