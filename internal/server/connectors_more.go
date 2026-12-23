package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Google Chat and Discord (notify, through incoming webhooks), Azure DevOps work items (ticketing), and Sumo Logic
// and Grafana Loki (SIEM). Every call goes through vendorDo and so through the SSRF-guarded connector client.

func init() {
	audit := connField{Key: "audit", Label: "Include audit log", Options: []string{"true", "false"}}
	format := connField{Key: "format", Label: "Event format", Options: []string{"holdfast", "ocsf"}, Help: "ocsf: run and finding events as OCSF 1.3.0 Detection Findings (class 2004); other events keep the Holdfast schema"}
	connKinds = append(connKinds,
		connKind{Kind: "google_chat", Category: "notify", Label: "Google Chat", Help: "Posts findings at or above the severity, regressions, fixes, tripwires and runs awaiting approval to a Google Chat space through an incoming webhook.", Fields: []connField{
			{Key: "url", Label: "Webhook URL", Secret: true, Required: true, Placeholder: "https://chat.googleapis.com/v1/spaces/…/messages?key=…&token=…", Help: "Space → Apps & integrations → Webhooks. The URL is a credential"},
		}},
		connKind{Kind: "discord", Category: "notify", Label: "Discord", Help: "Posts findings at or above the severity, regressions, fixes, tripwires and runs awaiting approval to a Discord channel through a webhook. Mentions are disabled.", Fields: []connField{
			{Key: "url", Label: "Webhook URL", Secret: true, Required: true, Placeholder: "https://discord.com/api/webhooks/…/…", Help: "Channel → Edit → Integrations → Webhooks. The URL is a credential"},
		}},
		connKind{Kind: "azure_devops", Category: "ticketing", Label: "Azure DevOps Boards", Help: "Opens a work item per finding, comments and closes it when a run holds, reactivates it on regression.", Fields: []connField{
			{Key: "site_url", Label: "Organization URL", Required: true, Placeholder: "https://dev.azure.com/acme", Help: "Or your Azure DevOps Server collection URL"},
			{Key: "project", Label: "Project", Required: true, Placeholder: "Security"},
			{Key: "pat", Label: "Personal access token", Secret: true, Required: true, Help: "Scope: Work Items (Read & write)"},
			{Key: "work_item_type", Label: "Work item type", Placeholder: "Bug"},
			{Key: "done_state", Label: "Closed state", Placeholder: "Closed", Help: "Optional; Agile and CMMI use Closed, Scrum uses Done, Basic uses Done"},
			{Key: "reopen_state", Label: "Reopened state", Placeholder: "Active", Help: "Optional; Scrum uses Committed or New, Basic uses Doing"},
		}},
		connKind{Kind: "sumologic", Category: "siem", Label: "Sumo Logic", Help: "Streams every Holdfast event to a Sumo Logic hosted HTTP Logs source, one JSON event per line.", Fields: []connField{
			{Key: "url", Label: "HTTP source URL", Secret: true, Required: true, Placeholder: "https://endpoint4.collection.sumologic.com/receiver/v1/http/…", Help: "Collection → Add source → HTTP Logs & Metrics. The URL is a credential"},
			{Key: "category", Label: "Source category", Placeholder: "security/holdfast", Help: "Optional; sent as X-Sumo-Category"},
			format, audit,
		}},
		connKind{Kind: "loki", Category: "siem", Label: "Grafana Loki", Help: "Pushes every Holdfast event to Loki (or Grafana Cloud Logs) with the push API, one stream per event type.", Fields: []connField{
			{Key: "url", Label: "Loki URL", Required: true, Placeholder: "https://logs-prod-012.grafana.net", Help: "/loki/api/v1/push is appended unless present"},
			{Key: "username", Label: "Username", Placeholder: "123456", Help: "Optional; Grafana Cloud: the Loki user ID"},
			{Key: "password", Label: "Password or token", Secret: true, Help: "Optional; Grafana Cloud: an access policy token with logs:write. Without a username it is sent as a bearer token"},
			{Key: "tenant", Label: "Tenant ID", Placeholder: "security", Help: "Optional; sent as X-Scope-OrgID for multi-tenant Loki"},
			format, audit,
		}},
	)
}

// chatText is the plain message for webhook notifications: summary, the key facts and the console link.
func chatText(ev *Event) string {
	var b strings.Builder
	b.WriteString(ev.Summary)
	for _, kv := range [][2]string{{"Severity", ev.Severity}, {"Scenario", strings.TrimSpace(ev.ScenarioID + " " + ev.ScenarioName)}, {"Against", ev.Subject}, {"Run", ev.RunID}} {
		if kv[1] != "" {
			fmt.Fprintf(&b, "\n%s: %s", kv[0], kv[1])
		}
	}
	if strings.HasPrefix(ev.URL, "https://") || strings.HasPrefix(ev.URL, "http://") {
		b.WriteString("\n" + ev.URL)
	}
	return b.String()
}

func (s *Server) sendChat(ctx context.Context, c *loadedConnector, ev *Event) error {
	text := chatText(ev)
	if c.Kind == "discord" {
		// allowed_mentions empty: agent names and summaries are tenant data and must not ping @everyone or a role
		return s.vendorDo(ctx, "Discord", http.MethodPost, c.Cfg["url"], nil, map[string]any{"content": truncate(text, 1900), "allowed_mentions": map[string]any{"parse": []string{}}}, nil)
	}
	// Google Chat turns <users/all> into an @all mention; no angle brackets, no mentions
	text = strings.NewReplacer("<", "(", ">", ")").Replace(text)
	return s.vendorDo(ctx, "Google Chat", http.MethodPost, c.Cfg["url"], nil, map[string]string{"text": truncate(text, 4000)}, nil)
}

// --- Azure DevOps ---

type azureDevOps struct {
	s   *Server
	cfg map[string]string
}

func (a *azureDevOps) do(ctx context.Context, method, path string, patch bool, body, out any) error {
	hdr := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(":"+a.cfg["pat"]))}
	if patch {
		hdr["Content-Type"] = "application/json-patch+json"
	}
	u := strings.TrimRight(a.cfg["site_url"], "/") + "/" + url.PathEscape(a.cfg["project"]) + "/_apis/wit" + path
	return a.s.vendorDo(ctx, "Azure DevOps", method, u, hdr, body, out)
}

func (a *azureDevOps) typ() string {
	if t := a.cfg["work_item_type"]; t != "" {
		return t
	}
	return "Bug"
}

var adoSeverity = map[string]string{"critical": "1 - Critical", "high": "2 - High", "medium": "3 - Medium", "low": "4 - Low"}

func (a *azureDevOps) create(ctx context.Context, title, body, severity string) (string, string, string, error) {
	ops := []map[string]any{
		{"op": "add", "path": "/fields/System.Title", "value": title},
		{"op": "add", "path": "/fields/System.Description", "value": htmlText(body)},
		{"op": "add", "path": "/fields/System.Tags", "value": "holdfast"},
	}
	if a.typ() == "Bug" {
		ops = append(ops, map[string]any{"op": "add", "path": "/fields/Microsoft.VSTS.TCM.ReproSteps", "value": htmlText(body)})
		if sev := adoSeverity[severity]; sev != "" {
			ops = append(ops, map[string]any{"op": "add", "path": "/fields/Microsoft.VSTS.Common.Severity", "value": sev})
		}
	}
	var out struct {
		ID    int `json:"id"`
		Links struct {
			HTML struct {
				Href string `json:"href"`
			} `json:"html"`
		} `json:"_links"`
	}
	if err := a.do(ctx, http.MethodPost, "/workitems/$"+url.PathEscape(a.typ())+"?api-version=7.1", true, ops, &out); err != nil {
		return "", "", "", err
	}
	id := strconv.Itoa(out.ID)
	return id, "#" + id, out.Links.HTML.Href, nil
}

// htmlText escapes plain text for the HTML fields of a work item, one line per line.
func htmlText(s string) string {
	return strings.ReplaceAll(html.EscapeString(s), "\n", "<br>")
}

func (a *azureDevOps) comment(ctx context.Context, id, text string) error {
	return a.do(ctx, http.MethodPost, "/workItems/"+url.PathEscape(id)+"/comments?api-version=7.1-preview.4", false, map[string]string{"text": htmlText(text)}, nil)
}

func (a *azureDevOps) setOpen(ctx context.Context, id string, open bool) error {
	state := a.cfg["done_state"]
	if state == "" {
		state = "Closed"
	}
	if open {
		if state = a.cfg["reopen_state"]; state == "" {
			state = "Active"
		}
	}
	return a.do(ctx, http.MethodPatch, "/workitems/"+url.PathEscape(id)+"?api-version=7.1", true,
		[]map[string]any{{"op": "add", "path": "/fields/System.State", "value": state}}, nil)
}

// --- SIEM ---

func (s *Server) sendSumo(ctx context.Context, c *loadedConnector, evs []Event) error {
	var buf bytes.Buffer
	for i := range evs {
		b, _ := json.Marshal(siemDoc(c, &evs[i]))
		buf.Write(b)
		buf.WriteByte('\n')
	}
	hdr := map[string]string{"X-Sumo-Name": "holdfast", "X-Sumo-Host": "holdfast"}
	if v := c.Cfg["category"]; v != "" {
		hdr["X-Sumo-Category"] = v
	}
	return s.vendorDo(ctx, "Sumo Logic", http.MethodPost, c.Cfg["url"], hdr, buf.Bytes(), nil)
}

func (s *Server) sendLoki(ctx context.Context, c *loadedConnector, evs []Event) error {
	u := strings.TrimRight(c.Cfg["url"], "/")
	if !strings.HasSuffix(u, "/loki/api/v1/push") {
		u += "/loki/api/v1/push"
	}
	var order []string
	byType := map[string][][2]string{}
	for i := range evs {
		e := &evs[i]
		line, _ := json.Marshal(siemDoc(c, e))
		if _, ok := byType[e.Type]; !ok {
			order = append(order, e.Type)
		}
		byType[e.Type] = append(byType[e.Type], [2]string{strconv.FormatInt(e.Time.UnixNano(), 10), string(line)})
	}
	streams := make([]any, 0, len(order))
	for _, t := range order {
		streams = append(streams, map[string]any{"stream": map[string]string{"service_name": "holdfast", "source": "holdfast", "event_type": t}, "values": byType[t]})
	}
	hdr := map[string]string{}
	switch user, pass := c.Cfg["username"], c.Cfg["password"]; {
	case user != "":
		hdr["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
	case pass != "":
		hdr["Authorization"] = "Bearer " + pass
	}
	if t := c.Cfg["tenant"]; t != "" {
		hdr["X-Scope-OrgID"] = t
	}
	return s.vendorDo(ctx, "Loki", http.MethodPost, u, hdr, map[string]any{"streams": streams}, nil)
}

// probeMore is "Send test" for the notify and ticketing kinds in this file; SIEM kinds use the generic test event.
func (s *Server) probeMore(ctx context.Context, c *loadedConnector) (string, bool, error) {
	switch c.Kind {
	case "google_chat", "discord":
		ev := Event{ID: newEventID(), Type: evTest, Time: time.Now().UTC(), Summary: "Holdfast is connected. Findings, fixes and runs awaiting approval will be posted here."}
		if err := s.sendChat(ctx, c, &ev); err != nil {
			return "", true, err
		}
		return "Posted a test message.", true, nil
	case "azure_devops":
		a := &azureDevOps{s, c.Cfg}
		var out struct {
			Name string `json:"name"`
		}
		if err := a.do(ctx, http.MethodGet, "/workitemtypes/"+url.PathEscape(a.typ())+"?api-version=7.1", false, nil, &out); err != nil {
			return "", true, err
		}
		return fmt.Sprintf("Azure DevOps accepted the token: %s work items will open in project %s.", out.Name, c.Cfg["project"]), true, nil
	}
	return "", false, nil
}
