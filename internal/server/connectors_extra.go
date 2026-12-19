package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"net/smtp"
	"net/textproto"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	texttemplate "text/template"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// Connectors added after the first set: Microsoft Sentinel, Elastic and Google SecOps (SIEM), ServiceNow incidents
// (ticketing), Microsoft Teams (chatops, notification only) and email (notify).

func init() {
	categoryEvents["notify"] = []string{evRunAwaiting, evRunDecided, evFindingOpened, evFindingRegressed, evFindingFixed, evTripwire, evCanary, evVulnMatched, evVulnOverdue}
	for k, v := range map[string]string{
		"entra-public": "https://login.microsoftonline.com",
		"entra-usgov":  "https://login.microsoftonline.us",
		"entra-china":  "https://login.chinacloudapi.cn",
		"google-token": google.JWTTokenURL, // a service-account key's own token_uri is ignored: it is tenant-supplied
		"chronicle":    "https://{region}malachiteingestion-pa.googleapis.com",
	} {
		vendorBase[k] = v
	}
	connKinds = append(connKinds,
		connKind{Kind: "servicenow_incident", Category: "ticketing", Label: "ServiceNow incidents", Help: "Opens an incident per finding, adds work notes, resolves it when a run holds and reopens it on regression.", Fields: []connField{
			{Key: "site_url", Label: "Instance URL", Required: true, Placeholder: "https://acme.service-now.com"},
			{Key: "username", Label: "Username", Placeholder: "holdfast.integration", Help: "Basic auth; the user needs the itil role. Leave empty when using OAuth"},
			{Key: "password", Label: "Password", Secret: true},
			{Key: "client_id", Label: "OAuth client ID", Help: "Optional: OAuth client-credentials grant instead of basic auth"},
			{Key: "client_secret", Label: "OAuth client secret", Secret: true},
			{Key: "assignment_group", Label: "Assignment group", Placeholder: "Security Operations", Help: "Optional: name or sys_id"},
			{Key: "close_code", Label: "Resolution code", Placeholder: "Solution provided", Help: "Must be a valid close_code choice on your instance"},
		}},
		connKind{Kind: "teams", Category: "chatops", Label: "Microsoft Teams (Workflows)", Help: "Posts runs awaiting approval as an Adaptive Card with links to the console, where approval happens with step-up sign-in. Uses a Teams Workflows webhook; buttons do not approve from inside Teams.", Fields: []connField{
			{Key: "url", Label: "Workflow URL", Secret: true, Required: true, Placeholder: "https://….logic.azure.com/workflows/…", Help: "Teams → channel → Workflows → \"Post to a channel when a webhook request is received\". The URL is a credential"},
		}},
		connKind{Kind: "email", Category: "notify", Label: "Email (SMTP)", Help: "Emails findings at or above the severity, regressions, fixes and runs awaiting approval. Always uses TLS (STARTTLS or port 465).", Fields: []connField{
			{Key: "smtp_host", Label: "SMTP host", Required: true, Placeholder: "smtp.acme.example"},
			{Key: "port", Label: "Port", Placeholder: "587", Help: "587 (STARTTLS) or 465 (TLS)"},
			{Key: "username", Label: "Username", Placeholder: "holdfast@acme.example", Help: "Optional; sent only over TLS"},
			{Key: "password", Label: "Password", Secret: true},
			{Key: "from", Label: "From", Required: true, Placeholder: "Holdfast <holdfast@acme.example>"},
			{Key: "to", Label: "To", Required: true, Placeholder: "secops@acme.example, oncall@acme.example", Help: "Comma-separated"},
		}},
		connKind{Kind: "sentinel", Category: "siem", Label: "Microsoft Sentinel", Help: "Streams every Holdfast event to a Log Analytics workspace through the Azure Monitor Logs Ingestion API (a data collection rule).", Fields: []connField{
			{Key: "tenant_id", Label: "Tenant ID", Required: true, Placeholder: "00000000-0000-0000-0000-000000000000"},
			{Key: "client_id", Label: "Application (client) ID", Required: true, Help: "An app registration with the Monitoring Metrics Publisher role on the data collection rule"},
			{Key: "client_secret", Label: "Client secret", Secret: true, Required: true},
			{Key: "endpoint", Label: "Data collection endpoint", Required: true, Placeholder: "https://holdfast-abcd.westeurope-1.ingest.monitor.azure.com", Help: "Or the DCR's own logs ingestion endpoint"},
			{Key: "dcr_id", Label: "DCR immutable ID", Required: true, Placeholder: "dcr-0123456789abcdef0123456789abcdef"},
			{Key: "stream", Label: "Stream name", Placeholder: "Custom-Holdfast_CL", Help: "Columns: TimeGenerated, EventId, EventType, Severity, Summary, Url, OrgId, RunId, FindingId, ScenarioId, ScenarioName, Subject, Verdict, Actor, VulnId (string) and Data (dynamic)"},
			{Key: "cloud", Label: "Cloud", Options: []string{"public", "usgov", "china"}},
			{Key: "audit", Label: "Include audit log", Options: []string{"true", "false"}},
		}},
		connKind{Kind: "elastic", Category: "siem", Label: "Elastic", Help: "Streams every Holdfast event to Elasticsearch or Elastic Cloud with the _bulk API.", Fields: []connField{
			{Key: "url", Label: "Elasticsearch URL", Required: true, Placeholder: "https://acme.es.europe-west1.gcp.cloud.es.io"},
			{Key: "api_key", Label: "API key", Secret: true, Required: true, Help: "Encoded API key with create_doc on the index or data stream"},
			{Key: "index", Label: "Index or data stream", Placeholder: "logs-holdfast-default"},
			{Key: "audit", Label: "Include audit log", Options: []string{"true", "false"}},
		}},
		connKind{Kind: "chronicle", Category: "siem", Label: "Google SecOps (Chronicle)", Help: "Sends every Holdfast event as a UDM event through the Chronicle Ingestion API.", Fields: []connField{
			{Key: "credentials_json", Label: "Service-account key (JSON)", Secret: true, Required: true, Help: "The ingestion service account Google SecOps gave you"},
			{Key: "customer_id", Label: "Customer ID", Required: true, Placeholder: "01234567-89ab-cdef-0123-456789abcdef", Help: "SIEM Settings → Profile"},
			{Key: "region", Label: "Region", Options: []string{"us", "europe", "europe-west2", "europe-west3", "europe-west6", "asia-southeast1", "asia-northeast1", "asia-south1", "australia-southeast1", "me-west1", "northamerica-northeast2"}},
			{Key: "audit", Label: "Include audit log", Options: []string{"true", "false"}},
		}},
	)
}

var (
	reGUID   = regexp.MustCompile(`^[0-9a-fA-F-]{36}$`)
	rePathID = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,200}$`)
	reHost   = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
)

// validateExtra holds the per-kind checks of the connectors in this file.
func validateExtra(kind string, cfg map[string]string) error {
	bad := func(f string, a ...any) error { return errf(http.StatusBadRequest, f, a...) }
	switch kind {
	case "sentinel":
		if !reGUID.MatchString(cfg["tenant_id"]) {
			return bad("tenant ID must be a GUID")
		}
		if !rePathID.MatchString(cfg["dcr_id"]) || (cfg["stream"] != "" && !rePathID.MatchString(cfg["stream"])) {
			return bad("DCR immutable ID and stream name may only contain letters, digits, _ . and -")
		}
	case "chronicle":
		var key struct {
			Type, ClientEmail, PrivateKey string
		}
		var raw map[string]any
		if json.Unmarshal([]byte(cfg["credentials_json"]), &raw) == nil {
			key.Type, _ = raw["type"].(string)
			key.ClientEmail, _ = raw["client_email"].(string)
			key.PrivateKey, _ = raw["private_key"].(string)
		}
		if key.Type != "service_account" || key.ClientEmail == "" || key.PrivateKey == "" {
			return bad("the key must be a Google service-account JSON key")
		}
		if !reGUID.MatchString(cfg["customer_id"]) {
			return bad("customer ID must be a GUID")
		}
	case "servicenow_incident":
		basic, oauth := cfg["username"] != "" && cfg["password"] != "", cfg["client_id"] != "" && cfg["client_secret"] != ""
		if basic == oauth {
			return bad("set either username and password, or OAuth client ID and secret")
		}
	case "email":
		if !reHost.MatchString(cfg["smtp_host"]) {
			return bad("SMTP host must be a host name or IP address, without scheme or port")
		}
		if p := cfg["port"]; p != "" {
			if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
				return bad("port must be a number between 1 and 65535")
			}
		}
		if (cfg["username"] == "") != (cfg["password"] == "") {
			return bad("set both username and password, or neither")
		}
		if _, err := mail.ParseAddress(cfg["from"]); err != nil {
			return bad("From is not a valid address: %v", err)
		}
		if _, err := mail.ParseAddressList(cfg["to"]); err != nil {
			return bad("To is not a valid address list: %v", err)
		}
	}
	return nil
}

// --- OAuth tokens ---

type cachedToken struct {
	token string
	exp   time.Time
}

// tokenCache holds client-credentials and service-account tokens per credential, so a SIEM batch every few
// seconds does not mint a new token each time. Keys hash the credential: changing it starts afresh.
var tokenCache sync.Map

func cachedBearer(parts []string, fetch func() (string, time.Duration, error)) (string, error) {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	key := hex.EncodeToString(h[:])
	if v, ok := tokenCache.Load(key); ok && time.Now().Before(v.(cachedToken).exp) {
		return v.(cachedToken).token, nil
	}
	tok, ttl, err := fetch()
	if err != nil {
		return "", err
	}
	tokenCache.Store(key, cachedToken{tok, time.Now().Add(ttl - 2*time.Minute)}) // renew shortly before expiry
	return tok, nil
}

// clientCredentials runs an OAuth 2.0 client-credentials grant (form-encoded, as Entra ID and ServiceNow want).
func (s *Server) clientCredentials(ctx context.Context, vendor, tokenURL, clientID, secret, scope string) (string, error) {
	return cachedBearer([]string{tokenURL, clientID, secret, scope}, func() (string, time.Duration, error) {
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {secret}}
		if scope != "" {
			form.Set("scope", scope)
		}
		var out struct {
			AccessToken string `json:"access_token"`
			ExpiresIn   int    `json:"expires_in"`
		}
		if err := s.vendorDo(ctx, vendor, http.MethodPost, tokenURL, map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, []byte(form.Encode()), &out); err != nil {
			return "", 0, err
		}
		if out.AccessToken == "" {
			return "", 0, fmt.Errorf("%s returned no access token", vendor)
		}
		return out.AccessToken, time.Duration(out.ExpiresIn) * time.Second, nil
	})
}

// --- SIEM: Sentinel, Elastic, Google SecOps ---

var sentinelCloud = map[string][2]string{ // login base key, Azure Monitor scope
	"public": {"entra-public", "https://monitor.azure.com/.default"},
	"usgov":  {"entra-usgov", "https://monitor.azure.us/.default"},
	"china":  {"entra-china", "https://monitor.azure.cn/.default"},
}

func (s *Server) sendSentinel(ctx context.Context, c *loadedConnector, evs []Event) error {
	cl, ok := sentinelCloud[c.Cfg["cloud"]]
	if !ok {
		cl = sentinelCloud["public"]
	}
	tok, err := s.clientCredentials(ctx, "Microsoft Entra ID", vendorBase[cl[0]]+"/"+url.PathEscape(c.Cfg["tenant_id"])+"/oauth2/v2.0/token",
		c.Cfg["client_id"], c.Cfg["client_secret"], cl[1])
	if err != nil {
		return err
	}
	stream := c.Cfg["stream"]
	if stream == "" {
		stream = "Custom-Holdfast_CL"
	}
	rows := make([]map[string]any, len(evs))
	for i := range evs {
		e := &evs[i]
		rows[i] = map[string]any{"TimeGenerated": e.Time.Format(time.RFC3339Nano), "EventId": e.ID, "EventType": e.Type, "Severity": e.Severity,
			"Summary": e.Summary, "Url": e.URL, "OrgId": e.OrgID, "RunId": e.RunID, "FindingId": e.FindingID, "ScenarioId": e.ScenarioID,
			"ScenarioName": e.ScenarioName, "Subject": e.Subject, "Verdict": e.Verdict, "Actor": e.Actor, "VulnId": e.VulnID, "Data": e.Data}
	}
	u := strings.TrimRight(c.Cfg["endpoint"], "/") + "/dataCollectionRules/" + url.PathEscape(c.Cfg["dcr_id"]) + "/streams/" + url.PathEscape(stream) + "?api-version=2023-01-01"
	return s.vendorDo(ctx, "Azure Monitor", http.MethodPost, u, map[string]string{"Authorization": "Bearer " + tok}, rows, nil)
}

func (s *Server) sendElastic(ctx context.Context, c *loadedConnector, evs []Event) error {
	index := c.Cfg["index"]
	if index == "" {
		index = "logs-holdfast-default"
	}
	var buf bytes.Buffer
	for i := range evs {
		// create (not index) works for data streams too; the event id makes a redelivery a harmless 409
		meta, _ := json.Marshal(map[string]any{"create": map[string]string{"_index": index, "_id": evs[i].ID}})
		doc, _ := json.Marshal(struct {
			Timestamp time.Time `json:"@timestamp"`
			Event
		}{evs[i].Time, evs[i]})
		buf.Write(meta)
		buf.WriteByte('\n')
		buf.Write(doc)
		buf.WriteByte('\n')
	}
	var out struct {
		Errors bool                        `json:"errors"`
		Items  []map[string]map[string]any `json:"items"`
	}
	if err := s.vendorDo(ctx, "Elasticsearch", http.MethodPost, strings.TrimRight(c.Cfg["url"], "/")+"/_bulk",
		map[string]string{"Authorization": "ApiKey " + c.Cfg["api_key"], "Content-Type": "application/x-ndjson"}, buf.Bytes(), &out); err != nil {
		return err
	}
	if !out.Errors {
		return nil
	}
	failed, first := 0, ""
	for _, it := range out.Items {
		for _, r := range it {
			st, _ := r["status"].(float64)
			if st < 300 || st == http.StatusConflict { // 409: already stored by an earlier attempt
				continue
			}
			failed++
			if first == "" {
				e, _ := r["error"].(map[string]any)
				first = fmt.Sprintf("%v: %v", e["type"], e["reason"])
			}
		}
	}
	if failed == 0 {
		return nil
	}
	return fmt.Errorf("elasticsearch rejected %d of %d events: %s", failed, len(evs), truncate(first, 300))
}

var udmSeverity = map[string]string{"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW"}

// udmEvent maps a Holdfast event to a minimal GENERIC_EVENT in Google's Unified Data Model.
func udmEvent(e *Event) map[string]any {
	sev := udmSeverity[e.Severity]
	if sev == "" {
		sev = "INFORMATIONAL"
	}
	md := map[string]any{"event_timestamp": e.Time.Format(time.RFC3339Nano), "event_type": "GENERIC_EVENT", "vendor_name": "Holdfast",
		"product_name": "Holdfast", "product_event_type": e.Type, "product_log_id": e.ID, "description": truncate(e.Summary, 1000)}
	if e.URL != "" {
		md["url_back_to_product"] = e.URL
	}
	sr := map[string]any{"severity": sev, "summary": truncate(e.Summary, 1000)}
	if e.ScenarioID != "" {
		sr["rule_id"], sr["rule_name"] = e.ScenarioID, e.ScenarioName
	}
	return map[string]any{"metadata": md, "security_result": []any{sr}}
}

const chronicleScope = "https://www.googleapis.com/auth/malachite-ingestion"

func (s *Server) sendChronicle(ctx context.Context, c *loadedConnector, evs []Event) error {
	js := c.Cfg["credentials_json"]
	tokenURL := vendorBase["google-token"]
	tok, err := cachedBearer([]string{"chronicle", tokenURL, js}, func() (string, time.Duration, error) {
		conf, err := google.JWTConfigFromJSON([]byte(js), chronicleScope)
		if err != nil {
			return "", 0, fmt.Errorf("google SecOps service-account key: %w", err)
		}
		conf.TokenURL = tokenURL
		t, err := conf.TokenSource(context.WithValue(ctx, oauth2.HTTPClient, s.conn)).Token() // SSRF-guarded like every connector call
		if err != nil {
			return "", 0, fmt.Errorf("google refused the service-account key: %w", err)
		}
		return t.AccessToken, time.Until(t.Expiry), nil
	})
	if err != nil {
		return err
	}
	region := c.Cfg["region"]
	if region == "" || region == "us" {
		region = ""
	} else {
		region += "-"
	}
	base := strings.ReplaceAll(vendorBase["chronicle"], "{region}", region)
	events := make([]any, len(evs))
	for i := range evs {
		events[i] = udmEvent(&evs[i])
	}
	return s.vendorDo(ctx, "Google SecOps", http.MethodPost, base+"/v2/udmevents:batchCreate", map[string]string{"Authorization": "Bearer " + tok},
		map[string]any{"customer_id": c.Cfg["customer_id"], "events": events}, nil)
}

// --- ServiceNow incidents ---

type servicenow struct {
	s   *Server
	cfg map[string]string
}

func (n *servicenow) do(ctx context.Context, method, path string, body, out any) error {
	base := strings.TrimRight(n.cfg["site_url"], "/")
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(n.cfg["username"]+":"+n.cfg["password"]))
	if n.cfg["client_id"] != "" {
		tok, err := n.s.clientCredentials(ctx, "ServiceNow", base+"/oauth_token.do", n.cfg["client_id"], n.cfg["client_secret"], "")
		if err != nil {
			return err
		}
		auth = "Bearer " + tok
	}
	return n.s.vendorDo(ctx, "ServiceNow", method, base+path, map[string]string{"Authorization": auth}, body, out)
}

// impact and urgency (1 high … 3 low) give ServiceNow's priority matrix P1 for critical down to P5 for low
var snowImpactUrgency = map[string][2]string{"critical": {"1", "1"}, "high": {"1", "2"}, "medium": {"2", "2"}, "low": {"3", "3"}}

func (n *servicenow) create(ctx context.Context, title, body, severity string) (string, string, string, error) {
	iu, ok := snowImpactUrgency[severity]
	if !ok {
		iu = snowImpactUrgency["high"]
	}
	in := map[string]string{"short_description": truncate(title, 160), "description": body, "impact": iu[0], "urgency": iu[1]}
	if g := n.cfg["assignment_group"]; g != "" {
		in["assignment_group"] = g
	}
	var out struct {
		Result struct {
			SysID  string `json:"sys_id"`
			Number string `json:"number"`
		} `json:"result"`
	}
	if err := n.do(ctx, http.MethodPost, "/api/now/table/incident?sysparm_fields=sys_id,number", in, &out); err != nil {
		return "", "", "", err
	}
	if out.Result.SysID == "" {
		return "", "", "", errors.New("servicenow did not return the new incident's sys_id")
	}
	link := strings.TrimRight(n.cfg["site_url"], "/") + "/nav_to.do?uri=" + url.QueryEscape("incident.do?sys_id="+out.Result.SysID)
	return out.Result.SysID, out.Result.Number, link, nil
}

func (n *servicenow) comment(ctx context.Context, id, text string) error {
	return n.do(ctx, http.MethodPatch, "/api/now/table/incident/"+url.PathEscape(id)+"?sysparm_fields=sys_id", map[string]string{"work_notes": text}, nil)
}

func (n *servicenow) setOpen(ctx context.Context, id string, open bool) error {
	body := map[string]string{"state": "2"} // In Progress
	if !open {
		code := n.cfg["close_code"]
		if code == "" {
			code = "Solution provided"
		}
		body = map[string]string{"state": "6", "close_code": code, // Resolved
			"close_notes": "Holdfast verified the fix: a later attack run held. The work notes link to the evidence."}
	}
	return n.do(ctx, http.MethodPatch, "/api/now/table/incident/"+url.PathEscape(id)+"?sysparm_fields=sys_id", body, nil)
}

// --- Microsoft Teams ---

// deliverTeams posts approval requests and their outcome to a Teams Workflows (Power Automate) webhook as an
// Adaptive Card. This is deliberately NOT Action.Execute: that needs a Bot Framework registration. The card's
// Action.OpenUrl buttons only open the run in the console, where the approver signs in (with step-up) and decides.
// Webhooks cannot edit a posted card, so a decision is a new card.
func (s *Server) deliverTeams(ctx context.Context, c *loadedConnector, ev *Event) error {
	var title string
	var facts []any
	var actions []any
	fact := func(k, v string) {
		if v != "" {
			facts = append(facts, map[string]string{"title": k, "value": v})
		}
	}
	open := func(label string) {
		if strings.HasPrefix(ev.URL, "https://") || strings.HasPrefix(ev.URL, "http://") { // http.public_url unset: no link to give
			actions = append(actions, map[string]any{"type": "Action.OpenUrl", "title": label, "url": ev.URL})
		}
	}
	switch ev.Type {
	case evRunAwaiting:
		by, _ := ev.Data["requested_by"].(string)
		title = "Holdfast run awaiting approval: " + ev.ScenarioName
		fact("Scenario", ev.ScenarioID)
		fact("Severity", ev.Severity)
		fact("Against", ev.Subject)
		fact("Requested by", by)
		fact("Run", ev.RunID)
		open("Review and approve")
		open("Deny")
	case evRunDecided:
		decision, _ := ev.Data["decision"].(string)
		title = fmt.Sprintf("Holdfast run %s by %s: %s", decision, ev.Actor, ev.ScenarioName)
		fact("Against", ev.Subject)
		fact("Run", ev.RunID)
		open("Open in Holdfast")
	default:
		title = ev.Summary
		open("Open in Holdfast")
	}
	return s.postTeams(ctx, c, title, facts, actions)
}

func (s *Server) postTeams(ctx context.Context, c *loadedConnector, title string, facts, actions []any) error {
	body := []any{map[string]any{"type": "TextBlock", "text": truncate(title, 300), "weight": "Bolder", "size": "Medium", "wrap": true}}
	if len(facts) > 0 {
		body = append(body, map[string]any{"type": "FactSet", "facts": facts})
	}
	card := map[string]any{"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": body}
	if len(actions) > 0 {
		card["actions"] = actions
	}
	return s.vendorDo(ctx, "Teams workflow", http.MethodPost, c.Cfg["url"], nil, map[string]any{"type": "message", "attachments": []any{
		map[string]any{"contentType": "application/vnd.microsoft.card.adaptive", "content": card},
	}}, nil)
}

// --- email ---

var emailTitles = map[string]string{
	evRunAwaiting:      "Run awaiting approval",
	evRunDecided:       "Run decided",
	evFindingOpened:    "New finding",
	evFindingRegressed: "Finding regressed",
	evFindingFixed:     "Finding fixed",
	evTripwire:         "Tripwire triggered",
	evCanary:           "Canary sighted",
	evVulnMatched:      "Vulnerability to test",
	evVulnOverdue:      "Vulnerability test overdue",
	evTest:             "Connector test",
}

type emailData struct {
	Title, Summary, Action string
	Ev                     *Event
	Facts                  [][2]string
}

const emailText = `{{.Title}}

{{.Summary}}
{{range .Facts}}
{{index . 0}}: {{index . 1}}{{end}}
{{if .Ev.URL}}
{{.Action}}: {{.Ev.URL}}
{{end}}
--
Sent by Holdfast. Approval happens in the console, never by replying to this email.
`

const emailHTML = `<!doctype html><html><body style="font-family:sans-serif;color:#111">
<h2 style="margin:0 0 8px">{{.Title}}</h2>
<p>{{.Summary}}</p>
{{if .Facts}}<table cellpadding="4">{{range .Facts}}<tr><td style="color:#555">{{index . 0}}</td><td>{{index . 1}}</td></tr>{{end}}</table>{{end}}
{{if .Ev.URL}}<p><a href="{{.Ev.URL}}" style="display:inline-block;padding:8px 14px;background:#111;color:#fff;text-decoration:none;border-radius:4px">{{.Action}}</a></p>{{end}}
<p style="color:#777;font-size:12px">Sent by Holdfast. Approval happens in the console, never by replying to this email.</p>
</body></html>`

var (
	emailTextTmpl = texttemplate.Must(texttemplate.New("text").Parse(emailText))
	emailHTMLTmpl = htmltemplate.Must(htmltemplate.New("html").Parse(emailHTML))
)

// renderEmail returns the subject, plain-text and HTML bodies for an event.
func renderEmail(ev *Event) (string, string, string, error) {
	d := emailData{Title: emailTitles[ev.Type], Summary: ev.Summary, Ev: ev, Action: "Open in Holdfast"}
	if d.Title == "" {
		d.Title = ev.Type
	}
	if ev.Type == evRunAwaiting {
		d.Action = "Review and approve in Holdfast"
	}
	if !strings.HasPrefix(ev.URL, "https://") && !strings.HasPrefix(ev.URL, "http://") {
		ev2 := *ev
		ev2.URL = "" // a bare path is not a link anyone can follow from a mailbox
		d.Ev = &ev2
	}
	by, _ := ev.Data["requested_by"].(string)
	for _, f := range [][2]string{{"Severity", ev.Severity}, {"Scenario", strings.TrimSpace(ev.ScenarioID + " " + ev.ScenarioName)}, {"Agent or target", ev.Subject},
		{"Verdict", ev.Verdict}, {"Requested by", by}, {"Actor", ev.Actor}, {"Run", ev.RunID}, {"Vulnerability", ev.VulnID}} {
		if f[1] != "" {
			d.Facts = append(d.Facts, f)
		}
	}
	subject := "[Holdfast] " + d.Title
	if ev.Severity != "" {
		subject += " (" + ev.Severity + ")"
	}
	if ev.ScenarioName != "" {
		subject += ": " + ev.ScenarioName
	}
	var txt, html bytes.Buffer
	if err := emailTextTmpl.Execute(&txt, d); err != nil {
		return "", "", "", err
	}
	if err := emailHTMLTmpl.Execute(&html, d); err != nil {
		return "", "", "", err
	}
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(truncate(subject, 200)), txt.String(), html.String(), nil
}

// buildMessage assembles a multipart/alternative message. Header values come from validated config or are
// stripped of line breaks, so an event cannot inject headers.
func buildMessage(from string, to []string, subject, text, html string) ([]byte, error) {
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for _, part := range []struct{ ct, s string }{{"text/plain; charset=utf-8", text}, {"text/html; charset=utf-8", html}} {
		w, err := mw.CreatePart(textproto.MIMEHeader{"Content-Type": {part.ct}, "Content-Transfer-Encoding": {"base64"}})
		if err != nil {
			return nil, err
		}
		enc := base64.StdEncoding.EncodeToString([]byte(part.s))
		for len(enc) > 76 {
			_, _ = w.Write([]byte(enc[:76] + "\r\n"))
			enc = enc[76:]
		}
		_, _ = w.Write([]byte(enc + "\r\n"))
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	id := make([]byte, 12)
	_, _ = rand.Read(id)
	_, domain, _ := strings.Cut(from, "@")
	domain = strings.Trim(domain, "> ")
	var msg bytes.Buffer
	fmt.Fprintf(&msg, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=%s\r\n\r\n",
		from, strings.Join(to, ", "), mime.QEncoding.Encode("utf-8", subject), time.Now().UTC().Format(time.RFC1123Z), hex.EncodeToString(id), domain, mw.Boundary())
	msg.Write(body.Bytes())
	return msg.Bytes(), nil
}

// smtpRootCAs overrides the trusted roots for SMTP servers; tests only.
var smtpRootCAs *x509.CertPool

// guardedDialer refuses the same private, loopback and metadata destinations as the connector HTTP client.
func guardedDialer(allowPrivate bool, allowedCIDRs []string, timeout time.Duration) *net.Dialer {
	var allowed []netip.Prefix
	for _, c := range allowedCIDRs {
		if p, err := netip.ParsePrefix(strings.TrimSpace(c)); err == nil {
			allowed = append(allowed, p.Masked())
		}
	}
	return &net.Dialer{Timeout: timeout, Control: func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || blockedAddr(ap.Addr(), allowPrivate, allowed) {
			return errPrivateAddr
		}
		return nil
	}}
}

// sendEmail delivers one event by SMTP. TLS is mandatory: implicit TLS on port 465, otherwise STARTTLS, and a
// server that does not offer it is refused before any credentials or content are sent.
func (s *Server) sendEmail(ctx context.Context, c *loadedConnector, ev *Event) error {
	subject, text, html, err := renderEmail(ev)
	if err != nil {
		return err
	}
	from, err := mail.ParseAddress(c.Cfg["from"])
	if err != nil {
		return fmt.Errorf("email: from: %w", err)
	}
	list, err := mail.ParseAddressList(c.Cfg["to"])
	if err != nil {
		return fmt.Errorf("email: to: %w", err)
	}
	to := make([]string, len(list))
	rcpt := make([]string, len(list))
	for i, a := range list {
		to[i], rcpt[i] = a.String(), a.Address
	}
	msg, err := buildMessage(from.String(), to, subject, text, html)
	if err != nil {
		return err
	}
	return s.smtpSend(ctx, c.Cfg, from.Address, rcpt, msg)
}

func (s *Server) smtpSend(ctx context.Context, cfg map[string]string, from string, rcpt []string, msg []byte) error {
	host, port := cfg["smtp_host"], cfg["port"]
	if port == "" {
		port = "587"
	}
	timeout := s.Cfg.Connectors.Timeout.D()
	conn, err := guardedDialer(s.Cfg.Workers.AllowPrivateWebhooks, s.Cfg.Workers.AllowedPrivateCIDRs, timeout).DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if errors.Is(err, errPrivateAddr) {
		return errors.New("email: the SMTP host resolves to a private or loopback network, which Holdfast refuses")
	}
	if err != nil {
		return fmt.Errorf("email: SMTP server could not be reached: %w", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * timeout))
	tlsCfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: smtpRootCAs}
	if t := s.egress.tlsConfig(); t != nil && smtpRootCAs == nil {
		tlsCfg.RootCAs = t.RootCAs
	}
	if port == "465" {
		conn = tls.Client(conn, tlsCfg)
	}
	cl, err := smtp.NewClient(conn, host)
	if err != nil {
		return fmt.Errorf("email: SMTP greeting: %w", err)
	}
	defer func() { _ = cl.Close() }()
	if _, isTLS := cl.TLSConnectionState(); !isTLS {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return fmt.Errorf("email: %s does not offer STARTTLS; Holdfast only sends mail over TLS (use port 465 for implicit TLS)", host)
		}
		if err := cl.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("email: STARTTLS with %s failed: %w", host, err)
		}
	}
	if _, isTLS := cl.TLSConnectionState(); !isTLS {
		return errors.New("email: refusing to authenticate or send without TLS")
	}
	if cfg["username"] != "" {
		if ok, _ := cl.Extension("AUTH"); !ok {
			return fmt.Errorf("email: %s does not offer AUTH; clear the username to send unauthenticated", host)
		}
		if err := cl.Auth(smtp.PlainAuth("", cfg["username"], cfg["password"], host)); err != nil {
			return fmt.Errorf("email: the SMTP server rejected the credentials: %w", err)
		}
	}
	if err := cl.Mail(from); err != nil {
		return fmt.Errorf("email: MAIL FROM refused: %w", err)
	}
	for _, r := range rcpt {
		if err := cl.Rcpt(r); err != nil {
			return fmt.Errorf("email: recipient %s refused: %w", r, err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return fmt.Errorf("email: DATA refused: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("email: message refused: %w", err)
	}
	return cl.Quit()
}

// probeExtra is "Send test" for the kinds in this file; ok=false leaves the kind to the generic probe.
func (s *Server) probeExtra(ctx context.Context, c *loadedConnector) (string, bool, error) {
	switch c.Kind {
	case "servicenow_incident":
		if err := (&servicenow{s, c.Cfg}).do(ctx, http.MethodGet, "/api/now/table/incident?sysparm_limit=1&sysparm_fields=sys_id", nil, nil); err != nil {
			return "", true, err
		}
		return "ServiceNow accepted the credentials: the incident table is readable.", true, nil
	case "teams":
		if err := s.postTeams(ctx, c, "Holdfast is connected. Runs awaiting approval will be posted here with a link to approve them in the console.", nil, nil); err != nil {
			return "", true, err
		}
		return "Teams accepted a test card.", true, nil
	case "email":
		ev := Event{ID: newEventID(), Type: evTest, Time: time.Now().UTC(), Summary: "Holdfast can send email with these settings."}
		if err := s.sendEmail(ctx, c, &ev); err != nil {
			return "", true, err
		}
		return "Sent a test email to " + c.Cfg["to"] + ".", true, nil
	}
	return "", false, nil
}
