package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/secretbox"
)

// Event is the JSON document every connector receives and every SIEM connector stores verbatim. It is the
// stable export schema: fields are only ever added.
//
//	id             string  unique per event (hex); SIEMs can dedupe on it
//	type           string  run.completed | run.awaiting_approval | run.decided | finding.opened | finding.fixed |
//	                       finding.regressed | tripwire.triggered | canary.sighted | audit.entry | connector.test |
//	                       agent.config_changed
//	time           string  RFC 3339, UTC
//	org_id         string  organisation UUID
//	severity       string  critical | high | medium | low (empty for events without one)
//	summary        string  one human-readable line
//	path           string  console path, e.g. /runs/ar-123
//	url            string  absolute console link (http.public_url + path), set at delivery
//	run_id         string  for run.* and finding.* events
//	finding_id     string  for finding.* events
//	scenario_id    string  e.g. HF-2026-0001
//	scenario_name  string
//	subject        string  agent name, or the simulated target
//	verdict        string  HELD | BREACHED | INCONCLUSIVE
//	actor          string  who caused it (user email, runner, scheduler, tripwire)
//	data           object  type-specific detail: reasons (evidence), requested_by, decision, source_ip, audit detail...
type Event struct {
	ID           string         `json:"id"`
	Type         string         `json:"type"`
	Time         time.Time      `json:"time"`
	OrgID        string         `json:"org_id"`
	Severity     string         `json:"severity,omitempty"`
	Summary      string         `json:"summary"`
	Path         string         `json:"path,omitempty"`
	URL          string         `json:"url,omitempty"`
	RunID        string         `json:"run_id,omitempty"`
	FindingID    string         `json:"finding_id,omitempty"`
	ScenarioID   string         `json:"scenario_id,omitempty"`
	ScenarioName string         `json:"scenario_name,omitempty"`
	Subject      string         `json:"subject,omitempty"`
	Verdict      string         `json:"verdict,omitempty"`
	Actor        string         `json:"actor,omitempty"`
	Data         map[string]any `json:"data,omitempty"`
	VulnID       string         `json:"vuln_id,omitempty"`  // for vuln.* events, e.g. CVE-2026-44843
	MatchID      string         `json:"match_id,omitempty"` // for vuln.* events: the test request
	dedupe       string         // idempotency key for the outbox; defaults to the event id
}

const (
	evRunCompleted     = "run.completed"
	evRunAwaiting      = "run.awaiting_approval"
	evRunDecided       = "run.decided"
	evFindingOpened    = "finding.opened"
	evFindingFixed     = "finding.fixed"
	evFindingRegressed = "finding.regressed"
	evTripwire         = "tripwire.triggered"
	evCanary           = "canary.sighted"
	evAudit            = "audit.entry"
	evTest             = "connector.test"
	// an agent's tested configuration (adapter, model, prompt, endpoint...) changed; the gate wants a rerun
	evAgentConfigChanged = "agent.config_changed"
	// a live-feed vulnerability matched an asset (a test request opened), passed its due date, or was mitigated
	evVulnMatched  = "vuln.matched"
	evVulnOverdue  = "vuln.overdue"
	evVulnResolved = "vuln.resolved"
)

// Connector categories decide which events a connector receives.
var categoryEvents = map[string][]string{
	"ticketing": {evFindingOpened, evFindingRegressed, evFindingFixed, evVulnMatched, evVulnResolved},
	"chatops":   {evRunAwaiting, evRunDecided},
	"paging":    {evFindingOpened, evFindingRegressed, evFindingFixed, evTripwire, evCanary, evVulnMatched, evVulnOverdue, evVulnResolved, evMCPDrift},
	"siem":      {evRunCompleted, evRunAwaiting, evRunDecided, evFindingOpened, evFindingFixed, evFindingRegressed, evTripwire, evCanary, evAudit, evAgentConfigChanged, evVulnMatched, evVulnOverdue, evVulnResolved, evMCPDrift},
}

type connField struct {
	Key         string   `json:"key"`
	Label       string   `json:"label"`
	Secret      bool     `json:"secret,omitempty"`
	Required    bool     `json:"required,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	Help        string   `json:"help,omitempty"`
	Options     []string `json:"options,omitempty"`
}

type connKind struct {
	Kind     string      `json:"kind"`
	Category string      `json:"category"`
	Label    string      `json:"label"`
	Help     string      `json:"help"`
	Fields   []connField `json:"fields"`
}

var connKinds = []connKind{
	{Kind: "jira", Category: "ticketing", Label: "Jira Cloud", Help: "Opens an issue per finding, comments and moves it to Done when a run holds, reopens it on regression.", Fields: []connField{
		{Key: "site_url", Label: "Site URL", Required: true, Placeholder: "https://acme.atlassian.net"},
		{Key: "email", Label: "Account email", Required: true, Placeholder: "secbot@acme.example"},
		{Key: "api_token", Label: "API token", Secret: true, Required: true, Help: "id.atlassian.com → Security → API tokens"},
		{Key: "project_key", Label: "Project key", Required: true, Placeholder: "SEC"},
		{Key: "issue_type", Label: "Issue type", Placeholder: "Bug"},
		{Key: "done_transition", Label: "Close transition", Placeholder: "Done", Help: "Optional; default is the first transition into a Done status"},
		{Key: "reopen_transition", Label: "Reopen transition", Placeholder: "Reopen", Help: "Optional; default is the first transition into a To Do status"},
	}},
	{Kind: "linear", Category: "ticketing", Label: "Linear", Help: "Opens an issue per finding, completes it when a run holds, reopens it on regression.", Fields: []connField{
		{Key: "api_key", Label: "API key", Secret: true, Required: true, Help: "Linear → Settings → Security & access → Personal API keys"},
		{Key: "team_id", Label: "Team ID", Required: true, Placeholder: "9cfb482a-81e3-4154-b5b9-2c805e70a02d"},
	}},
	{Kind: "github", Category: "ticketing", Label: "GitHub Issues", Help: "Opens an issue per finding, closes it when a run holds, reopens it on regression.", Fields: []connField{
		{Key: "repo", Label: "Repository", Required: true, Placeholder: "acme/security"},
		{Key: "token", Label: "Token", Secret: true, Required: true, Help: "Fine-grained token with Issues: read and write on the repository"},
		{Key: "labels", Label: "Labels", Placeholder: "security,holdfast", Help: "Comma-separated"},
		{Key: "api_url", Label: "API URL", Placeholder: "https://api.github.com", Help: "Only for GitHub Enterprise Server"},
	}},
	{Kind: "slack", Category: "chatops", Label: "Slack approvals", Help: "Posts runs awaiting approval with Approve / Reject buttons. Set the app's Interactivity Request URL to the URL shown after saving.", Fields: []connField{
		{Key: "bot_token", Label: "Bot token", Secret: true, Required: true, Placeholder: "xoxb-…", Help: "Scopes: chat:write, users:read, users:read.email"},
		{Key: "signing_secret", Label: "Signing secret", Secret: true, Required: true, Help: "Slack app → Basic Information → Signing Secret"},
		{Key: "channel", Label: "Channel ID", Required: true, Placeholder: "C0123456789", Help: "Invite the app to the channel"},
		{Key: "team_id", Label: "Workspace ID", Placeholder: "T0123456789", Help: "Optional; callbacks from any other workspace are refused"},
		{Key: "user_map", Label: "User mapping", Placeholder: "U012AB3CD=alice@acme.example", Help: "Optional, comma-separated. Otherwise Slack users map by their verified email"},
	}},
	{Kind: "pagerduty", Category: "paging", Label: "PagerDuty", Help: "Triggers an incident per finding (Events API v2) and resolves it when a run holds; tripwire use and canary sightings always page.", Fields: []connField{
		{Key: "routing_key", Label: "Integration key", Secret: true, Required: true, Help: "Service → Integrations → Events API v2"},
	}},
	{Kind: "opsgenie", Category: "paging", Label: "Opsgenie", Help: "Creates an alert per finding and closes it when a run holds; tripwire use and canary sightings always alert.", Fields: []connField{
		{Key: "api_key", Label: "API key", Secret: true, Required: true, Help: "Team → Integrations → API"},
		{Key: "region", Label: "Region", Options: []string{"us", "eu"}},
	}},
	{Kind: "splunk", Category: "siem", Label: "Splunk HEC", Help: "Streams every Holdfast event to an HTTP Event Collector.", Fields: []connField{
		{Key: "url", Label: "HEC URL", Required: true, Placeholder: "https://splunk.acme.example:8088"},
		{Key: "token", Label: "HEC token", Secret: true, Required: true},
		{Key: "index", Label: "Index", Placeholder: "security"},
		{Key: "sourcetype", Label: "Sourcetype", Placeholder: "holdfast:event"},
		{Key: "format", Label: "Event format", Options: []string{"holdfast", "ocsf"}, Help: "ocsf: run and finding events as OCSF 1.3.0 Detection Findings (class 2004); other events keep the Holdfast schema"},
		{Key: "audit", Label: "Include audit log", Options: []string{"true", "false"}},
	}},
	{Kind: "datadog", Category: "siem", Label: "Datadog Logs", Help: "Streams every Holdfast event to Datadog Logs (intake v2).", Fields: []connField{
		{Key: "api_key", Label: "API key", Secret: true, Required: true},
		{Key: "site", Label: "Site", Options: []string{"datadoghq.com", "us3.datadoghq.com", "us5.datadoghq.com", "datadoghq.eu", "ap1.datadoghq.com", "ap2.datadoghq.com", "ddog-gov.com"}},
		{Key: "service", Label: "Service", Placeholder: "holdfast"},
		{Key: "tags", Label: "Tags", Placeholder: "env:prod,team:security"},
		{Key: "format", Label: "Event format", Options: []string{"holdfast", "ocsf"}, Help: "ocsf: run and finding events as OCSF 1.3.0 Detection Findings (class 2004); other events keep the Holdfast schema"},
		{Key: "audit", Label: "Include audit log", Options: []string{"true", "false"}},
	}},
	{Kind: "otlp", Category: "siem", Label: "OpenTelemetry (OTLP/HTTP logs)", Help: "Sends events as OTLP logs to a collector, which can forward to Microsoft Sentinel, Elastic, Loki or anything else.", Fields: []connField{
		{Key: "endpoint", Label: "Endpoint", Required: true, Placeholder: "https://otel.acme.example:4318", Help: "/v1/logs is appended unless present"},
		{Key: "headers", Label: "Headers", Secret: true, Placeholder: "Authorization=Bearer …", Help: "Optional, comma-separated key=value"},
		{Key: "format", Label: "Event format", Options: []string{"holdfast", "ocsf"}, Help: "ocsf: run and finding events as OCSF 1.3.0 Detection Findings (class 2004); other events keep the Holdfast schema"},
		{Key: "audit", Label: "Include audit log", Options: []string{"true", "false"}},
	}},
}

func kindSpec(kind string) *connKind {
	for i := range connKinds {
		if connKinds[i].Kind == kind {
			return &connKinds[i]
		}
	}
	return nil
}

// kindsFor lists the connector kinds that receive an event type, and which of them ignore min_severity.
func kindsFor(typ string) (all, anySeverity []string) {
	for _, k := range connKinds {
		if slices.Contains(categoryEvents[k.Category], typ) {
			all = append(all, k.Kind)
			if k.Category == "siem" || k.Category == "chatops" {
				anySeverity = append(anySeverity, k.Kind)
			}
		}
	}
	return all, anySeverity
}

func newEventID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// emitEvent queues an event for every enabled connector of the org that wants it, in the caller's transaction,
// so the event commits (or rolls back) with the state change it describes. Delivery is DeliverConnectors' job.
func emitEvent(ctx context.Context, tx pgx.Tx, orgID string, ev *Event) error {
	kinds, anySev := kindsFor(ev.Type)
	if len(kinds) == 0 {
		return nil
	}
	ev.ID, ev.Time, ev.OrgID = newEventID(), time.Now().UTC(), orgID
	key := ev.dedupe
	if key == "" {
		key = ev.ID
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO connector_outbox (org_id, connector_id, event, dedupe_key)
		SELECT org_id, id, $2, $3 FROM connectors WHERE org_id=$1 AND enabled AND kind = ANY($4)
		AND ($5 = '' OR kind = ANY($6) OR array_position($7::text[], $5) >= array_position($7::text[], min_severity))
		AND ($8 <> 'audit.entry' OR config->>'audit' IS DISTINCT FROM 'false')
		ON CONFLICT (connector_id, dedupe_key) DO NOTHING`,
		orgID, b, ev.Type+":"+key, kinds, ev.Severity, anySev, []string{"low", "medium", "high", "critical"}, ev.Type)
	return err
}

// --- API ---

type Connector struct {
	ID               string            `db:"id" json:"id"`
	Kind             string            `db:"kind" json:"kind"`
	Name             string            `db:"name" json:"name"`
	Config           map[string]string `db:"config" json:"config"`
	SecretKeys       []string          `db:"secret_keys" json:"secret_keys"` // which secrets are set; values are never returned
	MinSeverity      string            `db:"min_severity" json:"min_severity"`
	Enabled          bool              `db:"enabled" json:"enabled"`
	LastStatus       *string           `db:"last_status" json:"last_status"`
	LastMessage      *string           `db:"last_message" json:"last_message"`
	LastCheckedAt    *time.Time        `db:"last_checked_at" json:"last_checked_at"`
	CreatedBy        string            `db:"created_by" json:"created_by"`
	CreatedAt        time.Time         `db:"created_at" json:"created_at"`
	Pending          int               `db:"pending" json:"pending"` // events waiting for delivery
	Category         string            `db:"-" json:"category"`
	InteractivityURL string            `db:"-" json:"interactivity_url,omitempty"`
}

const connectorSelect = `SELECT c.id::text, c.kind, c.name, c.config, c.secret_keys, c.min_severity, c.enabled, c.last_status, c.last_message,
	c.last_checked_at, c.created_by, c.created_at,
	(SELECT count(*) FROM connector_outbox o WHERE o.connector_id = c.id AND o.delivered_at IS NULL)::int AS pending
	FROM connectors c`

func (s *Server) link(path string) string {
	if path == "" || s.Cfg.HTTP.PublicURL == "" {
		return path
	}
	return strings.TrimRight(s.Cfg.HTTP.PublicURL, "/") + path
}

func (s *Server) decorate(c *Connector) {
	if k := kindSpec(c.Kind); k != nil {
		c.Category = k.Category
	}
	if c.Kind == "slack" {
		c.InteractivityURL = s.link("/integrations/slack/actions/" + c.ID)
	}
}

func (s *Server) listConnectorKinds(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out := []connKind{}
	for _, k := range connKinds {
		if on, err := s.featureOn(r.Context(), p.OrgID, "connector."+k.Kind); err != nil {
			return err
		} else if on {
			out = append(out, k)
		}
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) listConnectors(w http.ResponseWriter, r *http.Request, p *Principal) error {
	out, err := collect[Connector](s, r, p, connectorSelect+` ORDER BY c.kind, c.name`)
	if err != nil {
		return err
	}
	for i := range out {
		s.decorate(&out[i])
	}
	return writeJSON(w, http.StatusOK, out)
}

type connectorIn struct {
	Kind        string            `json:"kind"`
	Name        *string           `json:"name"`
	Config      map[string]string `json:"config"`
	MinSeverity *string           `json:"min_severity"`
	Enabled     *bool             `json:"enabled"`
}

// validateConnector checks the merged settings (plain + secrets) of a connector.
func (s *Server) validateConnector(k *connKind, cfg map[string]string) error {
	known := map[string]bool{}
	for _, f := range k.Fields {
		known[f.Key] = true
		v := cfg[f.Key]
		if f.Required && strings.TrimSpace(v) == "" {
			return errf(http.StatusBadRequest, "%s is required", f.Label)
		}
		if v != "" && len(f.Options) > 0 && !slices.Contains(f.Options, v) {
			return errf(http.StatusBadRequest, "%s must be one of %s", f.Label, strings.Join(f.Options, ", "))
		}
		if len(v) > 4096 {
			return errf(http.StatusBadRequest, "%s is too long", f.Label)
		}
	}
	for key := range cfg {
		if !known[key] {
			return errf(http.StatusBadRequest, "unknown setting %q for %s", key, k.Label)
		}
	}
	for _, key := range urlKeys {
		if v := cfg[key]; v != "" {
			u, err := url.Parse(v)
			if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && (!s.Cfg.Workers.AllowPrivateWebhooks || u.Scheme != "http")) {
				return errf(http.StatusBadRequest, "%s must be an absolute https URL", key)
			}
		}
	}
	if v := cfg["repo"]; v != "" && (strings.Count(v, "/") != 1 || strings.ContainsAny(v, " ?#")) {
		return errf(http.StatusBadRequest, "repository must look like owner/name")
	}
	if err := validateExtra(k.Kind, cfg); err != nil {
		return err
	}
	if k.Kind == "slack" {
		if _, err := parseUserMap(cfg["user_map"]); err != nil {
			return errf(http.StatusBadRequest, "%v", err)
		}
	}
	return nil
}

// sealConnector splits settings into plain config and an encrypted blob bound to the connector id.
func (s *Server) sealConnector(k *connKind, id string, cfg map[string]string) (map[string]string, []byte, []string, error) {
	plain, secrets, keys := map[string]string{}, map[string]string{}, []string{}
	for _, f := range k.Fields {
		v := cfg[f.Key]
		switch {
		case v == "":
		case f.Secret:
			secrets[f.Key] = v
			keys = append(keys, f.Key)
		default:
			plain[f.Key] = v
		}
	}
	if len(secrets) == 0 {
		return plain, nil, keys, nil
	}
	b, _ := json.Marshal(secrets)
	blob, err := s.box.Seal(b, []byte("connector:"+id))
	if errors.Is(err, secretbox.ErrNoKey) {
		return nil, nil, nil, errf(http.StatusBadRequest, "%v", err)
	}
	return plain, blob, keys, err
}

func (s *Server) unsealConnector(id string, plain map[string]string, blob []byte) (map[string]string, error) {
	out := map[string]string{}
	for k, v := range plain {
		out[k] = v
	}
	if len(blob) == 0 {
		return out, nil
	}
	b, err := s.box.Open(blob, []byte("connector:"+id))
	if err != nil {
		return nil, fmt.Errorf("connector %s secrets: %w", id, err)
	}
	var sec map[string]string
	if err := json.Unmarshal(b, &sec); err != nil {
		return nil, err
	}
	for k, v := range sec {
		out[k] = v
	}
	return out, nil
}

// urlKeys are the settings that choose where a connector sends its credentials.
var urlKeys = []string{"site_url", "api_url", "url", "endpoint"}

// secretsReentered refuses an update that points stored credentials at a new destination (any url, endpoint, host
// or server setting) without re-entering them, so a hijacked admin session cannot ship them to its own host.
func secretsReentered(cur, in map[string]string, secretKeys []string) error {
	for key, v := range in {
		k := strings.ToLower(key)
		dest := strings.Contains(k, "url") || strings.Contains(k, "endpoint") || strings.Contains(k, "host") || k == "server"
		if !dest || v == cur[key] || slices.Contains(secretKeys, key) {
			continue
		}
		for _, sk := range secretKeys {
			if cur[sk] != "" && in[sk] == "" {
				return errf(http.StatusBadRequest, "changing %s requires re-entering the secret settings (%s)", key, strings.Join(secretKeys, ", "))
			}
		}
	}
	return nil
}

var validSev = []string{"critical", "high", "medium", "low"}

func (s *Server) createConnector(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in connectorIn
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	k := kindSpec(in.Kind)
	if k == nil {
		return errf(http.StatusBadRequest, "unknown connector kind %q", in.Kind)
	}
	if err := s.requireFeature(r.Context(), p.OrgID, "connector."+k.Kind); err != nil {
		return err
	}
	if in.Name == nil || strings.TrimSpace(*in.Name) == "" || len(*in.Name) > 100 {
		return errf(http.StatusBadRequest, "name is required (up to 100 characters)")
	}
	sev := "high"
	if k.Category == "paging" {
		sev = "critical"
	}
	if in.MinSeverity != nil {
		sev = *in.MinSeverity
	}
	if !slices.Contains(validSev, sev) {
		return errf(http.StatusBadRequest, "min_severity must be critical, high, medium or low")
	}
	if in.Config == nil {
		in.Config = map[string]string{}
	}
	if err := s.validateConnector(k, in.Config); err != nil {
		return err
	}
	id := newUUID()
	plain, blob, keys, err := s.sealConnector(k, id, in.Config)
	if err != nil {
		return err
	}
	enabled := in.Enabled == nil || *in.Enabled
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		_, err := tx.Exec(r.Context(), `INSERT INTO connectors (id, org_id, kind, name, config, secrets, secret_keys, min_severity, enabled, created_by)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`, id, p.OrgID, k.Kind, *in.Name, plain, blob, keys, sev, enabled, p.Email)
		if err != nil && strings.Contains(err.Error(), "duplicate key") {
			return errf(http.StatusConflict, "a connector named %q already exists", *in.Name)
		}
		if err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "connector.create", "connector/"+id, map[string]any{"kind": k.Kind, "name": *in.Name, "settings": keysOf(in.Config)})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func keysOf(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func newUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func (s *Server) updateConnector(w http.ResponseWriter, r *http.Request, p *Principal) error {
	var in connectorIn
	if err := s.readJSON(r, &in); err != nil {
		return err
	}
	if in.MinSeverity != nil && !slices.Contains(validSev, *in.MinSeverity) {
		return errf(http.StatusBadRequest, "min_severity must be critical, high, medium or low")
	}
	if in.Name != nil && (strings.TrimSpace(*in.Name) == "" || len(*in.Name) > 100) {
		return errf(http.StatusBadRequest, "name is required (up to 100 characters)")
	}
	id := r.PathValue("id")
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var kind string
		var plain map[string]string
		var blob []byte
		var keys []string
		if err := tx.QueryRow(r.Context(), `SELECT kind, config, secrets, secret_keys FROM connectors WHERE id::text=$1 FOR UPDATE`, id).Scan(&kind, &plain, &blob, &keys); err != nil {
			return err
		}
		if err := s.requireFeature(r.Context(), p.OrgID, "connector."+kind); err != nil {
			return err
		}
		changed := []string{}
		if in.Config != nil {
			k := kindSpec(kind)
			cur, err := s.unsealConnector(id, plain, blob)
			if err != nil {
				return err
			}
			secret := map[string]bool{}
			for _, f := range k.Fields {
				secret[f.Key] = f.Secret
			}
			for key, v := range in.Config {
				if secret[key] && v == "" {
					continue // blank secret = keep the stored one
				}
				// Pointing a connector at a new host must not ship the stored credentials there: whoever changes
				// the destination re-enters the secrets, so a hijacked session cannot exfiltrate them.
				if (slices.Contains(urlKeys, key) || key == "smtp_host") && v != cur[key] {
					for _, sk := range keys {
						if in.Config[sk] == "" {
							return errf(http.StatusBadRequest, "changing %s requires re-entering the secret settings (%s)", key, strings.Join(keys, ", "))
						}
					}
				}
				cur[key] = v
				changed = append(changed, "config."+key) // names only: values may be credentials
			}
			for key, v := range cur {
				if v == "" {
					delete(cur, key)
				}
			}
			if err := s.validateConnector(k, cur); err != nil {
				return err
			}
			if plain, blob, keys, err = s.sealConnector(k, id, cur); err != nil {
				return err
			}
		}
		if in.Name != nil {
			changed = append(changed, "name")
		}
		if in.MinSeverity != nil {
			changed = append(changed, "min_severity")
		}
		if in.Enabled != nil {
			changed = append(changed, "enabled")
		}
		_, err := tx.Exec(r.Context(), `UPDATE connectors SET name=coalesce($2,name), min_severity=coalesce($3,min_severity), enabled=coalesce($4,enabled),
			config=$5, secrets=$6, secret_keys=$7 WHERE id::text=$1`, id, in.Name, in.MinSeverity, in.Enabled, plain, blob, keys)
		if err != nil && strings.Contains(err.Error(), "duplicate key") {
			return errf(http.StatusConflict, "a connector with that name already exists")
		}
		if err != nil {
			return err
		}
		slices.Sort(changed)
		return audit(r.Context(), tx, p.OrgID, p.Email, "connector.update", "connector/"+id, map[string]any{"changed": changed})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

func (s *Server) deleteConnector(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	if err := s.exec(r, p, "connector.delete", "connector/"+id, `DELETE FROM connectors WHERE id::text=$1`, id); err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// loadedConnector is a connector with its secrets decrypted, for delivery and tests only.
type loadedConnector struct {
	ID, OrgID, Kind, Name string
	Cfg                   map[string]string
}

// testConnector makes a real, harmless call to the vendor and reports the result in plain English.
func (s *Server) testConnector(w http.ResponseWriter, r *http.Request, p *Principal) error {
	id := r.PathValue("id")
	var c loadedConnector
	err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		var plain map[string]string
		var blob []byte
		if err := tx.QueryRow(r.Context(), `SELECT id::text, org_id::text, kind, name, config, secrets FROM connectors WHERE id::text=$1`, id).
			Scan(&c.ID, &c.OrgID, &c.Kind, &c.Name, &plain, &blob); err != nil {
			return err
		}
		if err := s.requireFeature(r.Context(), p.OrgID, "connector."+c.Kind); err != nil {
			return err
		}
		var err error
		c.Cfg, err = s.unsealConnector(c.ID, plain, blob)
		return err
	})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*s.Cfg.Connectors.Timeout.D())
	defer cancel()
	msg, terr := s.probe(ctx, &c)
	status := "ok"
	if terr != nil {
		status, msg = "error", terr.Error()
	}
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(r.Context(), `UPDATE connectors SET last_status=$2, last_message=$3, last_checked_at=now() WHERE id::text=$1`, id, status, msg); err != nil {
			return err
		}
		return audit(r.Context(), tx, p.OrgID, p.Email, "connector.test", "connector/"+id, map[string]string{"result": status})
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"ok": terr == nil, "message": msg})
}

// --- delivery ---

type outboxItem struct {
	ID       int64
	Attempts int
	Event    Event
}

// DeliverConnectors delivers pending connector events. Events for one connector go in order; when one fails,
// that connector's later events wait behind it so a "fixed" never overtakes its "opened". SIEM events are batched.
// At-least-once: a vendor call that succeeds just before a crash is repeated; ticketing checks its link table first.
func (s *Server) DeliverConnectors(ctx context.Context) error {
	locked, off := s.featureSQLArgs()
	return s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		rows, _ := tx.Query(ctx, `SELECT o.id, o.attempts, o.event, c.id::text, c.org_id::text, c.kind, c.name, c.config, c.secrets
			FROM connector_outbox o JOIN connectors c ON c.id = o.connector_id
			WHERE o.delivered_at IS NULL AND o.next_attempt_at <= now() AND o.attempts < $1 AND c.enabled
			  AND `+featureOnSQL("c.org_id", "'connector.' || c.kind", 3)+`
			ORDER BY o.id FOR UPDATE OF o SKIP LOCKED LIMIT $2`, s.Cfg.Connectors.MaxAttempts, s.Cfg.Connectors.Batch, locked, off)
		type row struct {
			item  outboxItem
			c     loadedConnector
			plain map[string]string
			blob  []byte
		}
		list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
			var x row
			return x, r.Scan(&x.item.ID, &x.item.Attempts, &x.item.Event, &x.c.ID, &x.c.OrgID, &x.c.Kind, &x.c.Name, &x.plain, &x.blob)
		})
		if err != nil {
			return err
		}
		var order []string
		groups := map[string][]outboxItem{}
		conns := map[string]*loadedConnector{}
		for i := range list {
			x := &list[i]
			if _, ok := conns[x.c.ID]; !ok {
				order = append(order, x.c.ID)
				c := x.c
				conns[c.ID] = &c
				if c.Cfg, err = s.unsealConnector(c.ID, x.plain, x.blob); err != nil {
					return err
				}
			}
			x.item.Event.URL = s.link(x.item.Event.Path)
			groups[x.c.ID] = append(groups[x.c.ID], x.item)
		}
		for _, id := range order {
			if err := s.deliverGroup(ctx, tx, conns[id], groups[id]); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Server) deliverGroup(ctx context.Context, tx pgx.Tx, c *loadedConnector, items []outboxItem) error {
	k := kindSpec(c.Kind)
	if k == nil {
		return nil
	}
	step := 1
	if k.Category == "siem" {
		step = s.Cfg.Connectors.SIEMBatch
	}
	var lastErr error
	for i := 0; i < len(items); i += step {
		chunk := items[i:min(i+step, len(items))]
		var derr error
		if k.Category == "siem" {
			evs := make([]Event, len(chunk))
			for j := range chunk {
				evs[j] = chunk[j].Event
			}
			derr = s.sendSIEM(ctx, c, evs)
		} else {
			derr = s.deliverOne(ctx, tx, c, &chunk[0].Event)
		}
		ids := make([]int64, len(chunk))
		for j := range chunk {
			ids[j] = chunk[j].ID
		}
		if derr != nil {
			lastErr = derr
			backoff := time.Duration(1<<min(chunk[0].Attempts, 10)) * s.Cfg.Workers.RetryBase.D()
			// the failed events and everything queued after them for this connector wait together, preserving order
			if _, err := tx.Exec(ctx, `UPDATE connector_outbox SET attempts = attempts + CASE WHEN id = ANY($2) THEN 1 ELSE 0 END,
				last_error = CASE WHEN id = ANY($2) THEN $3 ELSE last_error END, next_attempt_at = greatest(next_attempt_at, now() + $4::interval)
				WHERE id IN (SELECT id FROM connector_outbox WHERE connector_id::text = $1 AND delivered_at IS NULL AND id >= $5 FOR UPDATE SKIP LOCKED)`, c.ID, ids, truncate(derr.Error(), 1000), backoff.String(), ids[0]); err != nil {
				return err
			}
			break
		}
		if _, err := tx.Exec(ctx, `UPDATE connector_outbox SET attempts=attempts+1, delivered_at=now(), last_error=NULL WHERE id = ANY($1)`, ids); err != nil {
			return err
		}
	}
	status, msg := "ok", "delivered"
	if lastErr != nil {
		status, msg = "error", truncate(lastErr.Error(), 1000)
		s.Log.Warn("connector delivery failed", "connector", c.ID, "kind", c.Kind, "err", lastErr)
		mDeliveryFail.Inc(c.Kind)
	}
	_, err := tx.Exec(ctx, `UPDATE connectors SET last_status=$2, last_message=$3, last_checked_at=now() WHERE id::text=$1`, c.ID, status, msg)
	return err
}

func (s *Server) deliverOne(ctx context.Context, tx pgx.Tx, c *loadedConnector, ev *Event) error {
	switch kindSpec(c.Kind).Category {
	case "ticketing":
		return s.deliverTicket(ctx, tx, c, ev)
	case "paging":
		return s.page(ctx, c, ev)
	case "chatops":
		if c.Kind == "teams" {
			return s.deliverTeams(ctx, c, ev)
		}
		return s.deliverSlack(ctx, tx, c, ev)
	case "notify":
		if c.Kind == "google_chat" || c.Kind == "discord" {
			return s.sendChat(ctx, c, ev)
		}
		return s.sendEmail(ctx, c, ev)
	}
	return nil
}
