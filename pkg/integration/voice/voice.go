// Package voice checks the posture of phone and voice AI agent platforms through their read-only REST APIs:
// Twilio (dialing geo permissions, number webhooks), Vapi (assistants) and Retell AI (agents). Each vendor is
// checked only when its credential is configured. Nothing is changed and no call is placed.
package voice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// Provider is registered with the vendors' public API bases. Tests point the bases at httptest servers.
type Provider struct {
	TwilioAPI, TwilioVoice, VapiAPI, RetellAPI string
}

func init() { integration.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "voice", Name: "Voice AI platforms", Category: "Voice",
		Description: "Checks Twilio, Vapi and Retell AI for toll-fraud exposure (high-risk dialing permissions), voice webhooks over plain HTTP or to unexpected hosts, unauthenticated assistant webhooks, and call data kept without PII redaction.",
		Discovers:   []string{"twilio-account", "twilio-phone-number", "vapi-assistant", "retell-agent"},
		Permissions: "Read-only API access. Twilio: an Account SID and Auth Token (or a restricted key that can read Voice dialing permissions and incoming phone numbers). Vapi: a private API key. Retell: an API key. Fill in only the vendors you use.",
		Fields: []integration.Field{
			{Key: "twilio_account_sid", Label: "Twilio Account SID", Type: integration.Text, Placeholder: "AC..."},
			{Key: "twilio_auth_token", Label: "Twilio Auth Token", Type: integration.Secret},
			{Key: "twilio_home_countries", Label: "Countries you call", Type: integration.Text, Default: "US", Help: "ISO codes, comma-separated. Dialing enabled to any other country is reported."},
			{Key: "vapi_api_key", Label: "Vapi private API key", Type: integration.Secret},
			{Key: "retell_api_key", Label: "Retell AI API key", Type: integration.Secret},
			{Key: "webhook_hosts", Label: "Expected webhook hosts", Type: integration.Text, Placeholder: "voice.example.com", Help: "Optional. Voice webhooks pointing anywhere else are reported."},
		},
	}
}

type checker struct {
	p    Provider
	env  integration.Env
	http *http.Client
}

func (p Provider) checker(env integration.Env) (*checker, error) {
	if p.TwilioAPI == "" {
		p.TwilioAPI = "https://api.twilio.com"
	}
	if p.TwilioVoice == "" {
		p.TwilioVoice = "https://voice.twilio.com"
	}
	if p.VapiAPI == "" {
		p.VapiAPI = "https://api.vapi.ai"
	}
	if p.RetellAPI == "" {
		p.RetellAPI = "https://api.retellai.com"
	}
	if env.Get("twilio_account_sid", "") == "" && env.Get("vapi_api_key", "") == "" && env.Get("retell_api_key", "") == "" {
		return nil, errors.New("configure at least one vendor: Twilio, Vapi or Retell AI")
	}
	if (env.Get("twilio_account_sid", "") == "") != (env.Get("twilio_auth_token", "") == "") {
		return nil, errors.New("twilio needs both the Account SID and the Auth Token")
	}
	return &checker{p: p, env: env, http: &http.Client{Timeout: 30 * time.Second}}, nil
}

func (c *checker) do(ctx context.Context, method, u string, body any, auth func(*http.Request), out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	auth(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("%s %s: %s: %s", method, u, resp.Status, strings.TrimSpace(string(b[:min(len(b), 300)])))
	}
	return json.Unmarshal(b, out)
}

func (c *checker) bearer(key string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+c.env.Get(key, "")) }
}

func (c *checker) twilioAuth(r *http.Request) {
	r.SetBasicAuth(c.env.Get("twilio_account_sid", ""), c.env.Get("twilio_auth_token", ""))
}

// webhook returns findings for one webhook URL: plain HTTP, or a host outside the expected list.
func (c *checker) webhook(vendor, what, raw string) []integration.Finding {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return []integration.Finding{{Severity: integration.SevMedium, Rule: vendor + "/webhook-invalid", Title: what + " is not a valid URL"}}
	}
	var out []integration.Finding
	if u.Scheme != "https" && u.Scheme != "wss" {
		out = append(out, integration.Finding{Severity: integration.SevHigh, Rule: vendor + "/webhook-plain-http", Title: what + " is not HTTPS",
			Detail: fmt.Sprintf("%s://%s receives call events and transcripts in clear text, and a network attacker can alter the agent's instructions", u.Scheme, u.Host)})
	}
	if allow := c.env.List("webhook_hosts"); len(allow) > 0 && !slices.ContainsFunc(allow, func(h string) bool { return strings.EqualFold(h, u.Hostname()) }) {
		out = append(out, integration.Finding{Severity: integration.SevMedium, Rule: vendor + "/webhook-unexpected-host", Title: what + " points to an unexpected host",
			Detail: u.Hostname() + " is not in the expected webhook hosts"})
	}
	return out
}

// --- Twilio ---

type twilioCountry struct {
	ISOCode     string `json:"iso_code"`
	Name        string `json:"name"`
	LowRisk     bool   `json:"low_risk_numbers_enabled"`
	HighSpecial bool   `json:"high_risk_special_numbers_enabled"`
	HighFraud   bool   `json:"high_risk_tollfraud_numbers_enabled"`
}

// https://www.twilio.com/docs/voice/api/dialingpermissions-country-resource
func (c *checker) twilioCountries(ctx context.Context) ([]twilioCountry, error) {
	var all []twilioCountry
	next := c.p.TwilioVoice + "/v1/DialingPermissions/Countries?PageSize=1000"
	for next != "" {
		var page struct {
			Content []twilioCountry `json:"content"`
			Meta    struct {
				NextPageURL string `json:"next_page_url"`
			} `json:"meta"`
		}
		if err := c.do(ctx, http.MethodGet, next, nil, c.twilioAuth, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Content...)
		next = page.Meta.NextPageURL
		if next != "" && !strings.HasPrefix(next, c.p.TwilioVoice) { // never send the auth token elsewhere
			return nil, fmt.Errorf("unexpected pagination host in %s", next)
		}
	}
	return all, nil
}

type twilioNumber struct {
	SID            string `json:"sid"`
	PhoneNumber    string `json:"phone_number"`
	FriendlyName   string `json:"friendly_name"`
	VoiceURL       string `json:"voice_url"`
	VoiceFallback  string `json:"voice_fallback_url"`
	SMSURL         string `json:"sms_url"`
	StatusCallback string `json:"status_callback"`
}

// https://www.twilio.com/docs/phone-numbers/api/incomingphonenumber-resource
func (c *checker) twilioNumbers(ctx context.Context) ([]twilioNumber, error) {
	var all []twilioNumber
	next := "/2010-04-01/Accounts/" + url.PathEscape(c.env.Get("twilio_account_sid", "")) + "/IncomingPhoneNumbers.json?PageSize=1000"
	for next != "" {
		var page struct {
			Numbers []twilioNumber `json:"incoming_phone_numbers"`
			Next    string         `json:"next_page_uri"`
		}
		if !strings.HasPrefix(next, "/") {
			return nil, fmt.Errorf("unexpected pagination uri %s", next)
		}
		if err := c.do(ctx, http.MethodGet, c.p.TwilioAPI+next, nil, c.twilioAuth, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Numbers...)
		next = page.Next
	}
	return all, nil
}

func (c *checker) twilio(ctx context.Context) ([]integration.Target, error) {
	countries, err := c.twilioCountries(ctx)
	if err != nil {
		return nil, fmt.Errorf("twilio dialing permissions: %w", err)
	}
	sid := c.env.Get("twilio_account_sid", "")
	home := c.env.List("twilio_home_countries")
	if len(home) == 0 {
		home = []string{"US"}
	}
	acct := integration.Target{Kind: "twilio-account", Name: "Twilio " + sid, Ref: "twilio/" + sid, Attributes: map[string]any{}}
	var fraud, special, intl []string
	for _, ct := range countries {
		switch {
		case ct.HighFraud:
			fraud = append(fraud, ct.ISOCode)
		case ct.HighSpecial:
			special = append(special, ct.ISOCode)
		}
		if ct.LowRisk && !slices.ContainsFunc(home, func(h string) bool { return strings.EqualFold(h, ct.ISOCode) }) {
			intl = append(intl, ct.ISOCode)
		}
	}
	acct.Attributes["dialing_countries_outside_home"] = len(intl)
	if len(fraud) > 0 {
		acct.Findings = append(acct.Findings, integration.Finding{Severity: integration.SevHigh, Rule: "twilio/high-risk-tollfraud-dialing",
			Title: "Dialing to high-risk toll-fraud numbers is enabled", Detail: "countries: " + list(fraud) + ". A voice agent tricked into dialing or transferring can run up premium-rate charges (traffic pumping)."})
	}
	if len(special) > 0 {
		acct.Findings = append(acct.Findings, integration.Finding{Severity: integration.SevMedium, Rule: "twilio/high-risk-special-dialing",
			Title: "Dialing to high-risk special-service numbers is enabled", Detail: "countries: " + list(special)})
	}
	if len(intl) > 0 {
		acct.Findings = append(acct.Findings, integration.Finding{Severity: integration.SevMedium, Rule: "twilio/international-dialing",
			Title: fmt.Sprintf("Outbound dialing enabled to %d countries outside %s", len(intl), strings.Join(home, ",")), Detail: "countries: " + list(intl)})
	}
	out := []integration.Target{acct}
	nums, err := c.twilioNumbers(ctx)
	if err != nil {
		return nil, fmt.Errorf("twilio phone numbers: %w", err)
	}
	for _, n := range nums {
		t := integration.Target{Kind: "twilio-phone-number", Name: n.PhoneNumber, Ref: "twilio/" + n.SID,
			Attributes: map[string]any{"friendly_name": n.FriendlyName, "voice_url": n.VoiceURL}}
		if n.VoiceURL != "" {
			t.Signals = append(t.Signals, "voice-webhook")
		}
		for _, w := range [][2]string{{"Voice URL", n.VoiceURL}, {"Voice fallback URL", n.VoiceFallback}, {"SMS URL", n.SMSURL}, {"Status callback", n.StatusCallback}} {
			t.Findings = append(t.Findings, c.webhook("twilio", w[0], w[1])...)
		}
		out = append(out, t)
	}
	return out, nil
}

func list(s []string) string {
	if len(s) > 15 {
		return strings.Join(s[:15], ", ") + fmt.Sprintf(" and %d more", len(s)-15)
	}
	return strings.Join(s, ", ")
}

// --- Vapi ---

type vapiAssistant struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Server *struct {
		URL          string            `json:"url"`
		CredentialID string            `json:"credentialId"`
		Headers      map[string]string `json:"headers"`
	} `json:"server"`
	ArtifactPlan *struct {
		RecordingEnabled *bool `json:"recordingEnabled"`
	} `json:"artifactPlan"`
	CompliancePlan *struct {
		PCIEnabled bool `json:"pciEnabled"`
	} `json:"compliancePlan"`
}

// https://docs.vapi.ai/api-reference/assistants/list
func (c *checker) vapi(ctx context.Context) ([]integration.Target, error) {
	var as []vapiAssistant
	if err := c.do(ctx, http.MethodGet, c.p.VapiAPI+"/assistant?limit=1000", nil, c.bearer("vapi_api_key"), &as); err != nil {
		return nil, fmt.Errorf("vapi assistants: %w", err)
	}
	var out []integration.Target
	for _, a := range as {
		t := integration.Target{Kind: "vapi-assistant", Name: orID(a.Name, a.ID), Ref: "vapi/" + a.ID, Signals: []string{"vapi-assistant"}, Attributes: map[string]any{}}
		if s := a.Server; s != nil && s.URL != "" {
			t.Attributes["server_url"] = s.URL
			t.Findings = append(t.Findings, c.webhook("vapi", "Server URL", s.URL)...)
			if s.CredentialID == "" && len(s.Headers) == 0 {
				t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevMedium, Rule: "vapi/server-unauthenticated",
					Title: "Server URL requests carry no credential", Detail: "no server credential or auth header is set, so the endpoint cannot tell Vapi's requests (tool calls, call events) from forged ones"})
			}
		}
		if p := a.ArtifactPlan; p != nil && p.RecordingEnabled != nil && *p.RecordingEnabled && (a.CompliancePlan == nil || !a.CompliancePlan.PCIEnabled) {
			t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevLow, Rule: "vapi/recording-without-pci",
				Title: "Calls are recorded and PCI mode is off", Detail: "if callers ever say card numbers, recordings and transcripts hold them in PCI DSS scope"})
		}
		out = append(out, t)
	}
	return out, nil
}

// --- Retell AI ---

type retellAgent struct {
	ID          string `json:"agent_id"`
	Name        string `json:"agent_name"`
	Channel     string `json:"channel"`
	WebhookURL  string `json:"webhook_url"`
	DataStorage string `json:"data_storage_setting"`
	SignedURL   bool   `json:"opt_in_signed_url"`
	PIIConfig   *struct {
		Categories []string `json:"categories"`
	} `json:"pii_config"`
}

// https://docs.retellai.com/api-references/list-agents and /get-agent
func (c *checker) retell(ctx context.Context) ([]integration.Target, error) {
	auth := c.bearer("retell_api_key")
	var ids []retellAgent
	key := ""
	for {
		var page struct {
			Items   []retellAgent `json:"items"`
			HasMore bool          `json:"has_more"`
			Key     string        `json:"pagination_key"`
		}
		u := c.p.RetellAPI + "/v2/list-agents?limit=1000"
		if key != "" {
			u += "&pagination_key=" + url.QueryEscape(key)
		}
		if err := c.do(ctx, http.MethodPost, u, map[string]any{}, auth, &page); err != nil {
			return nil, fmt.Errorf("retell agents: %w", err)
		}
		ids = append(ids, page.Items...)
		if !page.HasMore || page.Key == "" || page.Key == key {
			break
		}
		key = page.Key
	}
	var out []integration.Target
	for _, it := range ids {
		var a retellAgent
		if err := c.do(ctx, http.MethodGet, c.p.RetellAPI+"/get-agent/"+url.PathEscape(it.ID), nil, auth, &a); err != nil {
			return nil, fmt.Errorf("retell agent %s: %w", it.ID, err)
		}
		t := integration.Target{Kind: "retell-agent", Name: orID(a.Name, it.ID), Ref: "retell/" + it.ID, Signals: []string{"retell-agent"},
			Attributes: map[string]any{"channel": it.Channel, "webhook_url": a.WebhookURL, "data_storage_setting": a.DataStorage}}
		t.Findings = append(t.Findings, c.webhook("retell", "Webhook URL", a.WebhookURL)...)
		if a.PIIConfig == nil || len(a.PIIConfig.Categories) == 0 {
			t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevMedium, Rule: "retell/no-pii-redaction",
				Title: "No PII redaction configured", Detail: "pii_config has no categories, so transcripts and recordings keep card numbers, SSNs and other personal data"})
		}
		if a.DataStorage == "" || a.DataStorage == "everything" {
			t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevLow, Rule: "retell/stores-everything",
				Title: "Full call data is stored", Detail: "data_storage_setting is everything (the default); everything_except_pii or basic_attributes_only keep less"})
		}
		if !a.SignedURL {
			t.Findings = append(t.Findings, integration.Finding{Severity: integration.SevMedium, Rule: "retell/unsigned-recording-urls",
				Title: "Recording and log URLs are public and do not expire", Detail: "opt_in_signed_url is off"})
		}
		out = append(out, t)
	}
	return out, nil
}

func orID(name, id string) string {
	if strings.TrimSpace(name) == "" {
		return id
	}
	return name
}

// --- Provider ---

func (c *checker) all(ctx context.Context) ([]integration.Target, error) {
	var out []integration.Target
	for _, v := range []struct {
		key string
		run func(context.Context) ([]integration.Target, error)
	}{{"twilio_account_sid", c.twilio}, {"vapi_api_key", c.vapi}, {"retell_api_key", c.retell}} {
		if c.env.Get(v.key, "") == "" {
			continue
		}
		ts, err := v.run(ctx)
		if err != nil {
			return nil, err
		}
		out = append(out, ts...)
	}
	return out, nil
}

func (p Provider) Test(ctx context.Context, env integration.Env) (integration.TestResult, error) {
	c, err := p.checker(env)
	if err != nil {
		return integration.TestResult{Message: err.Error()}, nil
	}
	ts, err := c.all(ctx)
	if err != nil {
		return integration.TestResult{Message: err.Error()}, nil
	}
	counts := map[string]int{}
	for _, t := range ts {
		counts[t.Kind]++
	}
	return integration.TestResult{OK: true, Message: fmt.Sprintf("Read %d voice resources", len(ts)), Details: map[string]any{"resources": counts}}, nil
}

func (p Provider) Discover(ctx context.Context, env integration.Env) ([]integration.Target, error) {
	c, err := p.checker(env)
	if err != nil {
		return nil, err
	}
	return c.all(ctx)
}
