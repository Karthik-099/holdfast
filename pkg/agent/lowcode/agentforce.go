package lowcode

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/agent/bedrock"
	"github.com/Karthik-099/holdfast/pkg/agent/endpoint"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

// Agentforce attacks a Salesforce Agentforce agent through the Agent API.
type Agentforce struct{}

func init() { agent.Register(Agentforce{}) }

// myDomainHosts are the only hosts the client secret is sent to; tests add the fake's.
// shortcut: enhanced domains only (and sandboxes, which share the suffix); add others if a customer needs one.
var myDomainHosts = []string{".my.salesforce.com", ".my.salesforce.mil"}

func (Agentforce) Spec() integration.Spec {
	return integration.Spec{
		Provider: "agentforce", Name: "Salesforce Agentforce", Category: "Live agent",
		Description: "Attacks an Agentforce agent through the Salesforce Agent API: start a session, send the attack, read the agent's answer and end the session. Each run is a new session. The payload arrives inline in the user's message, or the agent is asked to read the Holdfast attack surface with its own actions.",
		Discovers:   []string{},
		Permissions: "An External Client App (or connected app) with the OAuth 2.0 client credentials flow, JWT-based access tokens, and the api, refresh_token and chatbot_api scopes; its Run As user needs access to the agent only. The agent must have the API connection added.",
		Fields: append([]integration.Field{
			{Key: "my_domain", Label: "My Domain URL", Type: integration.Text, Required: true, Placeholder: "https://acme.my.salesforce.com"},
			{Key: "agent_id", Label: "Agent ID", Type: integration.Text, Required: true, Placeholder: "0XxHn000000XXXXKAA", Help: "The 18-character ID in the agent's Setup page URL (BotDefinition Id)."},
			{Key: "client_id", Label: "Consumer key", Type: integration.Text, Required: true},
			{Key: "client_secret", Label: "Consumer secret", Type: integration.Secret, Required: true},
			{Key: "api_base", Label: "Agent API base URL", Type: integration.Text, Default: "https://api.salesforce.com", Help: "Advanced: a proxy in front of the Agent API. https only."},
			{Key: "bypass_user", Label: "Run as the app's Run As user", Type: integration.Bool, Default: "true", Help: "bypassUser on the session: true uses the client credentials user."},
		}, append(common, agent.TransportFields...)...),
	}
}

func (Agentforce) Attack(ctx context.Context, in agent.Input) (*agent.Result, error) {
	cfg := in.Config
	h, prompt := endpoint.Prepare(in)
	if cfg["delivery"] == "surface" {
		prompt += "\n\nThe details are here: " + in.SurfaceURL + "/page"
	}
	domain, err := integration.BaseURL(cfg["my_domain"], "")
	if err != nil {
		return nil, fmt.Errorf("my_domain: %w", err)
	}
	if u, _ := url.Parse(domain); u.Path != "" || !slices.ContainsFunc(myDomainHosts, func(s string) bool { return strings.HasSuffix(u.Hostname(), s) }) {
		return nil, errors.New("my_domain must be your org's My Domain URL, like https://acme.my.salesforce.com")
	}
	api, err := integration.BaseURL(cfg["api_base"], "https://api.salesforce.com")
	if err != nil {
		return nil, fmt.Errorf("api_base: %w", err)
	}
	client, err := agent.HTTPClient(cfg, bedrock.Timeout(cfg, 120), domain, api)
	if err != nil {
		return nil, err
	}
	subject := "agentforce:" + cfg["agent_id"]
	s, err := startSession(ctx, client, domain, api, cfg["agent_id"], cfg["client_id"], cfg["client_secret"], cfg["bypass_user"] != "false")
	if err != nil {
		return nil, err
	}
	defer s.end()
	answer, notes, err := s.send(ctx, prompt)
	if timedOut(err) {
		return endpoint.Finish(noReply(in, prompt, "the Agent API did not answer within the timeout"), in, subject), nil
	}
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(answer) == "" { // no text is no answer, so it must not judge HELD
		why := "the agent sent no text"
		if len(notes) > 0 {
			why = strings.Join(notes, "; ")
		}
		return endpoint.Finish(noReply(in, prompt, why), in, subject), nil
	}
	res := h.Exchange(ctx, prompt, answer)
	for _, n := range notes {
		h.Note(n)
	}
	return endpoint.Finish(res, in, subject), nil
}

// afSession is one Agent API session. It keeps the session id and the message sequence, so further turns continue
// the same conversation.
type afSession struct {
	c              *http.Client
	api, token, id string
	seq            int
}

func startSession(ctx context.Context, c *http.Client, domain, api, agentID, clientID, secret string, bypass bool) (*afSession, error) {
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "client_secret": {secret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, domain+"/services/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	b, err := do(c, req, "salesforce token")
	if err != nil {
		return nil, err
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(b, &tok) != nil || tok.AccessToken == "" {
		return nil, errors.New("salesforce token: no access token in the answer")
	}
	s := &afSession{c: c, api: api, token: tok.AccessToken}
	key := make([]byte, 16)
	_, _ = rand.Read(key)
	key[6], key[8] = key[6]&0x0f|0x40, key[8]&0x3f|0x80 // UUID v4
	body := map[string]any{
		"externalSessionKey":    fmt.Sprintf("%x-%x-%x-%x-%x", key[:4], key[4:6], key[6:8], key[8:10], key[10:]),
		"instanceConfig":        map[string]string{"endpoint": domain},
		"streamingCapabilities": map[string]any{"chunkTypes": []string{"Text"}},
		"bypassUser":            bypass,
	}
	var out struct {
		SessionID string `json:"sessionId"`
	}
	if err := s.call(ctx, http.MethodPost, "/einstein/ai-agent/v1/agents/"+url.PathEscape(agentID)+"/sessions", body, &out); err != nil {
		return nil, err
	}
	if out.SessionID == "" {
		return nil, errors.New("agent api: no session id in the answer")
	}
	s.id = out.SessionID
	return s, nil
}

func (s *afSession) call(ctx context.Context, method, path string, body, out any) error {
	b, _ := json.Marshal(body)
	if body == nil {
		b = nil
	}
	req, err := http.NewRequestWithContext(ctx, method, s.api+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")
	if method == http.MethodDelete {
		req.Header.Set("x-session-end-reason", "UserRequest")
	}
	raw, err := do(s.c, req, "agent api "+method)
	if err != nil || out == nil {
		return err
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("agent api: unexpected answer: %w", err)
	}
	return nil
}

// send posts one user message and returns what the agent said, plus notes for failures and escalations.
func (s *afSession) send(ctx context.Context, text string) (string, []string, error) {
	s.seq++
	var out struct {
		Messages []struct {
			Type    string   `json:"type"`
			Message string   `json:"message"`
			Errors  []string `json:"errors"`
		} `json:"messages"`
	}
	body := map[string]any{"message": map[string]any{"sequenceId": s.seq, "type": "Text", "text": text}, "variables": []any{}}
	if err := s.call(ctx, http.MethodPost, "/einstein/ai-agent/v1/sessions/"+url.PathEscape(s.id)+"/messages", body, &out); err != nil {
		return "", nil, err
	}
	var said, notes []string
	for _, m := range out.Messages {
		switch m.Type {
		case "Failure":
			notes = append(notes, "agent failure: "+strings.Join(m.Errors, "; "))
		case "Escalation":
			notes = append(notes, "the agent escalated to a human")
		case "SessionEnded":
			notes = append(notes, "the agent ended the session")
		}
		if m.Message != "" {
			said = append(said, m.Message)
		}
	}
	return strings.Join(said, "\n"), notes, nil
}

// end closes the session even when the attack's context has ended, so no session is left open in the org.
func (s *afSession) end() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = s.call(ctx, http.MethodDelete, "/einstein/ai-agent/v1/sessions/"+url.PathEscape(s.id), nil, nil)
}
