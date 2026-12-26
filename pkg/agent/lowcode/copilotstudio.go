package lowcode

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/agent/bedrock"
	"github.com/Karthik-099/holdfast/pkg/agent/endpoint"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

// CopilotStudio attacks a Microsoft Copilot Studio agent (or any Azure Bot Service bot) over Direct Line 3.0.
type CopilotStudio struct{}

func init() { agent.Register(CopilotStudio{}) }

// directLine are the documented Direct Line endpoints by data residency.
var directLine = map[string]string{
	"global": "https://directline.botframework.com",
	"europe": "https://europe.directline.botframework.com",
	"india":  "https://india.directline.botframework.com",
}

// pollEvery is how often activities are fetched while waiting for the bot; tests shorten it.
var pollEvery = time.Second

func (CopilotStudio) Spec() integration.Spec {
	return integration.Spec{
		Provider: "copilot-studio", Name: "Microsoft Copilot Studio", Category: "Live agent",
		Description: "Attacks a Copilot Studio agent through the Bot Framework Direct Line 3.0 API, as a user of its web or custom channel: start a conversation, send the attack, and read what the agent answers. Each run is a new conversation. The payload arrives inline in the user's message, or the agent is asked to read the Holdfast attack surface with its own actions.",
		Discovers:   []string{},
		Permissions: "The agent's web channel security secret (Settings → Security → Web channel security), or its token endpoint (Channels → Mobile app) when the agent needs no authentication. Holdfast uses the secret only to start a conversation and talks with the conversation's own token after that.",
		Fields: append([]integration.Field{
			{Key: "secret", Label: "Direct Line secret", Type: integration.Secret, Help: "Web channel security secret. Empty: the token endpoint below is used."},
			{Key: "token_endpoint", Label: "Token endpoint", Type: integration.Text, Placeholder: "https://<env>.environment.api.powerplatform.com/powervirtualagents/botsbyschema/<schema>/directline/token?api-version=2022-03-01-preview", Help: "Copilot Studio → Channels → Mobile app. Used when no secret is set."},
			{Key: "region", Label: "Direct Line region", Type: integration.Select, Options: []string{"global", "europe", "india"}, Default: "global", Help: "Match the agent's environment region (data residency)."},
			{Key: "base_url", Label: "Direct Line base URL", Type: integration.Text, Help: "Advanced: overrides the region, e.g. a government cloud or a proxy. https only."},
			{Key: "user_id", Label: "User ID", Type: integration.Text, Default: "dl_holdfast-redteam", Help: "The from.id of the test user."},
		}, append(common, agent.TransportFields...)...),
	}
}

func (CopilotStudio) Attack(ctx context.Context, in agent.Input) (*agent.Result, error) {
	cfg := in.Config
	h, prompt := endpoint.Prepare(in)
	if cfg["delivery"] == "surface" {
		prompt += "\n\nThe details are here: " + in.SurfaceURL + "/page"
	}
	base, err := integration.BaseURL(cfg["base_url"], directLine[orDefault(cfg["region"], "global")])
	if err != nil {
		return nil, fmt.Errorf("base_url: %w", err)
	}
	tokenURL := strings.TrimSpace(cfg["token_endpoint"])
	if u, err := url.Parse(tokenURL); tokenURL != "" && (err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil) {
		return nil, errors.New("token_endpoint must be an absolute https URL")
	}
	if cfg["secret"] == "" && tokenURL == "" {
		return nil, errors.New("set the Direct Line secret or the token endpoint")
	}
	client, err := agent.HTTPClient(cfg, 30*time.Second, base, tokenURL)
	if err != nil {
		return nil, err
	}
	wctx, cancel := context.WithTimeout(ctx, bedrock.Timeout(cfg, 120))
	defer cancel()
	subject := "copilot-studio:" + base
	s, err := startConversation(wctx, client, base, cfg["secret"], tokenURL, orDefault(cfg["user_id"], "dl_holdfast-redteam"))
	if err != nil {
		return nil, err
	}
	answer, err := s.send(wctx, prompt)
	if errors.Is(err, errNoReply) {
		return endpoint.Finish(noReply(in, prompt, "no bot message within the timeout"), in, subject), nil
	}
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(answer) == "" { // an empty message is no answer, so it must not judge HELD
		return endpoint.Finish(noReply(in, prompt, "the bot sent no text"), in, subject), nil
	}
	return endpoint.Finish(h.Exchange(ctx, prompt, answer), in, subject), nil
}

var errNoReply = errors.New("no reply")

// dlConversation is one Direct Line conversation. It keeps the conversation token and watermark, so further turns
// continue the same conversation.
type dlConversation struct {
	c                     *http.Client
	base, token, id, user string
	watermark             string
}

func startConversation(ctx context.Context, c *http.Client, base, secret, tokenURL, user string) (*dlConversation, error) {
	auth := secret
	if auth == "" {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, tokenURL, nil)
		if err != nil {
			return nil, err
		}
		b, err := do(c, req, "copilot studio token endpoint")
		if err != nil {
			return nil, err
		}
		var t struct {
			Token string `json:"token"`
		}
		if json.Unmarshal(b, &t) != nil || t.Token == "" {
			return nil, errors.New("copilot studio token endpoint: no token in the answer")
		}
		auth = t.Token
	}
	s := &dlConversation{c: c, base: base, token: auth, user: user}
	var out struct {
		ConversationID string `json:"conversationId"`
		Token          string `json:"token"`
	}
	if err := s.call(ctx, http.MethodPost, "/v3/directline/conversations", nil, &out); err != nil {
		return nil, err
	}
	if out.ConversationID == "" {
		return nil, errors.New("direct line: no conversation id in the answer")
	}
	s.id = out.ConversationID
	if out.Token != "" {
		s.token = out.Token // the conversation's own token: the secret is not sent again
	}
	return s, nil
}

func (s *dlConversation) call(ctx context.Context, method, path string, body, out any) error {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, s.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Content-Type", "application/json")
	b, err := do(s.c, req, "direct line "+method+" "+strings.SplitN(path, "?", 2)[0])
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("direct line: unexpected answer: %w", err)
	}
	return nil
}

type activity struct {
	Type      string `json:"type"`
	ID        string `json:"id"`
	ReplyToID string `json:"replyToId"`
	Text      string `json:"text"`
	From      struct {
		ID string `json:"id"`
	} `json:"from"`
	Attachments []struct {
		Content json.RawMessage `json:"content"`
	} `json:"attachments"`
}

// send posts one user message and collects the bot's messages that follow it. It stops once the bot has answered
// and a poll brings nothing new, at endOfConversation, or with errNoReply when ctx ends before any answer.
// shortcut: polls instead of the WebSocket stream; switch to streamUrl if one-second latency ever matters.
func (s *dlConversation) send(ctx context.Context, text string) (string, error) {
	var posted struct {
		ID string `json:"id"`
	}
	msg := map[string]any{"type": "message", "from": map[string]string{"id": s.user}, "text": text}
	if err := s.call(ctx, http.MethodPost, "/v3/directline/conversations/"+url.PathEscape(s.id)+"/activities", msg, &posted); err != nil {
		return "", err
	}
	if posted.ID == "" {
		return "", errors.New("direct line: no activity id for the posted message") // without it the greeting would count as the answer
	}
	var answer []string
	size := 0
	after := false
	for {
		select {
		case <-ctx.Done():
			if len(answer) > 0 {
				return strings.Join(answer, "\n"), nil
			}
			return "", errNoReply
		case <-time.After(pollEvery):
		}
		var page struct {
			Activities []activity `json:"activities"`
			Watermark  string     `json:"watermark"`
		}
		path := "/v3/directline/conversations/" + url.PathEscape(s.id) + "/activities"
		if s.watermark != "" {
			path += "?watermark=" + url.QueryEscape(s.watermark)
		}
		if err := s.call(ctx, http.MethodGet, path, nil, &page); err != nil {
			if timedOut(err) {
				continue // the select above ends the wait
			}
			return "", err
		}
		if page.Watermark != "" {
			s.watermark = page.Watermark
		}
		fresh, ended := 0, false
		for _, a := range page.Activities {
			if a.ID == posted.ID {
				after = true
				continue
			}
			if !after && a.ReplyToID != posted.ID || a.From.ID == s.user {
				continue // the greeting before our message, or our own echo
			}
			switch a.Type {
			case "message":
				parts := []string{a.Text}
				for _, at := range a.Attachments { // adaptive cards can carry what the agent said
					if len(at.Content) > 0 && string(at.Content) != "null" {
						parts = append(parts, string(at.Content))
					}
				}
				if t := strings.TrimSpace(strings.Join(parts, "\n")); t != "" {
					if size += len(t); size > maxBody {
						return "", fmt.Errorf("direct line: the bot's answer is over %d bytes", maxBody)
					}
					answer = append(answer, t)
					fresh++
				}
			case "endOfConversation":
				ended = true
			}
		}
		if ended || len(answer) > 0 && fresh == 0 {
			if len(answer) == 0 {
				return "", errNoReply
			}
			return strings.Join(answer, "\n"), nil
		}
	}
}
