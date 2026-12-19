package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// slackCall calls a Slack Web API method: GET (query in method) when body is nil, JSON POST otherwise.
// Slack answers 200 with ok=false on failure, so the error code is translated here.
func (s *Server) slackCall(ctx context.Context, c *loadedConnector, method string, body map[string]any) (map[string]any, error) {
	verb := http.MethodGet
	var b any
	if body != nil {
		verb, b = http.MethodPost, body
	}
	var out map[string]any
	if err := s.vendorDo(ctx, "Slack", verb, vendorBase["slack"]+"/"+method, map[string]string{"Authorization": "Bearer " + c.Cfg["bot_token"]}, b, &out); err != nil {
		return nil, err
	}
	if ok, _ := out["ok"].(bool); ok {
		return out, nil
	}
	code, _ := out["error"].(string)
	msg := map[string]string{ //nolint:gosec // G101: error explanations, not credentials
		"not_in_channel":    "the app is not in channel " + c.Cfg["channel"] + "; invite it with /invite @your-app",
		"channel_not_found": "channel " + c.Cfg["channel"] + " was not found; use the channel ID (C…) and invite the app",
		"invalid_auth":      "the bot token was rejected; check it is the xoxb- token of the installed app",
		"not_authed":        "no bot token was sent",
		"token_revoked":     "the bot token was revoked; reinstall the app and paste the new token",
		"account_inactive":  "the bot token belongs to a deactivated app or user",
		"user_not_found":    "Slack does not know that user",
	}[code]
	if code == "missing_scope" {
		needed, _ := out["needed"].(string)
		msg = "the bot token lacks the " + needed + " scope; add chat:write, users:read and users:read.email and reinstall the app"
	}
	if msg == "" {
		msg = code
	}
	return nil, fmt.Errorf("%s refused %s: %s", "Slack", strings.SplitN(method, "?", 2)[0], msg)
}

func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func approvalText(ev *Event) string {
	name := slackEscape(ev.ScenarioName)
	if ev.URL != "" {
		name = "<" + ev.URL + "|" + name + ">"
	}
	by, _ := ev.Data["requested_by"].(string)
	return fmt.Sprintf("*Run awaiting approval*\n%s (%s, %s) against *%s*\nRequested by %s · run %#q",
		name, slackEscape(ev.ScenarioID), slackEscape(ev.Severity), slackEscape(ev.Subject), slackEscape(by), slackEscape(ev.RunID))
}

// deliverSlack posts approval requests with buttons and, once someone decides (here or in the console), replaces
// the buttons with the outcome.
func (s *Server) deliverSlack(ctx context.Context, tx pgx.Tx, c *loadedConnector, ev *Event) error {
	obj := "run/" + ev.RunID
	switch ev.Type {
	case evRunAwaiting:
		text := approvalText(ev)
		btn := func(label, id, style string) map[string]any {
			return map[string]any{"type": "button", "text": map[string]string{"type": "plain_text", "text": label}, "action_id": id, "value": ev.RunID, "style": style}
		}
		approve := btn("Approve", "holdfast_approve", "primary")
		approve["confirm"] = map[string]any{"title": map[string]string{"type": "plain_text", "text": "Approve this run?"},
			"text":    map[string]string{"type": "mrkdwn", "text": "The scenario will run against *" + slackEscape(ev.Subject) + "*."},
			"confirm": map[string]string{"type": "plain_text", "text": "Approve"}, "deny": map[string]string{"type": "plain_text", "text": "Cancel"}}
		out, err := s.slackCall(ctx, c, "chat.postMessage", map[string]any{"channel": c.Cfg["channel"], "text": "Holdfast run awaiting approval: " + ev.ScenarioName,
			"blocks": []any{
				map[string]any{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": text}},
				map[string]any{"type": "actions", "block_id": "holdfast_decision", "elements": []any{approve, btn("Reject", "holdfast_reject", "danger"), haltButton(ev.RunID)}},
			}})
		if err != nil {
			return err
		}
		ts, _ := out["ts"].(string)
		ch, _ := out["channel"].(string)
		_, err = tx.Exec(ctx, `INSERT INTO connector_links (org_id, connector_id, object, external_id, external_key) VALUES ($1,$2,$3,$4,$5)
			ON CONFLICT (connector_id, object) DO NOTHING`, c.OrgID, c.ID, obj, ts, ch)
		return err
	case evHalted, evHaltResumeRequested, evHaltResumed:
		text := ":rotating_light: *" + slackEscape(ev.Summary) + "*"
		if ev.URL != "" {
			text += "\n<" + ev.URL + "|Open the kill switch>"
		}
		_, err := s.slackCall(ctx, c, "chat.postMessage", map[string]any{"channel": c.Cfg["channel"], "text": ev.Summary,
			"blocks": []any{map[string]any{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": text}}}})
		return err
	case evRunDecided:
		var ts, ch string
		err := tx.QueryRow(ctx, `SELECT external_id, external_key FROM connector_links WHERE connector_id::text=$1 AND object=$2 AND state='open'`, c.ID, obj).Scan(&ts, &ch)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		decision, _ := ev.Data["decision"].(string)
		mark := map[string]string{"approved": ":white_check_mark: *Approved*", "rejected": ":no_entry: *Rejected*"}[decision]
		text := fmt.Sprintf("%s by %s\n%s (%s) against *%s* · run %#q", mark, slackEscape(ev.Actor), slackEscape(ev.ScenarioName), slackEscape(ev.ScenarioID), slackEscape(ev.Subject), slackEscape(ev.RunID))
		if _, err := s.slackCall(ctx, c, "chat.update", map[string]any{"channel": ch, "ts": ts, "text": "Holdfast run " + decision,
			"blocks": []any{map[string]any{"type": "section", "text": map[string]string{"type": "mrkdwn", "text": text}}}}); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE connector_links SET state='closed', updated_at=now() WHERE connector_id::text=$1 AND object=$2`, c.ID, obj)
		return err
	}
	return nil
}

// parseUserMap reads "U012AB3CD=alice@acme.example, U045EF6GH=bob@acme.example".
func parseUserMap(v string) (map[string]string, error) {
	out := map[string]string{}
	for _, kv := range strings.Split(v, ",") {
		if strings.TrimSpace(kv) == "" {
			continue
		}
		k, e, ok := strings.Cut(kv, "=")
		k, e = strings.TrimSpace(k), strings.TrimSpace(e)
		if !ok || k == "" || !strings.Contains(e, "@") {
			return nil, fmt.Errorf("user mapping %q must look like U012AB3CD=alice@acme.example", strings.TrimSpace(kv))
		}
		out[k] = e
	}
	return out, nil
}

// slackSignatureOK verifies Slack's request signature (v0, HMAC-SHA256 over "v0:timestamp:body") and refuses
// requests outside the replay window.
func slackSignatureOK(secret, ts, sig string, body []byte, now time.Time, skew time.Duration) bool {
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || secret == "" {
		return false
	}
	if d := now.Sub(time.Unix(t, 0)); d > skew || d < -skew {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + ts + ":"))
	mac.Write(body)
	return hmac.Equal([]byte("v0="+hex.EncodeToString(mac.Sum(nil))), []byte(sig))
}

// slackEmail maps a Slack user to an email: the connector's explicit mapping first, otherwise the profile email
// Slack reports. Guests, bots and deactivated users are refused.
func (s *Server) slackEmail(ctx context.Context, c *loadedConnector, userID string) (string, error) {
	m, _ := parseUserMap(c.Cfg["user_map"])
	if e, ok := m[userID]; ok {
		return e, nil
	}
	out, err := s.slackCall(ctx, c, "users.info?user="+url.QueryEscape(userID), nil)
	if err != nil {
		return "", err
	}
	var u struct {
		Deleted           bool  `json:"deleted"`
		IsBot             bool  `json:"is_bot"`
		IsRestricted      bool  `json:"is_restricted"`
		IsUltraRestricted bool  `json:"is_ultra_restricted"`
		IsEmailConfirmed  *bool `json:"is_email_confirmed"`
		Profile           struct {
			Email string `json:"email"`
		} `json:"profile"`
	}
	b, _ := json.Marshal(out["user"])
	_ = json.Unmarshal(b, &u)
	switch {
	case u.Deleted || u.IsBot:
		return "", errors.New("deactivated users and bots cannot approve runs")
	case u.IsRestricted || u.IsUltraRestricted:
		return "", errors.New("guest accounts in Slack cannot approve runs")
	case u.IsEmailConfirmed != nil && !*u.IsEmailConfirmed:
		return "", errors.New("your Slack email is not confirmed")
	case u.Profile.Email == "":
		return "", errors.New("the app cannot see your email in Slack (it needs the users:read.email scope)")
	}
	return u.Profile.Email, nil
}

// slackActions handles Slack's interactivity callback for one connector. Public, but every request must carry
// a valid signature from that connector's signing secret; the clicking user must map to a Holdfast user in the
// connector's org with the approver role. The decision goes through decideRun, the console's code path.
func (s *Server) slackActions(w http.ResponseWriter, r *http.Request) error {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	if err != nil {
		return errf(http.StatusRequestEntityTooLarge, "body too large")
	}
	var c loadedConnector
	err = s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		var plain map[string]string
		var blob []byte
		if err := tx.QueryRow(r.Context(), `SELECT id::text, org_id::text, kind, name, config, secrets FROM connectors WHERE id::text=$1 AND kind='slack' AND enabled`,
			r.PathValue("id")).Scan(&c.ID, &c.OrgID, &c.Kind, &c.Name, &plain, &blob); err != nil {
			return err
		}
		c.Cfg, err = s.unsealConnector(c.ID, plain, blob)
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return errf(http.StatusUnauthorized, "invalid Slack signature")
	}
	if err != nil {
		return err
	}
	sig, skew := r.Header.Get("X-Slack-Signature"), s.Cfg.Connectors.SlackMaxSkew.D()
	if !slackSignatureOK(c.Cfg["signing_secret"], r.Header.Get("X-Slack-Request-Timestamp"), sig, body, time.Now(), skew) {
		return errf(http.StatusUnauthorized, "invalid Slack signature")
	}
	if err := s.requireFeature(r.Context(), c.OrgID, "connector.slack"); err != nil {
		return err
	}
	// a captured callback replayed inside the skew window carries a valid signature; each one is accepted once
	if first, err := s.firstSeen(r.Context(), c.ID+":"+sig, 2*skew); err != nil {
		return err
	} else if !first {
		return errf(http.StatusUnauthorized, "replayed Slack request")
	}
	form, _ := url.ParseQuery(string(body))
	var pl struct {
		Type string `json:"type"`
		Team struct {
			ID string `json:"id"`
		} `json:"team"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		Actions []struct {
			ActionID string `json:"action_id"`
			Value    string `json:"value"`
		} `json:"actions"`
		ResponseURL string `json:"response_url"`
	}
	if err := json.Unmarshal([]byte(form.Get("payload")), &pl); err != nil {
		return errf(http.StatusBadRequest, "invalid payload")
	}
	if pl.Type != "block_actions" || len(pl.Actions) == 0 {
		w.WriteHeader(http.StatusOK)
		return nil
	}
	act := pl.Actions[0]
	if act.ActionID != "holdfast_approve" && act.ActionID != "holdfast_reject" && act.ActionID != "holdfast_halt" {
		w.WriteHeader(http.StatusOK)
		return nil
	}
	approve, runID := act.ActionID == "holdfast_approve", act.Value
	var msg string
	var derr error
	if act.ActionID == "holdfast_halt" {
		msg, derr = s.slackHalt(r.Context(), &c, pl.Team.ID, pl.User.ID, runID)
	} else {
		msg, derr = s.slackDecide(r.Context(), &c, pl.Team.ID, pl.User.ID, runID, approve)
	}
	if derr != nil {
		msg = "Holdfast did not record your decision: " + derr.Error()
		auditErr := s.DB.InOrg(r.Context(), c.OrgID, func(tx pgx.Tx) error {
			return audit(r.Context(), tx, c.OrgID, "slack:"+pl.User.ID, "run.decision_refused", "run/"+runID,
				map[string]any{"via": "slack", "connector": c.ID, "approve": approve, "reason": derr.Error()})
		})
		if auditErr != nil {
			return auditErr
		}
	}
	s.slackReply(pl.ResponseURL, msg)
	return writeJSON(w, http.StatusOK, map[string]any{"response_type": "ephemeral", "replace_original": false, "text": msg})
}

// slackPrincipal maps the clicking Slack user to an active Holdfast user of the connector's org.
func (s *Server) slackPrincipal(ctx context.Context, c *loadedConnector, teamID, slackUser string) (*Principal, error) {
	if t := c.Cfg["team_id"]; t != "" && t != teamID {
		return nil, errors.New("this Slack workspace is not the one configured for the connector")
	}
	email, err := s.slackEmail(ctx, c, slackUser)
	if err != nil {
		return nil, err
	}
	p := Principal{OrgID: c.OrgID, Kind: "slack"}
	err = s.DB.InOrg(ctx, c.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT id::text, email, name, role FROM users WHERE lower(email)=lower($1) AND NOT disabled`, email).Scan(&p.UserID, &p.Email, &p.Name, &p.Role)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%s has no active Holdfast account in this organisation", email)
	}
	return &p, err
}

func (s *Server) slackDecide(ctx context.Context, c *loadedConnector, teamID, slackUser, runID string, approve bool) (string, error) {
	pp, err := s.slackPrincipal(ctx, c, teamID, slackUser)
	if err != nil {
		return "", err
	}
	p := *pp
	if !p.Role.AtLeast(Approver) {
		return "", fmt.Errorf("your Holdfast account %s has the %s role; deciding on runs needs approver", p.Email, p.Role)
	}
	if err := s.decideRun(ctx, &p, runID, approve, "slack", ""); err != nil {
		var ae *apiError
		switch {
		case errors.As(err, &ae):
			return "", errors.New(ae.Msg)
		case errors.Is(err, pgx.ErrNoRows):
			return "", errors.New("run not found in this organisation")
		}
		s.Log.Error("slack decision", "run", runID, "err", err)
		return "", errors.New("internal error; try again or use the console")
	}
	if approve {
		return "Approved run " + runID + " as " + p.Email + ".", nil
	}
	return "Rejected run " + runID + " as " + p.Email + ".", nil
}

// slackReply posts an ephemeral note to the clicking user via Slack's response_url, off the request path.
func (s *Server) slackReply(responseURL, text string) {
	u, err := url.Parse(responseURL)
	if err != nil || u.Scheme != "https" || u.Host != "hooks.slack.com" {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(s.baseCtx(), s.Cfg.Connectors.Timeout.D())
		defer cancel()
		if err := s.vendorDo(ctx, "Slack", http.MethodPost, responseURL, nil, map[string]any{"response_type": "ephemeral", "replace_original": false, "text": text}, nil); err != nil {
			s.Log.Warn("slack reply", "err", err)
		}
	}()
}

// firstSeen records a one-time value for ttl and reports whether it is new, across every replica: the insert wins
// once, and a conflicting live row means a replay. An expired row is taken over in the same statement.
func (s *Server) firstSeen(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	h := sha256.Sum256([]byte(key))
	err := s.DB.Pool.QueryRow(ctx, `INSERT INTO slack_replays AS x (sig_hash, expires_at) VALUES ($1, clock_timestamp() + $2 * interval '1 millisecond')
		ON CONFLICT (sig_hash) DO UPDATE SET expires_at = EXCLUDED.expires_at WHERE x.expires_at <= clock_timestamp()
		RETURNING true`, h[:], ttl.Milliseconds()).Scan(new(bool))
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func haltButton(runID string) map[string]any {
	return map[string]any{"type": "button", "text": map[string]string{"type": "plain_text", "text": "Halt testing"}, "action_id": "holdfast_halt", "value": runID,
		"style": "danger", "confirm": map[string]any{"title": map[string]string{"type": "plain_text", "text": "Halt testing?"},
			"text":    map[string]string{"type": "mrkdwn", "text": "Stops every attack on this agent (or cluster) and blocks new runs until a resume is approved."},
			"confirm": map[string]string{"type": "plain_text", "text": "Halt"}, "deny": map[string]string{"type": "plain_text", "text": "Cancel"}}}
}

// slackHalt is the Slack kill switch: a level 1 halt of the run's agent, or its cluster for a simulated run.
// Halting is the safe direction, so an approver may do it from Slack; resuming needs the console and step-up.
func (s *Server) slackHalt(ctx context.Context, c *loadedConnector, teamID, slackUser, runID string) (string, error) {
	p, err := s.slackPrincipal(ctx, c, teamID, slackUser)
	if err != nil {
		return "", err
	}
	if !p.Role.AtLeast(Approver) {
		return "", fmt.Errorf("your Holdfast account %s has the %s role; halting needs approver", p.Email, p.Role)
	}
	var h *Halt
	err = s.DB.InOrg(ctx, c.OrgID, func(tx pgx.Tx) error {
		in := haltIn{Level: 1, Reason: "halted from Slack by " + p.Email}
		var agent *string
		if err := tx.QueryRow(ctx, `SELECT cluster_id::text, agent_id::text FROM runs WHERE id=$1`, runID).Scan(&in.ScopeID, &agent); err != nil {
			return err
		}
		in.ScopeKind = "cluster"
		if agent != nil {
			in.ScopeKind, in.ScopeID = "agent", *agent
		}
		var err error
		h, err = s.createHalt(ctx, tx, c.OrgID, &in, p.Email, "slack")
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", errors.New("run not found in this organisation")
	}
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) {
			return "", errors.New(ae.Msg)
		}
		s.Log.Error("slack halt", "run", runID, "err", err)
		return "", errors.New("internal error; use the console kill switch")
	}
	return fmt.Sprintf("Halted %s %s (%d run(s) aborted). Resume from the Holdfast console.", h.ScopeKind, h.ScopeName, h.RunsAborted), nil
}
