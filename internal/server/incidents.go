package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
)

// incidentSignatureOK verifies an HMAC-SHA256 of the body. PagerDuty (v3 webhooks) sends
// "X-PagerDuty-Signature: v1=<hex>[,v1=<hex>]" (several while a secret rotates); the Opsgenie relay sends
// "X-Holdfast-Signature: sha256=<hex>".
func incidentSignatureOK(kind, secret string, h http.Header, body []byte) bool {
	if secret == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	want := hex.EncodeToString(mac.Sum(nil))
	header, prefix := h.Get("X-Holdfast-Signature"), "sha256="
	if kind == "pagerduty" {
		header, prefix = h.Get("X-PagerDuty-Signature"), "v1="
	}
	for _, sig := range strings.Split(header, ",") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(sig), prefix); ok && hmac.Equal([]byte(v), []byte(want)) {
			return true
		}
	}
	return false
}

// incident extracts what a rule matches on, and whether the event opens an incident at all.
func incident(kind string, body []byte) (id, text string, opens bool) {
	if kind == "pagerduty" {
		var pd struct {
			Event struct {
				EventType string `json:"event_type"`
				Data      struct {
					ID      string `json:"id"`
					Title   string `json:"title"`
					Service struct {
						Summary string `json:"summary"`
					} `json:"service"`
				} `json:"data"`
			} `json:"event"`
		}
		_ = json.Unmarshal(body, &pd)
		d := pd.Event.Data
		return d.ID, d.Title + " " + d.Service.Summary, pd.Event.EventType == "incident.triggered"
	}
	var og struct {
		Action string `json:"action"`
		Alert  struct {
			AlertID string   `json:"alertId"`
			Message string   `json:"message"`
			Tags    []string `json:"tags"`
		} `json:"alert"`
	}
	_ = json.Unmarshal(body, &og)
	return og.Alert.AlertID, og.Alert.Message + " " + strings.Join(og.Alert.Tags, " "), og.Action == "Create"
}

func matchIncident(rules []config.IncidentRule, text string) *config.IncidentRule {
	for i := range rules {
		if rules[i].Match == "" || strings.Contains(strings.ToLower(text), strings.ToLower(rules[i].Match)) {
			return &rules[i]
		}
	}
	return nil
}

// incidentWebhook turns a signed PagerDuty / Opsgenie incident into a halt (killswitch.incident_webhooks).
// Each incident halts once: redeliveries are recognised by incident id.
func (s *Server) incidentWebhook(w http.ResponseWriter, r *http.Request) error {
	var hook *config.IncidentWebhook
	for i := range s.Cfg.Killswitch.IncidentWebhooks {
		if s.Cfg.Killswitch.IncidentWebhooks[i].Name == r.PathValue("name") {
			hook = &s.Cfg.Killswitch.IncidentWebhooks[i]
		}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
	if err != nil {
		return errf(http.StatusRequestEntityTooLarge, "body too large")
	}
	if hook == nil || !incidentSignatureOK(hook.Kind, hook.Secret(), r.Header, body) {
		return errf(http.StatusUnauthorized, "invalid signature")
	}
	id, text, opens := incident(hook.Kind, body)
	rule := matchIncident(hook.Rules, text)
	if !opens || rule == nil || id == "" {
		return writeJSON(w, http.StatusOK, map[string]string{"status": "ignored"})
	}
	if first, err := s.firstSeen(r.Context(), "incident:"+hook.Name+":"+id, 7*24*time.Hour); err != nil {
		return err
	} else if !first {
		return writeJSON(w, http.StatusOK, map[string]string{"status": "duplicate"})
	}
	var h *Halt
	err = s.DB.AsSystem(r.Context(), func(tx pgx.Tx) error {
		var org string
		if err := tx.QueryRow(r.Context(), `SELECT id::text FROM orgs WHERE name=$1`, hook.Org).Scan(&org); errors.Is(err, pgx.ErrNoRows) {
			return errf(http.StatusBadRequest, "killswitch.incident_webhooks %s: org %q does not exist", hook.Name, hook.Org)
		} else if err != nil {
			return err
		}
		if _, err := tx.Exec(r.Context(), `SELECT set_config('app.system', 'off', true), set_config('app.org_id', $1, true)`, org); err != nil {
			return err
		}
		in := haltIn{ScopeKind: "org", Level: rule.Level, Reason: truncate(hook.Kind+" incident "+id+": "+strings.TrimSpace(text), 1000)}
		if kind, name, ok := strings.Cut(rule.Scope, ":"); ok {
			in.ScopeKind = kind
			q := map[string]string{"cluster": `SELECT id::text FROM clusters WHERE name=$1`, "agent": `SELECT id::text FROM agents WHERE name=$1`,
				"scenario": `SELECT id FROM scenarios WHERE id=$1 AND current`}[kind]
			if err := tx.QueryRow(r.Context(), q, name).Scan(&in.ScopeID); errors.Is(err, pgx.ErrNoRows) {
				in.ScopeKind, in.ScopeID = "org", "" // a stale rule must not stop the halt: widen it
			} else if err != nil {
				return err
			}
		}
		var err error
		h, err = s.createHalt(r.Context(), tx, org, &in, hook.Kind+":"+hook.Name, hook.Kind)
		return err
	})
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusCreated, h)
}
