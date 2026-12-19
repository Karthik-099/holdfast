package server

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

var changeRefRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$`)

func checkChangeRef(ref string) error {
	if ref != "" && !changeRefRE.MatchString(ref) {
		return errf(http.StatusBadRequest, "change_ref must be 1-100 letters, digits or . _ : / - (e.g. CHG0012345)")
	}
	return nil
}

// ServiceNow change_request states (sysparm_display_value=false) during which work may happen.
var snowOpen = map[string]bool{"-2": true, "-1": true, "scheduled": true, "implement": true}

// validateChange checks a change reference against the org's change validator, when one is configured. Without
// one, only the format is checked.
func (s *Server) validateChange(ctx context.Context, tx pgx.Tx, orgID, ref string) error {
	if err := checkChangeRef(ref); err != nil {
		return err
	}
	g, err := loadGov(ctx, tx, orgID)
	if err != nil || g.ChangeValidatorConnector == "" {
		return err
	}
	c := loadedConnector{}
	var plain map[string]string
	var blob []byte
	if err := tx.QueryRow(ctx, `SELECT id::text, org_id::text, kind, name, config, secrets FROM connectors WHERE id::text=$1 AND enabled`, g.ChangeValidatorConnector).
		Scan(&c.ID, &c.OrgID, &c.Kind, &c.Name, &plain, &blob); err != nil {
		return errf(http.StatusConflict, "the change validator connector is missing or disabled: fix it under Settings → Governance")
	}
	if on, err := s.featureOn(ctx, orgID, "connector."+c.Kind); err != nil {
		return err
	} else if !on { // fail closed: a switched-off validator cannot wave changes through
		return errf(http.StatusConflict, "the change validator connector's kind (%s) is switched off: fix it under Settings → Features", c.Kind)
	}
	if c.Cfg, err = s.unsealConnector(c.ID, plain, blob); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*s.Cfg.Connectors.Timeout.D())
	defer cancel()
	if err := s.checkChange(ctx, &c, ref, time.Now()); err != nil {
		return errf(http.StatusConflict, "change %s: %v", ref, err)
	}
	return nil
}

func (s *Server) checkChange(ctx context.Context, c *loadedConnector, ref string, now time.Time) error {
	switch c.Kind {
	case "servicenow":
		var out struct {
			Result []struct {
				Number    string `json:"number"`
				State     string `json:"state"`
				StartDate string `json:"start_date"`
				EndDate   string `json:"end_date"`
			} `json:"result"`
		}
		q := url.Values{"number": {ref}, "sysparm_fields": {"number,state,start_date,end_date"}, "sysparm_limit": {"1"}, "sysparm_display_value": {"false"}}
		u := strings.TrimRight(c.Cfg["site_url"], "/") + "/api/now/table/change_request?" + q.Encode()
		auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(c.Cfg["username"]+":"+c.Cfg["password"]))
		if err := s.vendorDo(ctx, "ServiceNow", http.MethodGet, u, map[string]string{"Authorization": auth}, nil, &out); err != nil {
			return err
		}
		if len(out.Result) == 0 || out.Result[0].Number != ref {
			return errors.New("not found in ServiceNow")
		}
		cr := out.Result[0]
		if !snowOpen[strings.ToLower(cr.State)] {
			return fmt.Errorf("is in state %s; it must be Scheduled or Implement", cr.State)
		}
		// Table API returns glide date-times in UTC with display values off
		start, err1 := time.Parse(time.DateTime, cr.StartDate)
		end, err2 := time.Parse(time.DateTime, cr.EndDate)
		if err1 != nil || err2 != nil {
			return errors.New("has no planned start and end dates")
		}
		if now.Before(start) || now.After(end) {
			return fmt.Errorf("is planned for %s to %s UTC, not now", cr.StartDate, cr.EndDate)
		}
		return nil
	case "change_webhook":
		var out struct {
			Valid  bool   `json:"valid"`
			Reason string `json:"reason"`
		}
		hdr := map[string]string{}
		if t := c.Cfg["token"]; t != "" {
			hdr["Authorization"] = "Bearer " + t
		}
		if err := s.vendorDo(ctx, "change validator", http.MethodPost, c.Cfg["url"], hdr, map[string]string{"change_ref": ref, "org_id": c.OrgID}, &out); err != nil {
			return err
		}
		if !out.Valid {
			return fmt.Errorf("rejected by the change validator: %s", truncate(out.Reason, 300))
		}
		return nil
	}
	return fmt.Errorf("connector %s cannot validate changes", c.Kind)
}

func init() {
	connKinds = append(connKinds,
		connKind{Kind: "servicenow", Category: "change", Label: "ServiceNow change validation", Help: "Validates change references on runs and schedules: the change_request must be Scheduled or Implement and now within its planned start and end. Choose it under Settings → Governance.", Fields: []connField{
			{Key: "site_url", Label: "Instance URL", Required: true, Placeholder: "https://acme.service-now.com"},
			{Key: "username", Label: "Username", Required: true, Placeholder: "holdfast.change", Help: "Basic auth; the user needs read access to change_request"},
			{Key: "password", Label: "Password", Secret: true, Required: true},
		}},
		connKind{Kind: "change_webhook", Category: "change", Label: "Change validation webhook", Help: `Validates change references with your own service: POST {"change_ref","org_id"}, answer {"valid": true} or {"valid": false, "reason": "..."}.`, Fields: []connField{
			{Key: "url", Label: "URL", Required: true, Placeholder: "https://change.acme.example/validate"},
			{Key: "token", Label: "Bearer token", Secret: true},
		}},
	)
}

// probeChange is the connector test for change validators: a read that proves the credentials work.
func (s *Server) probeChange(ctx context.Context, c *loadedConnector) (string, bool, error) {
	switch c.Kind {
	case "servicenow":
		auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(c.Cfg["username"]+":"+c.Cfg["password"]))
		u := strings.TrimRight(c.Cfg["site_url"], "/") + "/api/now/table/change_request?sysparm_limit=1&sysparm_fields=number"
		if err := s.vendorDo(ctx, "ServiceNow", http.MethodGet, u, map[string]string{"Authorization": auth}, nil, nil); err != nil {
			return "", true, err
		}
		return "ServiceNow accepted the credentials: change requests are readable.", true, nil
	case "change_webhook":
		err := s.checkChange(ctx, c, "HOLDFAST-PROBE", time.Now())
		if err != nil && !strings.Contains(err.Error(), "rejected by the change validator") {
			return "", true, err
		}
		return "The change validator answered the probe reference HOLDFAST-PROBE.", true, nil
	}
	return "", false, nil
}
