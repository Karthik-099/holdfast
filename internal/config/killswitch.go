package config

import (
	"errors"
	"fmt"
	"os"
	"regexp"
)

// Killswitch configures halts: who may resume them and how paging incidents map to halts.
type Killswitch struct {
	// SingleAdminResume lets an org with exactly one active admin resume a halt without a second person.
	// Off by default: resume is four-eyes.
	SingleAdminResume bool `yaml:"single_admin_resume" env:"HOLDFAST_KILLSWITCH_SINGLE_ADMIN_RESUME"`
	// StepUpWindow: a session signed in this recently counts as step-up (re-login). Default 5m.
	StepUpWindow Duration `yaml:"step_up_window" env:"HOLDFAST_KILLSWITCH_STEP_UP_WINDOW"`
	// IncidentWebhooks turn PagerDuty / Opsgenie incidents into halts: POST /integrations/incidents/{name}.
	IncidentWebhooks []IncidentWebhook `yaml:"incident_webhooks"`
}

// IncidentWebhook is one signed incident source. The HMAC secret is read from the environment variable named by
// secret_env, so it never sits in the config file or in redacted config output.
type IncidentWebhook struct {
	Name      string         `yaml:"name"`
	Kind      string         `yaml:"kind"` // pagerduty (X-PagerDuty-Signature) | opsgenie (X-Holdfast-Signature, via a relay)
	Org       string         `yaml:"org"`  // org name
	SecretEnv string         `yaml:"secret_env"`
	Rules     []IncidentRule `yaml:"rules"` // first match wins; no match, no halt
}

// IncidentRule maps incidents whose title or service contains Match (case-insensitive; empty matches all) to a halt.
type IncidentRule struct {
	Match string `yaml:"match"`
	Scope string `yaml:"scope"` // org | cluster:<name> | agent:<name> | scenario:<id>
	Level int    `yaml:"level"` // 1-3, default 1
}

func (w IncidentWebhook) Secret() string { return os.Getenv(w.SecretEnv) }

var webhookName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
var incidentScope = regexp.MustCompile(`^(org|(cluster|agent|scenario):.+)$`)

func (k Killswitch) validate() error {
	var errs []error
	seen := map[string]bool{}
	for _, w := range k.IncidentWebhooks {
		if !webhookName.MatchString(w.Name) || seen[w.Name] {
			errs = append(errs, fmt.Errorf("killswitch.incident_webhooks: name %q must be unique, lowercase letters, digits or dashes", w.Name))
		}
		seen[w.Name] = true
		if w.Kind != "pagerduty" && w.Kind != "opsgenie" {
			errs = append(errs, fmt.Errorf("killswitch.incident_webhooks %s: kind must be pagerduty or opsgenie", w.Name))
		}
		if w.Org == "" || w.SecretEnv == "" || len(w.Secret()) < 16 {
			errs = append(errs, fmt.Errorf("killswitch.incident_webhooks %s: org and secret_env (naming a set variable, 16+ characters) are required", w.Name))
		}
		for _, r := range w.Rules {
			if !incidentScope.MatchString(r.Scope) || r.Level < 0 || r.Level > 3 {
				errs = append(errs, fmt.Errorf("killswitch.incident_webhooks %s: rule scope %q must be org or cluster:|agent:|scenario:<name>, level 1-3", w.Name, r.Scope))
			}
		}
	}
	if k.StepUpWindow.D() < 0 || k.StepUpWindow.D() > 15*60e9 {
		errs = append(errs, errors.New("killswitch.step_up_window must be at most 15m"))
	}
	return errors.Join(errs...)
}
