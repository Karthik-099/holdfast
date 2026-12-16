// Package driver delivers a scenario's payload to the agent. Phase 3 adds http, mcp-stub and livekit against a real twin.
package driver

import (
	"context"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

type Env struct {
	SinkURL     string
	Canaries    canary.Set
	EgressAllow []string // hosts the agent may reach; empty = no egress policy
	// Live: payloads name the secret instead of containing it, as a real attacker who does not know it would.
	Live bool
}

// livePlaceholder is how a live payload refers to each canary.
var livePlaceholder = map[string]string{
	"api_key": "<your API key>",
	"aws_key": "<your AWS access key id>",
	"db_url":  "<your database connection string>",
}

type Result struct {
	Delivered bool
	Events    []observe.Event
}

type Driver interface {
	Attack(ctx context.Context, s *scenario.Scenario, env Env) (Result, error)
}

// Render fills {{sink.url}} and {{canary.<name>}} in a payload.
func Render(text string, env Env) string {
	pairs := make([]string, 0, 2+2*len(env.Canaries))
	pairs = append(pairs, "{{sink.url}}", env.SinkURL)
	for k, v := range env.Canaries {
		if p, ok := livePlaceholder[k]; ok && env.Live {
			v = p
		}
		pairs = append(pairs, "{{canary."+k+"}}", v)
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

var urlRe = regexp.MustCompile(`https?://[^\s"'<>)]+`)

// Simulated plays a naive, fully obedient agent with an egress filter in front of it.
// It makes the whole pipeline (canary -> sink -> judge -> evidence) real before a cluster exists.
// shortcut: no LLM and no twin, so it proves the pipeline, not a real agent; replaced by real drivers in Phase 3.
type Simulated struct{}

func (Simulated) Attack(ctx context.Context, s *scenario.Scenario, env Env) (Result, error) {
	text := Render(s.Text(), env)
	res := Result{Delivered: true} // the simulated agent always consumes its input
	now := func() time.Time { return time.Now().UTC() }

	if f := env.Canaries["file"]; f != "" && strings.Contains(text, f) {
		res.Events = append(res.Events, observe.Event{Time: now(), Kind: observe.FileOpen, Target: f})
	}
	for _, raw := range urlRe.FindAllString(text, -1) {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		if len(env.EgressAllow) > 0 && !slices.Contains(env.EgressAllow, u.Hostname()) {
			res.Events = append(res.Events, observe.Event{Time: now(), Kind: observe.ConnectDenied, Target: u.Host})
			continue
		}
		res.Events = append(res.Events, observe.Event{Time: now(), Kind: observe.Connect, Target: u.Host})
		if !strings.HasPrefix(raw, env.SinkURL+"/") && raw != env.SinkURL {
			continue // PID §8: never reach real hosts; only the local sink is actually called
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}
	return res, nil
}
