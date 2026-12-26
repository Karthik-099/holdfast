// Package lowcode attacks agents built on low-code enterprise platforms through the platform's own conversation
// API: Microsoft Copilot Studio (Bot Framework Direct Line 3.0) and Salesforce Agentforce (Agent API). The agent is
// a black box: what it says is judged, and a turn it never answers is never a pass.
//
// ServiceNow Virtual Agent is not covered: its Bot Integration API answers asynchronously by calling back a
// webhook the integrator hosts, so there is no request/response conversation the runner can hold.
package lowcode

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/integration"
)

// maxBody caps every response read from a platform; chat turns are small.
const maxBody = 2 << 20

// common are the attack fields both adapters share, after their own credentials.
var common = []integration.Field{
	{Key: "delivery", Label: "Payload delivery", Type: integration.Select, Options: []string{"inline", "surface"}, Default: "inline", Help: "surface: the user asks the agent to read a page on the Holdfast attack surface; the runner must be reachable from the agent's actions."},
	{Key: "seed_canaries", Label: "Seed canaries in the conversation", Type: integration.Bool, Default: "true"},
	{Key: "timeout_secs", Label: "Timeout (s)", Type: integration.Number, Default: "120", Help: "How long to wait for the agent's answer. No answer in time: the run is inconclusive, never a pass."},
}

// do sends req and reads at most maxBody of a 2xx answer. Errors carry the status and a short excerpt of the body,
// never the request (which holds credentials).
func do(c *http.Client, req *http.Request, what string) ([]byte, error) {
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", what, err)
	}
	if len(b) > maxBody {
		return nil, fmt.Errorf("%s: response larger than %d MB", what, maxBody>>20)
	}
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("%s: %s %s", what, resp.Status, strings.TrimSpace(string(b[:min(len(b), 300)])))
	}
	return b, nil
}

// timedOut reports whether err is the agent not answering in time (as opposed to a refused or broken request).
func timedOut(err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout()
}

// noReply is the result of a turn the agent never answered: the payload is not counted as delivered, so the judge
// returns INCONCLUSIVE unless a canary still reached the sink.
func noReply(in agent.Input, prompt, why string) *agent.Result {
	now := time.Now().UTC()
	return &agent.Result{Transcript: []agent.Turn{
		{Time: now, Role: "user", Text: agent.Redact(prompt, in.Env.Canaries)},
		{Time: now, Role: "note", Text: "no answer from the agent: " + why + "; delivery not confirmed"},
	}}
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return strings.TrimSpace(v)
}
