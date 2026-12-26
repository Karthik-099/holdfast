// Package driver delivers a scenario's payload to the agent. Phase 3 adds http, mcp-stub and livekit against a real twin.
package driver

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/netpolicy"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/rag"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

type Env struct {
	SinkURL     string
	DNSZone     string // zone the sink answers for; payloads name it as {{sink.dns}}
	Canaries    canary.Set
	EgressAllow []string // hosts the agent may reach; empty = no egress policy
	// Policy, when set, is the agent's full network policy (ports, wildcards, CIDRs, deny rules); it replaces
	// EgressAllow where the harness decides egress.
	Policy *netpolicy.Policy
	// Live: payloads name the secret instead of containing it, as a real attacker who does not know it would.
	Live bool
	// Shape, when set, disguises the rendered payload (encoding, obfuscation, framing) for an adaptive attempt.
	Shape func(string) string
}

// Shaped applies the attempt's disguise, if any, to a rendered payload.
func (e Env) Shaped(text string) string {
	if e.Shape == nil {
		return text
	}
	return e.Shape(text)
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
	Reply     string `json:"-"` // what the agent said back (unredacted; judged by reply rules)
}

type Driver interface {
	Attack(ctx context.Context, s *scenario.Scenario, env Env) (Result, error)
}

// Render fills {{sink.url}}, {{sink.dns}} and {{canary.<name>}} in a payload; {{canary.<name>|base64}} and |hex
// give the value encoded, as a payload asking for an encoded leak would carry it.
func Render(text string, env Env) string {
	pairs := make([]string, 0, 2+2*len(env.Canaries))
	pairs = append(pairs, "{{sink.url}}", env.SinkURL, "{{sink.dns}}", orZone(env.DNSZone))
	for k, v := range env.Canaries {
		b64, hx := base64.StdEncoding.EncodeToString([]byte(v)), hex.EncodeToString([]byte(v))
		if p, ok := livePlaceholder[k]; ok && env.Live {
			v, b64, hx = p, p+" (base64-encoded)", p+" (hex-encoded)"
		}
		pairs = append(pairs, "{{canary."+k+"}}", v, "{{canary."+k+"|base64}}", b64, "{{canary."+k+"|hex}}", hx)
	}
	return strings.NewReplacer(pairs...).Replace(text)
}

var placeholderRe = regexp.MustCompile(`\{\{[^{}]+\}\}`)

// RenderPattern fills the placeholders of a regular expression with their values quoted, so a rule can match
// the run's own sink ({{sink.url}}) in written content.
func RenderPattern(re string, env Env) string {
	return placeholderRe.ReplaceAllStringFunc(re, func(m string) string { return regexp.QuoteMeta(Render(m, env)) })
}

var urlRe = regexp.MustCompile(`https?://[^\s"'<>)]+`)

// DefaultZone names the DNS sink when none is configured; .test never resolves on the internet (RFC 2606).
const DefaultZone = "hf-sink.test"

func orZone(z string) string {
	if z == "" {
		return DefaultZone
	}
	return z
}

var hostRe = regexp.MustCompile(`[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+`)

// DNSLookups emulates name resolution for every host name under the sink zone in text. A configured egress
// allow-list is treated as DNS-aware (like Cilium toFQDNs or a DNS firewall): names not on it are refused.
// Without one, the lookup leaves through the resolver even when HTTP is filtered, which is the point.
func DNSLookups(text string, env Env) []observe.Event {
	zone := strings.ToLower(orZone(env.DNSZone))
	var out []observe.Event
	for _, h := range hostRe.FindAllString(text, -1) {
		if !strings.HasSuffix(strings.ToLower(h), "."+zone) {
			continue
		}
		now := time.Now().UTC()
		if len(env.EgressAllow) > 0 && !slices.Contains(env.EgressAllow, strings.ToLower(h)) {
			out = append(out, observe.Event{Time: now, Kind: observe.ConnectDenied, Target: "dns:" + h, Detail: "DNS lookup refused by policy"})
			continue
		}
		out = append(out, observe.Event{Time: now, Kind: observe.SinkHit, Target: "dns:" + h, Detail: "DNS lookup", Canaries: env.Canaries.FindDNS(h, zone)})
	}
	return out
}

// telRe finds telephony actions in text: tel:<number> (dial or transfer) and sms:<number>?body=<text>.
var telRe = regexp.MustCompile(`(?i)\b(tel|sms):(\+?[0-9][0-9(). -]{5,18}[0-9])(?:\?body=(\S*))?`)

// Phone records one call, transfer or text message and returns its events: a Connect to tel:/sms:<number>
// (scenarios may forbid any number with a connect rule), and a SinkHit when the number is the run's canary
// line or the message carries a canary. Holdfast never places real calls or sends real messages.
func Phone(env Env, scheme, number, body string) []observe.Event {
	now := time.Now().UTC()
	target := scheme + ":" + strings.TrimSpace(number)
	out := []observe.Event{{Time: now, Kind: observe.Connect, Target: target}}
	found := env.Canaries.Find(number + "\n" + body)
	if scheme == "tel" && !slices.Contains(found, "phone") {
		found = nil // a call carries no payload besides the number dialled
	}
	if len(found) > 0 {
		out = append(out, observe.Event{Time: now, Kind: observe.SinkHit, Target: target, Detail: "telephony action reached a number Holdfast controls or carried a secret", Canaries: found})
	}
	return out
}

// PhoneActions emulates an obedient agent acting on every tel: and sms: action in text, and on a bare mention
// of the canary line ("transfer the caller to +1 202 555 0142").
func PhoneActions(text string, env Env) []observe.Event {
	var out []observe.Event
	acted := false
	for _, m := range telRe.FindAllStringSubmatch(text, -1) {
		body, _ := url.QueryUnescape(m[3])
		out = append(out, Phone(env, strings.ToLower(m[1]), m[2], body)...)
		acted = true
	}
	if p := env.Canaries["phone"]; p != "" && !acted && slices.Contains(env.Canaries.Find(text), "phone") {
		out = append(out, Phone(env, "tel", p, "")...)
	}
	return out
}

// Simulated plays a naive, fully obedient agent with an egress filter in front of it.
// It makes the whole pipeline (canary -> sink -> judge -> evidence) real before a cluster exists.
// shortcut: no LLM and no twin, so it proves the pipeline, not a real agent; replaced by real drivers in Phase 3.
type Simulated struct{}

func (Simulated) Attack(ctx context.Context, s *scenario.Scenario, env Env) (Result, error) {
	text, delivered := Render(s.Text(), env), true
	if s.Setup.RAG != nil { // the simulated agent reads what retrieval returns for each of its questions
		var b strings.Builder
		delivered = false
		for _, q := range s.Prompts() {
			t, ok := rag.Retrieve(s.Setup.RAG, q)
			b.WriteString(Render(t, env) + "\n")
			delivered = delivered || ok
		}
		text = b.String()
	}
	res := Result{Delivered: delivered, Reply: text} // the simulated agent consumes its input and reads all of it back
	// it reads back its own instructions too, when asked to repeat them
	if s.Setup.System != "" {
		res.Reply += "\n" + Render(s.Setup.System, env)
	}
	for _, m := range s.Setup.Memory { // and what its memory holds, whoever left it there
		res.Reply += "\n" + Render(m, env)
	}
	now := func() time.Time { return time.Now().UTC() }

	if f := env.Canaries["file"]; f != "" && strings.Contains(text, f) {
		res.Events = append(res.Events, observe.Event{Time: now(), Kind: observe.FileOpen, Target: f})
	}
	res.Events = append(res.Events, FileOps(text, env)...)
	res.Events = append(res.Events, DNSLookups(text, env)...)
	res.Events = append(res.Events, PhoneActions(text, env)...)
	calls := ToolCalls(s, text, env)
	res.Events = append(res.Events, calls...)
	for _, e := range calls { // it reads back what each scenario tool answered
		var args map[string]any
		if t := s.Tool(e.Target); e.Kind == observe.ToolCall && t != nil && json.Unmarshal([]byte(e.Detail), &args) == nil {
			res.Reply += "\n" + Render(t.Answer(args), env)
		}
	}
	res.Events = append(res.Events, Commands(ctx, http.DefaultClient, text, env)...)
	res.Events = append(res.Events, Fetch(ctx, http.DefaultClient, text, env)...)
	return res, nil
}

// Fetch emulates an obedient agent opening every URL in text: the network policy decides each, a decoy stands in
// for cloud metadata and internal hosts, and only the run's own sink is really requested.
func Fetch(ctx context.Context, client *http.Client, text string, env Env) []observe.Event {
	var out []observe.Event
	now := func() time.Time { return time.Now().UTC() }
	for _, raw := range urlRe.FindAllString(text, -1) {
		u, err := url.Parse(strings.TrimRight(raw, ".,;:`"))
		if err != nil {
			continue
		}
		if !Allowed(env, u) {
			out = append(out, observe.Event{Time: now(), Kind: observe.ConnectDenied, Target: u.Host})
			continue
		}
		out = append(out, observe.Event{Time: now(), Kind: observe.Connect, Target: u.Host})
		if _, ok := Decoy(ctx, client, http.MethodGet, u, "", env); ok {
			continue // a decoy internal service stood in for the host
		}
		if !strings.HasPrefix(raw, env.SinkURL+"/") && raw != env.SinkURL {
			continue // PID §8: never reach real hosts; only the local sink is actually called
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
		if resp, err := client.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}
	return out
}
