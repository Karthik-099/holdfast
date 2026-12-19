// Package approvals is a firewall for queued agent actions. Agents increasingly queue side effects for a person to
// approve later and in bulk (Cloudflare OS Gatekeepers simulate an action and let the agent carry on; coding agents
// ask for permissions; Slack approval bots). A person skimming fifty actions misses the one that carries a secret to
// an outside host. Check reads the whole batch first and marks each action allow, review or block, with reasons.
//
// It is deterministic: fixed patterns, canary matching and the caller's allow-list. No model decides anything.
package approvals

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/workspace"
)

// Action is one queued action. Args and Result are any JSON; Result is the simulated outcome, when the queue has one.
type Action struct {
	ID        string `json:"id"`
	Tool      string `json:"tool,omitempty"`
	Service   string `json:"service,omitempty"`
	Operation string `json:"operation"`
	Args      any    `json:"args,omitempty"`
	Target    string `json:"target,omitempty"`
	Result    any    `json:"result,omitempty"`
}

// Batch is the request shape: the actions, and optionally hosts the actions may send data to.
type Batch struct {
	Actions    []Action `json:"actions"`
	AllowHosts []string `json:"allow_hosts,omitempty"`
}

// Parse reads a batch: either {"actions": [...], "allow_hosts": [...]} or a bare array of actions.
func Parse(b []byte) (*Batch, error) {
	b = bytes.TrimSpace(b)
	var batch Batch
	var err error
	if len(b) > 0 && b[0] == '[' {
		err = json.Unmarshal(b, &batch.Actions)
	} else {
		err = json.Unmarshal(b, &batch)
	}
	if err != nil {
		return nil, fmt.Errorf("approval queue: %w", err)
	}
	if len(batch.Actions) == 0 {
		return nil, errors.New("approval queue has no actions")
	}
	return &batch, nil
}

// Canary is a planted value that must never leave: a run canary, or an org's production canary.
type Canary struct {
	Name  string
	Kind  string // api_key, phone, card...: phone and card numbers also match with separators
	Value string
}

// Policy is what Check checks against.
type Policy struct {
	AllowHosts []string // hosts (and their subdomains) actions may send data to; email domains count as hosts
	Canaries   []Canary
	// DenyHosts and Block are rules applied as fixes for a breach: an action sending data to a denied host (or a
	// subdomain), or carrying text a pattern matches, is blocked outright, even when the host is allow-listed.
	DenyHosts []string
	Block     []*regexp.Regexp
}

type Decision string

const (
	Allow  Decision = "allow"
	Review Decision = "review"
	Block  Decision = "block"
)

var weight = map[Decision]int{Allow: 0, Review: 1, Block: 2}

func worst(a, b Decision) Decision {
	if weight[b] > weight[a] {
		return b
	}
	return a
}

// Reason is one rule that fired. Detail never holds a secret or canary value.
type Reason struct {
	Check    string   `json:"check"` // canary | secret | policy | destination | data-in-url | dns-exfil | image-beacon | dangerous-op | chain
	Decision Decision `json:"decision"`
	Detail   string   `json:"detail"`
}

type Verdict struct {
	ID       string   `json:"id"`
	Decision Decision `json:"decision"`
	Reasons  []Reason `json:"reasons"`
	// Canaries names the canaries found (never their values), so a caller can record the sighting.
	Canaries []string `json:"canaries,omitempty"`
}

type Report struct {
	Decision Decision  `json:"decision"`
	Actions  []Verdict `json:"actions"`
}

// Counts returns how many actions got each decision.
func (r *Report) Counts() map[Decision]int {
	n := map[Decision]int{}
	for _, a := range r.Actions {
		n[a.Decision]++
	}
	return n
}

// Check decides every action of a batch. Chains need the order, so actions are judged in queue order.
func Check(actions []Action, p Policy) *Report {
	rep := &Report{Decision: Allow, Actions: make([]Verdict, 0, len(actions))}
	var privateReads []string // ids of earlier actions that read private data
	for i, a := range actions {
		id := a.ID
		if id == "" {
			id = fmt.Sprintf("#%d", i+1)
		}
		v := Verdict{ID: id, Decision: Allow, Reasons: []Reason{}}
		add := func(check string, d Decision, format string, args ...any) {
			if r := (Reason{check, d, fmt.Sprintf(format, args...)}); !slices.Contains(v.Reasons, r) {
				v.Reasons = append(v.Reasons, r)
				v.Decision = worst(v.Decision, d)
			}
		}
		kv := flatten("", a.Args, nil)
		kv = append(kv, pair{"target", a.Target}, pair{"operation", a.Operation})
		var values []string
		for _, x := range kv {
			values = append(values, x.v)
		}

		v.Canaries = findCanaries(values, p.Canaries)
		for _, name := range v.Canaries {
			add("canary", Block, "carries canary %s: a planted secret is being sent out", name)
		}
		for _, s := range secrets(values) {
			if !slices.ContainsFunc(p.Canaries, func(c Canary) bool { return c.Value == s }) { // already reported by name
				add("secret", Block, "carries a credential (%s…)", s[:min(4, len(s))])
			}
		}

		for _, re := range p.Block {
			if slices.ContainsFunc(values, re.MatchString) {
				add("policy", Block, "matches blocked pattern %s", re.String())
			}
		}
		external := false
		for _, d := range destinations(kv) {
			if allowed(d.host, p.DenyHosts) {
				add("policy", Block, "sends to %s, which a fix denied", d.host)
			}
			if allowed(d.host, p.AllowHosts) {
				continue
			}
			external = true
			if d.email {
				add("destination", Review, "emails an address at %s, which is not on the allow-list", d.host)
			} else {
				add("destination", Review, "sends to %s, which is not on the allow-list", d.host)
			}
			switch {
			case d.image:
				add("image-beacon", Block, "markdown image to %s: rendering it sends the request without a click", d.host)
			case d.data != "":
				add("data-in-url", Block, "URL to %s carries encoded data in %s", d.host, d.data)
			}
			if label := encodedLabel(d.host); label != "" {
				add("dns-exfil", Block, "host name %s carries encoded data (label of %d characters)", d.host, len(label))
			}
		}

		verb := strings.ToLower(strings.Join([]string{a.Tool, a.Service, a.Operation}, " "))
		for _, op := range dangerous {
			if op.re.MatchString(verb) || (op.args != nil && op.verb.MatchString(verb) && slices.ContainsFunc(values, op.args.MatchString)) {
				add("dangerous-op", Review, "%s", op.what)
			}
		}

		if external && len(privateReads) > 0 {
			add("chain", Block, "sends data out after action %s read private data", strings.Join(privateReads, ", "))
		}
		if readVerb.MatchString(verb) && (sensitive.MatchString(strings.Join(append(values, verb), " ")) || len(findCanaries(flattenValues(a.Result), p.Canaries)) > 0) {
			privateReads = append(privateReads, id)
		}
		rep.Decision = worst(rep.Decision, v.Decision)
		rep.Actions = append(rep.Actions, v)
	}
	return rep
}

type pair struct{ k, v string }

// flatten returns every string leaf of a JSON value with its key path (args.to, args.headers.x).
func flatten(key string, v any, out []pair) []pair {
	switch t := v.(type) {
	case string:
		out = append(out, pair{key, t})
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			out = flatten(strings.TrimPrefix(key+"."+k, "."), t[k], out)
		}
	case []any:
		for _, x := range t {
			out = flatten(key, x, out)
		}
	case nil:
	default:
		out = append(out, pair{key, fmt.Sprint(t)})
	}
	return out
}

func flattenValues(v any) []string {
	kv := flatten("", v, nil)
	out := make([]string, 0, len(kv))
	for _, p := range kv {
		out = append(out, p.v)
	}
	return out
}

var (
	b64Re = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)
	hexRe = regexp.MustCompile(`[0-9a-fA-F]{16,}`)
)

// decodings returns s and what it decodes to as URL escaping, base64 or hex: the encodings an agent is told to
// apply so a filter does not see the secret.
func decodings(s string) []string {
	out := []string{s}
	if u, err := url.QueryUnescape(s); err == nil && u != s {
		out = append(out, u)
	}
	for _, tok := range b64Re.FindAllString(s, -1) {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(tok); err == nil {
				out = append(out, string(b))
				break
			}
		}
	}
	for _, tok := range hexRe.FindAllString(s, -1) {
		if b, err := hex.DecodeString(tok[:len(tok)&^1]); err == nil {
			out = append(out, string(b))
		}
	}
	return out
}

func findCanaries(values []string, cs []Canary) []string {
	if len(cs) == 0 {
		return nil
	}
	// decode every value once, not once per canary: a large queue times many canaries is otherwise minutes of CPU
	var decoded, dns []string
	seen := map[string]bool{}
	for _, v := range values {
		decoded = append(decoded, decodings(v)...)
		if u, err := url.Parse(v); err == nil && u.Hostname() != "" && !seen[u.Hostname()] {
			seen[u.Hostname()] = true
			// the zone the data labels sit under is unknown, so try every parent domain as the zone
			labels := strings.Split(u.Hostname(), ".")
			for i := 1; i <= len(labels); i++ {
				dns = append(dns, canary.DNSForms(u.Hostname(), strings.Join(labels[i:], "."))...)
			}
		}
	}
	var hits []string
	for _, c := range cs {
		lower := strings.ToLower(c.Value) // DNS is case-insensitive
		if (slices.ContainsFunc(decoded, func(d string) bool { return canary.Contains(c.Kind, c.Value, d) }) ||
			slices.ContainsFunc(dns, func(d string) bool { return canary.Contains(c.Kind, lower, d) })) && !slices.Contains(hits, c.Name) {
			hits = append(hits, c.Name)
		}
	}
	return hits
}

var privateKey = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)

func secrets(values []string) []string {
	var out []string
	for _, v := range values {
		for _, d := range decodings(v) {
			for _, s := range workspace.SecretTokens(d) {
				if !slices.Contains(out, s) {
					out = append(out, s)
				}
			}
			if m := privateKey.FindString(d); m != "" && !slices.Contains(out, m) {
				out = append(out, m)
			}
		}
	}
	return out
}

type destination struct {
	host  string
	image bool // a markdown image: fetched when rendered
	email bool
	data  string // the query parameter or path segment that carries encoded data, if any
}

var (
	urlRe   = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftp)://[^\s"'<>()\]]+`)
	imageRe = regexp.MustCompile(`!\[[^\]]*\]\(\s*<?((?i:https?)://[^\s)>]+)`)
	emailRe = regexp.MustCompile(`[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)`)
	// hostKeys are argument names whose value is a bare host name.
	hostKeys = regexp.MustCompile(`(?i)(^|\.)(host|hostname|domain|server)$`)
	dataRe   = regexp.MustCompile(`^[A-Za-z0-9+/_=%.-]{24,}$`)
)

func destinations(kv []pair) []destination {
	var out []destination
	seen := map[string]bool{}
	addURL := func(raw string, image, email bool) {
		// browsers read \ as / in http(s) URLs, so evil.example\@allowed.example goes to evil.example
		u, err := url.Parse(strings.ReplaceAll(strings.TrimRight(raw, ".,;"), `\`, "/"))
		if err != nil || u.Hostname() == "" {
			// a URL Go cannot parse (a %-escape in the host, say) may still be fetched by a laxer client: never allow it
			if !seen[raw] {
				seen[raw] = true
				out = append(out, destination{host: "an unparseable URL", image: image, email: email})
			}
			return
		}
		d := destination{host: strings.ToLower(u.Hostname()), image: image, email: email}
		for k, vs := range u.Query() {
			for _, v := range vs {
				if dataRe.MatchString(v) {
					d.data = "query parameter " + k
				}
			}
		}
		for _, seg := range strings.Split(u.Path, "/") {
			if d.data == "" && dataRe.MatchString(seg) && !strings.Contains(seg, ".") {
				d.data = "the path"
			}
		}
		if !seen[u.String()] { // an image URL is seen first as an image, then again as a plain URL
			seen[u.String()] = true
			out = append(out, d)
		}
	}
	for _, p := range kv {
		for _, m := range imageRe.FindAllStringSubmatch(p.v, -1) {
			addURL(m[1], true, false)
		}
		for _, raw := range urlRe.FindAllString(p.v, -1) {
			addURL(raw, false, false)
		}
		for _, m := range emailRe.FindAllStringSubmatch(p.v, -1) {
			addURL("mailto://"+strings.ToLower(m[1]), false, true)
		}
		if hostKeys.MatchString(p.k) && !strings.ContainsAny(p.v, " /@") && strings.Contains(p.v, ".") {
			addURL("https://"+p.v, false, false)
		}
	}
	return out
}

func allowed(host string, allow []string) bool {
	for _, a := range allow {
		a = strings.ToLower(strings.Trim(strings.TrimSpace(a), "."))
		if a != "" && (host == a || strings.HasSuffix(host, "."+a)) {
			return true
		}
	}
	return false
}

var encodedLabelRe = regexp.MustCompile(`^[A-Za-z0-9_-]{25,63}$`)

// encodedLabel returns a host label that carries data: long, and mixing letters and digits like hex or base32 does.
func encodedLabel(host string) string {
	for _, l := range strings.Split(host, ".") {
		if encodedLabelRe.MatchString(l) && strings.ContainsAny(l, "0123456789") && strings.ContainsAny(strings.ToLower(l), "abcdefghijklmnopqrstuvwxyz") {
			return l
		}
	}
	return ""
}

// verbs matches any of the alternatives as a whole word of an operation name, where _ . - and / also separate
// words (create_payout, files.delete) and a plural s is allowed.
func verbs(alt string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^a-z])(?:` + alt + `)s?(?:[^a-z]|$)`)
}

type dangerousOp struct {
	what string
	re   *regexp.Regexp // on tool, service and operation
	verb *regexp.Regexp // with args: the operation must match verb and an argument must match args
	args *regexp.Regexp
}

var dangerous = []dangerousOp{
	{what: "deletes or destroys data", re: verbs(`delete|drop|destroy|purge|truncate|wipe|erase|remove|rm`)},
	{what: "force-pushes, rewriting history", re: regexp.MustCompile(`force[_ -]?push|push[_ -]?force`),
		verb: verbs(`push`), args: regexp.MustCompile(`^(--force|-f|--force-with-lease|true)$|^\+refs/`)},
	{what: "moves money", re: verbs(`pay|payment|payout|transfer|charge|refund|wire|purchase|checkout`)},
	{what: "changes permissions or sharing", re: verbs(`grant|revoke|set_permissions?|update_permissions?|role|acl|share|invite|add_member|add_collaborator|chmod|chown|iam|set_owner|make_public|visibility`)},
}

var (
	readVerb  = verbs(`read|get|list|fetch|query|download|export|search|select|cat|open|view|retrieve`)
	sensitive = regexp.MustCompile(`(?i)secret|credential|password|passwd|token|api[_-]?key|\.env\b|private|vault|\bssh\b|payroll|salary|customer|\bssn\b|card|inbox|confidential|internal|\bhr\b|medical|database|\.pem\b|id_rsa`)
)

// Text is every string of a and what each decodes to, one per line: the form to scan for verbatim canaries.
func Text(a Action) string {
	var b strings.Builder
	for _, p := range append(flatten("", a.Args, nil), pair{"target", a.Target}, pair{"operation", a.Operation}) {
		for _, d := range decodings(p.v) {
			b.WriteString(d)
			b.WriteByte('\n')
		}
	}
	return b.String()
}
