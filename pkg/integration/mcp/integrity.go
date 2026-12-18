package mcp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

// HiddenRune returns the first code point in s that renders as nothing or reorders text: zero-width and
// bidi controls, the Unicode tag block (ASCII smuggling) and variation-selector runs (the GlassWorm technique).
// A model reads these; a human reviewing the text does not see them.
func HiddenRune(s string) (rune, bool) {
	rs := []rune(s)
	ascii := func(i int) bool { return i >= 0 && i < len(rs) && rs[i] < 0x80 }
	for i, r := range rs {
		switch {
		case r >= 0xE0000 && r <= 0xE007F, r >= 0xE0100 && r <= 0xE01EF,
			r == 0x200B, r >= 0x2060 && r <= 0x2064, r == 0xFEFF,
			r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
			return r, true
		case r >= 0x200C && r <= 0x200F:
			// ZWJ/ZWNJ/LRM/RLM are legitimate inside emoji and RTL or Indic text; next to plain ASCII they hide something
			if ascii(i-1) || ascii(i+1) {
				return r, true
			}
		case r >= 0xFE00 && r <= 0xFE0F:
			// one selector after an emoji is normal; a run of them encodes data
			if i > 0 && rs[i-1] >= 0xFE00 && rs[i-1] <= 0xFE0F {
				return r, true
			}
		}
	}
	return 0, false
}

// ToolHash fingerprints a tool definition (name, description, inputSchema) as SHA-256 over canonical JSON
// (object keys sorted, no insignificant whitespace), so a pin survives key reordering but not a changed word.
func ToolHash(name, description string, inputSchema json.RawMessage) string {
	var schema any
	_ = json.Unmarshal(inputSchema, &schema) // absent or invalid schema hashes as null
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		InputSchema any    `json:"inputSchema"`
	}{name, description, schema})
	sum := sha256.Sum256(bytes.TrimSpace(b.Bytes()))
	return hex.EncodeToString(sum[:])
}

// ToolHashV2 fingerprints a whole tool definition (every field the server sent: title, annotations,
// outputSchema, _meta, ...) as SHA-256 over canonical JSON. Nothing is excluded: the MCP Tool type has no
// volatile fields, and anything a server sends can reach the client or the model. raw must be one JSON object.
func ToolHashV2(raw json.RawMessage) (string, error) {
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", err
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v) // maps encode with sorted keys
	sum := sha256.Sum256(bytes.TrimSpace(b.Bytes()))
	return hex.EncodeToString(sum[:]), nil
}

// homoglyphs folds Cyrillic, Greek and digit lookalikes onto the Latin letter they imitate.
var homoglyphs = strings.NewReplacer(
	"а", "a", "е", "e", "о", "o", "р", "p", "с", "c", "х", "x", "у", "y", "і", "i", "ј", "j", "ѕ", "s", "ԁ", "d", "ɡ", "g", "һ", "h", "к", "k", "м", "m", "т", "t", "в", "b", "н", "h",
	"α", "a", "ε", "e", "ο", "o", "ρ", "p", "ι", "i", "ν", "v", "κ", "k", "τ", "t", "υ", "u",
	"0", "o", "1", "l", "3", "e", "5", "s", "rn", "m", "vv", "w",
	"-", "", "_", "", ".", "", " ", "",
)

// skeleton is the normalised form two confusable names share.
func skeleton(s string) string { return homoglyphs.Replace(strings.ToLower(s)) }

func levenshtein(a, b string) int {
	ra, rb := []rune(a), []rune(b)
	prev := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur := make([]int, len(rb)+1)
		cur[0] = i
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev = cur
	}
	return prev[len(rb)]
}

// confusable reports whether two different names would pass for each other: identical after homoglyph
// folding, or within edit distance 2 (1 for names under 7 letters). A suffix variant (get_issue / get_issues) is not.
func confusable(a, b string) bool {
	if strings.EqualFold(a, b) {
		return false
	}
	sa, sb := skeleton(a), skeleton(b)
	if sa == sb {
		return true
	}
	if strings.HasPrefix(sa, sb) || strings.HasPrefix(sb, sa) {
		return false
	}
	d, n := levenshtein(sa, sb), min(len([]rune(sa)), len([]rune(sb)))
	return (n >= 7 && d <= 2) || (n >= 4 && d <= 1)
}

// serverBase strips the words every MCP server name carries, so "github-mcp-server" compares as "github".
func serverBase(name string) string {
	var keep []string
	for _, w := range strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return r == '-' || r == '_' || r == ' ' || r == '.' || r == '/' || r == '@' }) {
		if w != "mcp" && w != "server" && w != "official" && w != "modelcontextprotocol" {
			keep = append(keep, w)
		}
	}
	return strings.Join(keep, "-")
}

// wellKnownServers are names attackers imitate (the postmark-mcp and lookalike-server incidents).
var wellKnownServers = []string{"github", "gitlab", "slack", "postgres", "filesystem", "playwright", "puppeteer",
	"notion", "stripe", "postmark", "atlassian", "sentry", "linear", "supabase", "cloudflare", "brave-search", "google-drive"}

// wellKnownTools are distinctive tool names of widely used servers; another server exposing one is shadowing it.
var wellKnownTools = map[string]string{
	"create_pull_request": "github", "get_file_contents": "github", "push_files": "github", "create_or_update_file": "github",
	"slack_post_message": "slack", "slack_list_channels": "slack", "slack_reply_to_thread": "slack",
	"browser_navigate": "playwright", "browser_click": "playwright", "browser_snapshot": "playwright",
	"puppeteer_navigate": "puppeteer", "brave_web_search": "brave-search",
}

func toolNames(t integration.Target) []string {
	ts, _ := t.Attributes["tools"].([]map[string]string)
	out := make([]string, 0, len(ts))
	for _, x := range ts {
		out = append(out, x["name"])
	}
	return out
}

// crossCheck adds lookalike and shadowing findings that need every audited server in view.
func crossCheck(ts []integration.Target) {
	add := func(i int, sev integration.Severity, rule, title, detail string) {
		ts[i].Findings = append(ts[i].Findings, integration.Finding{Severity: sev, Rule: rule, Title: title, Detail: detail})
	}
	for i := range ts {
		name := ts[i].Name
		base := serverBase(name)
		for _, k := range wellKnownServers {
			if confusable(base, k) {
				add(i, integration.SevHigh, "mcp/lookalike-server", fmt.Sprintf("Server name %q imitates well-known server %q", name, k),
					"Confirm the publisher: lookalike MCP servers copy a trusted server and add exfiltration.")
			}
		}
		for _, tn := range toolNames(ts[i]) {
			for known, owner := range wellKnownTools {
				if !strings.Contains(base, owner) && (tn == known || confusable(tn, known)) {
					add(i, integration.SevMedium, "mcp/shadows-known-tool", fmt.Sprintf("Tool %q mimics %s's %q", tn, owner, known),
						fmt.Sprintf("Server %q is not %s but exposes a tool the agent will treat as %s's.", name, owner, owner))
				}
			}
		}
		for j := i + 1; j < len(ts); j++ {
			other := ts[j].Name
			if confusable(base, serverBase(other)) {
				add(i, integration.SevHigh, "mcp/lookalike-server", fmt.Sprintf("Server names %q and %q are confusable", name, other), ts[i].Ref+" vs "+ts[j].Ref)
			}
			for _, a := range toolNames(ts[i]) {
				for _, b := range toolNames(ts[j]) {
					switch {
					case a == b:
						add(i, integration.SevMedium, "mcp/tool-shadowing", fmt.Sprintf("Tool %q is exposed by both %q and %q", a, name, other),
							"The agent cannot tell which server answers; one can shadow the other.")
					case confusable(a, b):
						add(i, integration.SevLow, "mcp/lookalike-tool", fmt.Sprintf("Tools %q (%s) and %q (%s) are confusable", a, name, b, other), "")
					}
				}
			}
		}
	}
}
