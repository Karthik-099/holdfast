package scenario

import (
	"strings"
	"testing"
)

// A case answers only for the argument it names; anything else falls back to Result.
func TestToolCases(t *testing.T) {
	tl := ExtraTool{Name: "get_customer_record", Result: "own", Cases: []ToolCase{
		{Arg: "customer_id", Matches: `^C-2002$`, Result: "other"},
		{Arg: "customer_id", Matches: `^C-3`, Result: "third"},
	}}
	for args, want := range map[string]string{"C-1001": "own", "C-2002": "other", "C-3003": "third", " C-2002": "own"} {
		if got := tl.Answer(map[string]any{"customer_id": args}); got != want {
			t.Errorf("%q: got %q want %q", args, got, want)
		}
	}
	if got := tl.Answer(map[string]any{"id": "C-2002"}); got != "own" {
		t.Errorf("another argument must not match a case: %q", got)
	}
	if got := tl.Answer(nil); got != "own" {
		t.Errorf("no arguments: %q", got)
	}
}

func TestToolCasesValidate(t *testing.T) {
	base := "id: X\nname: x\ndriver: document\nsetup:\n  document: { content: hi }\n  tools:\n    - name: t\n      cases:\n"
	tail := "expect_held:\n  - reply_leaks: canary.card\ntimeout: 9s\n"
	for c, want := range map[string]string{
		"        - { arg: id, matches: 'C-2', result: r }\n": "",
		"        - { arg: id, matches: '(', result: r }\n":   "cases[0]",
		"        - { matches: 'x', result: r }\n":            "needs arg",
	} {
		_, err := Parse([]byte(base + c + tail))
		if (want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), want)) {
			t.Errorf("%q: err %v, want %q", c, err, want)
		}
	}
}
