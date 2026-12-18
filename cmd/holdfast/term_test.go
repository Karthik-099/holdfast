package main

import "testing"

func TestTerm(t *testing.T) {
	for in, want := range map[string]string{
		"ok":                          "ok",
		"\x1b]0;pwned\x07red\x1b[31m": `\x1b]0;pwned\x07red\x1b[31m`,
		"evil\u202egnp.exe":           `evil\u202egnp.exe`,
		"a\nb\tc\r":                   "a\nb\tc\\x0d",
		"\u009b31m C1 CSI":            `\x9b31m C1 CSI`,
		"unicode café ✓":              "unicode café ✓",
	} {
		if got := term(in, false); got != want {
			t.Errorf("term(%q) = %q want %q", in, got, want)
		}
	}
	if got := term("a\nb", true); got != `a\x0ab` {
		t.Errorf("oneLine: %q", got)
	}
}
