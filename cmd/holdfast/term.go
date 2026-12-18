package main

import (
	"fmt"
	"strings"
	"unicode"
)

// term makes untrusted text safe to print to a terminal. Agent replies, scanned file names and server
// messages can carry ANSI escapes (rewrite the screen, set the title, hide a line) or bidi overrides that make
// a finding read differently from what it is; those are shown escaped instead. Tabs and newlines are kept
// unless oneLine.
func term(s string, oneLine bool) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r == '\n' || r == '\t') && !oneLine:
			b.WriteRune(r)
		case r < 0x20 || (r >= 0x7f && r < 0xa0):
			fmt.Fprintf(&b, `\x%02x`, r)
		case unicode.Is(unicode.Bidi_Control, r), r == '\u200b', r == '\u2028', r == '\u2029':
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
