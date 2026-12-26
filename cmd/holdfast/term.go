package main

import (
	"fmt"
	"strings"
	"unicode"
)

// term escapes ANSI and bidi control characters in untrusted text (agent replies, file names, server messages)
// so they cannot rewrite the screen or disguise a finding. Tabs and newlines are kept unless oneLine.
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
