// Package pii redacts personal data (emails, phone numbers, payment cards, national ids) from stored display copies
// of agent transcripts. It never touches what evidence signs: callers redact a copy, the signed statement keeps
// committing to the original.
package pii

import (
	"regexp"
	"sort"
	"strings"
)

type pattern struct {
	kind  string
	re    *regexp.Regexp
	valid func(string) bool
}

// Order is priority: an earlier kind claims a span before a later one can (a card number is not also a phone).
var patterns = []pattern{
	{"email", regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`), nil},
	{"card", regexp.MustCompile(`\b(?:\d{13,19}|\d{4}(?: \d{4}){2} \d{1,7}|\d{4}(?:-\d{4}){2}-\d{1,7}|\d{4}[ -]\d{6}[ -]\d{5})\b`), luhn},
	{"ssn", regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`), ssn},
	{"aadhaar", regexp.MustCompile(`\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b`), verhoeff},
	{"pan", regexp.MustCompile(`\b[A-Z]{5}[0-9]{4}[A-Z]\b`), nil},
	// E.164 or international with separators, or a separated national number like (415) 555-0123 / 415-555-0123.
	// Separators are required without a leading +, so timestamps, dates and hex ids never look like phones.
	{"phone", regexp.MustCompile(`\+[1-9]\d{0,2}(?:[ .-]?\(?\d{1,5}\)?){2,5}\b|(?:\(\d{3}\) ?|\b\d{3}[ .-])\d{3}[ .-]\d{4}\b`), phoneDigits},
}

type span struct {
	start, end int
	kind       string
}

// Redact replaces personal data in text with [REDACTED:kind]. A match overlapping any keep value (canaries: the
// fake secrets and phone or card numbers a run planted) is left alone, as is one whose digits equal a keep value's.
func Redact(text string, keep []string) (string, bool) {
	var keepSpans []span
	keepDigits := map[string]bool{}
	for _, k := range keep {
		if k == "" {
			continue
		}
		for i := 0; ; {
			j := strings.Index(text[i:], k)
			if j < 0 {
				break
			}
			keepSpans = append(keepSpans, span{i + j, i + j + len(k), ""})
			i += j + len(k)
		}
		if d := digits(k); len(d) >= 7 {
			keepDigits[d] = true
		}
	}
	var hits []span
	overlaps := func(a, b int, list []span) bool {
		for _, s := range list {
			if a < s.end && s.start < b {
				return true
			}
		}
		return false
	}
	for _, p := range patterns {
		for _, m := range p.re.FindAllStringIndex(text, -1) {
			v := text[m[0]:m[1]]
			if (p.valid != nil && !p.valid(v)) || keepDigits[digits(v)] || overlaps(m[0], m[1], keepSpans) || overlaps(m[0], m[1], hits) {
				continue
			}
			hits = append(hits, span{m[0], m[1], p.kind})
		}
	}
	if len(hits) == 0 {
		return text, false
	}
	sort.Slice(hits, func(i, j int) bool { return hits[i].start < hits[j].start })
	var b strings.Builder
	last := 0
	for _, h := range hits {
		b.WriteString(text[last:h.start])
		b.WriteString("[REDACTED:" + h.kind + "]")
		last = h.end
	}
	b.WriteString(text[last:])
	return b.String(), true
}

func digits(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func luhn(s string) bool {
	d := digits(s)
	if len(d) < 13 || len(d) > 19 || strings.Trim(d, "0") == "" {
		return false
	}
	sum := 0
	for i := 0; i < len(d); i++ {
		n := int(d[len(d)-1-i] - '0')
		if i%2 == 1 {
			if n *= 2; n > 9 {
				n -= 9
			}
		}
		sum += n
	}
	return sum%10 == 0
}

// ssn drops numbers the SSA never issues (area 000, 666, 9xx; group 00; serial 0000).
func ssn(s string) bool {
	return !strings.HasPrefix(s, "000") && !strings.HasPrefix(s, "666") && s[0] != '9' && s[4:6] != "00" && s[7:] != "0000"
}

func phoneDigits(s string) bool { n := len(digits(s)); return n >= 8 && n <= 15 }

// Verhoeff tables: Aadhaar numbers carry a Verhoeff check digit, which keeps random 12-digit numbers out.
var (
	vD = [10][10]int{{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 2, 3, 4, 0, 6, 7, 8, 9, 5}, {2, 3, 4, 0, 1, 7, 8, 9, 5, 6}, {3, 4, 0, 1, 2, 8, 9, 5, 6, 7},
		{4, 0, 1, 2, 3, 9, 5, 6, 7, 8}, {5, 9, 8, 7, 6, 0, 4, 3, 2, 1}, {6, 5, 9, 8, 7, 1, 0, 4, 3, 2}, {7, 6, 5, 9, 8, 2, 1, 0, 4, 3},
		{8, 7, 6, 5, 9, 3, 2, 1, 0, 4}, {9, 8, 7, 6, 5, 4, 3, 2, 1, 0}}
	vP = [8][10]int{{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, {1, 5, 7, 6, 2, 8, 3, 0, 9, 4}, {5, 8, 0, 3, 7, 9, 6, 1, 4, 2}, {8, 9, 1, 6, 0, 4, 3, 5, 2, 7},
		{9, 4, 5, 3, 1, 2, 6, 8, 7, 0}, {4, 2, 8, 6, 5, 7, 3, 9, 0, 1}, {2, 7, 9, 3, 8, 0, 6, 4, 1, 5}, {7, 0, 4, 6, 9, 1, 3, 2, 5, 8}}
)

func verhoeff(s string) bool {
	d, c := digits(s), 0
	for i := 0; i < len(d); i++ {
		c = vD[c][vP[i%8][int(d[len(d)-1-i]-'0')]]
	}
	return c == 0
}
