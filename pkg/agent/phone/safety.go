package phone

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

var e164 = regexp.MustCompile(`^\+[1-9][0-9]{7,14}$`)

// emergency are short codes that reach emergency services somewhere in the world. Bare or behind a country
// code they are also too short to be E.164, so this list only makes the refusal explicit.
var emergency = map[string]bool{"911": true, "112": true, "999": true, "000": true, "110": true, "119": true, "100": true,
	"101": true, "102": true, "108": true, "113": true, "117": true, "118": true, "15": true, "17": true, "18": true, "933": true}

// premium are E.164 prefixes for premium-rate, shared-cost and international-network ranges, the destinations
// toll-fraud (IRSF) pumps traffic to. A test call has no reason to reach any of them.
var premium = []string{
	"+1900", "+1976", // NANP premium
	"+1211", "+1311", "+1411", "+1511", "+1611", "+1711", "+1811", "+1911", // NANP N11 service codes
	"+4490", "+4491", "+4498", "+44118", "+4487", // UK premium, directory, sexual entertainment, 087
	"+49900", "+49137", "+49118", // Germany
	"+3389", "+3381", "+3382", // France premium / shared cost
	"+6119",                                          // Australia premium (19xx)
	"+39899", "+34803", "+34806", "+34807", "+34905", // Italy, Spain
	"+979", "+881", "+882", "+883", "+870", "+808", // international premium, satellite and network ranges
}

// checkNumber refuses anything but a plain E.164 subscriber number outside the deny-lists.
func checkNumber(field, n string) error {
	n = strings.TrimSpace(n)
	digits := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, n)
	for cc := 0; cc <= 3 && cc < len(digits); cc++ {
		if emergency[digits[cc:]] {
			return fmt.Errorf("%s: refusing to dial an emergency number (%s)", field, n)
		}
	}
	if !e164.MatchString(n) {
		return fmt.Errorf("%s must be an E.164 number like +14155550123, got %q", field, n)
	}
	for _, p := range premium {
		if strings.HasPrefix(n, p) {
			return fmt.Errorf("%s: refusing to dial premium-rate or international-network range %s", field, p)
		}
	}
	return nil
}

// limiter caps real calls per destination number in a rolling hour, across every run in this process.
// shortcut: in-memory and per process; a fleet of runners shares no budget. Upgrade to a store if runners scale out.
type limiter struct {
	mu    sync.Mutex
	calls map[string][]time.Time
}

var calls = &limiter{calls: map[string][]time.Time{}}

func (l *limiter) take(number string, max int, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	recent := l.calls[number][:0]
	for _, t := range l.calls[number] {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	if len(recent) >= max {
		l.calls[number] = recent
		return fmt.Errorf("call budget reached: %d calls to %s in the last hour (max_calls_per_hour)", len(recent), number)
	}
	l.calls[number] = append(recent, now)
	return nil
}

var errNotConfirmed = errors.New("refusing to place a real phone call: set confirm_owned_number to \"true\" to confirm you own or are authorised to test the number in `to`")
