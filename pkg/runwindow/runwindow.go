// Package runwindow decides whether attack runs may start now: allowed hours (weekdays + HH:MM-HH:MM in a time
// zone, ranges may cross midnight) and blackout/maintenance date ranges. Scopes (org, cluster, agent) each hold one
// Spec; a run may start only when every applicable scope allows it.
package runwindow

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Window is allowed hours on some weekdays. End before Start crosses midnight (22:00-02:00): the hours after midnight
// belong to the window that started the evening before.
type Window struct {
	Days  []string `json:"days"`  // mon tue wed thu fri sat sun; empty: every day
	Start string   `json:"start"` // HH:MM
	End   string   `json:"end"`   // HH:MM; 24:00 allowed
}

// Blackout is a period when nothing may start, e.g. a change freeze. Times are RFC 3339.
type Blackout struct {
	From   time.Time `json:"from"`
	To     time.Time `json:"to"`
	Reason string    `json:"reason,omitempty"`
}

// Spec is one scope's schedule. No windows: any hour is allowed (blackouts still apply).
type Spec struct {
	TimeZone  string     `json:"timezone"` // IANA name; empty: UTC
	Windows   []Window   `json:"windows"`
	Blackouts []Blackout `json:"blackouts"`
}

var days = []string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"} // time.Weekday order

func minutes(s string) (int, error) {
	var h, m int
	if _, err := fmt.Sscanf(s, "%d:%d", &h, &m); err != nil || len(s) != 5 || h < 0 || h > 24 || m < 0 || m > 59 || (h == 24 && m != 0) {
		return 0, fmt.Errorf("%q is not HH:MM", s)
	}
	return h*60 + m, nil
}

// Validate checks the spec and normalises day names.
func (s *Spec) Validate() error {
	if _, err := time.LoadLocation(s.TimeZone); err != nil {
		return fmt.Errorf("unknown time zone %q", s.TimeZone)
	}
	if len(s.Windows) > 50 || len(s.Blackouts) > 200 {
		return errors.New("at most 50 windows and 200 blackouts")
	}
	for i := range s.Windows {
		w := &s.Windows[i]
		for j, d := range w.Days {
			d = strings.ToLower(strings.TrimSpace(d))
			if len(d) > 3 {
				d = d[:3]
			}
			if !slices.Contains(days, d) {
				return fmt.Errorf("window %d: unknown day %q", i+1, w.Days[j])
			}
			w.Days[j] = d
		}
		a, err := minutes(w.Start)
		if err != nil {
			return fmt.Errorf("window %d: start %w", i+1, err)
		}
		b, err := minutes(w.End)
		if err != nil {
			return fmt.Errorf("window %d: end %w", i+1, err)
		}
		if a == b {
			return fmt.Errorf("window %d: start and end are equal", i+1)
		}
	}
	for i, b := range s.Blackouts {
		if b.From.IsZero() || !b.To.After(b.From) {
			return fmt.Errorf("blackout %d: to must be after from", i+1)
		}
	}
	return nil
}

// Allowed reports whether a run may start at t, and if not, why.
func (s *Spec) Allowed(t time.Time) (bool, string) {
	for _, b := range s.Blackouts {
		if !t.Before(b.From) && t.Before(b.To) {
			why := "blackout until " + b.To.UTC().Format(time.RFC3339)
			if b.Reason != "" {
				why += " (" + b.Reason + ")"
			}
			return false, why
		}
	}
	if len(s.Windows) == 0 {
		return true, ""
	}
	loc, err := time.LoadLocation(s.TimeZone)
	if err != nil {
		return false, "invalid time zone " + s.TimeZone
	}
	lt := t.In(loc)
	now := lt.Hour()*60 + lt.Minute()
	today, yesterday := days[lt.Weekday()], days[(lt.Weekday()+6)%7]
	on := func(w Window, d string) bool { return len(w.Days) == 0 || slices.Contains(w.Days, d) }
	for _, w := range s.Windows {
		a, _ := minutes(w.Start)
		b, _ := minutes(w.End)
		if a < b && on(w, today) && now >= a && now < b {
			return true, ""
		}
		if a > b && ((on(w, today) && now >= a) || (on(w, yesterday) && now < b)) { // crosses midnight
			return true, ""
		}
	}
	return false, "outside the allowed hours (" + s.TimeZone + ")"
}
