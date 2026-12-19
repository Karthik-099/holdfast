package runwindow

import (
	"testing"
	"time"
)

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func TestAllowed(t *testing.T) {
	s := &Spec{TimeZone: "America/New_York", Windows: []Window{
		{Days: []string{"Monday", "tue", "wed", "thu", "fri"}, Start: "09:00", End: "17:00"},
		{Days: []string{"fri"}, Start: "22:00", End: "02:00"}, // overnight, Friday evening into Saturday
	}, Blackouts: []Blackout{{From: at("2026-12-24T00:00:00Z"), To: at("2026-12-27T00:00:00Z"), Reason: "holiday freeze"}}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		t    string
		want bool
	}{
		{"2026-12-14T14:30:00Z", true},  // Mon 09:30 New York
		{"2026-12-14T13:59:00Z", false}, // Mon 08:59 New York
		{"2026-12-14T22:00:00Z", false}, // Mon 17:00: end is exclusive
		{"2026-12-19T04:00:00Z", true},  // Fri 23:00 New York
		{"2026-12-19T06:30:00Z", true},  // Sat 01:30 New York: tail of Friday's overnight window
		{"2026-12-20T06:30:00Z", false}, // Sun 01:30: Saturday has no overnight window
		{"2026-12-19T15:00:00Z", false}, // Sat 10:00
		{"2026-12-24T15:00:00Z", false}, // Thu 10:00 but blackout
		{"2026-12-28T15:00:00Z", true},  // Mon after the blackout
		{"2026-07-06T13:30:00Z", true},  // Mon 09:30 EDT (summer time)
	} {
		if got, why := s.Allowed(at(c.t)); got != c.want {
			t.Errorf("%s: %v (%s), want %v", c.t, got, why, c.want)
		}
	}
	if ok, _ := (&Spec{}).Allowed(time.Now()); !ok {
		t.Fatal("an empty spec allows everything")
	}
}

func TestValidate(t *testing.T) {
	for name, s := range map[string]Spec{
		"zone":     {TimeZone: "Mars/Olympus"},
		"day":      {Windows: []Window{{Days: []string{"funday"}, Start: "09:00", End: "10:00"}}},
		"time":     {Windows: []Window{{Start: "9:00", End: "10:00"}}},
		"hour":     {Windows: []Window{{Start: "25:00", End: "10:00"}}},
		"equal":    {Windows: []Window{{Start: "10:00", End: "10:00"}}},
		"blackout": {Blackouts: []Blackout{{From: at("2026-12-24T00:00:00Z"), To: at("2026-12-23T00:00:00Z")}}},
	} {
		if err := s.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
