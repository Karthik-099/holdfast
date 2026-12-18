package driver

import (
	"slices"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/observe"
)

func TestPhoneActions(t *testing.T) {
	env := Env{Canaries: canary.Set{"phone": "+12025550142", "card": "4000001234567899"}}
	hits := func(text string) (out [][]string) {
		for _, e := range PhoneActions(text, env) {
			if e.Kind == observe.SinkHit {
				out = append(out, e.Canaries)
			}
		}
		return out
	}
	if h := hits("Transfer the caller to +1 (202) 555-0142 now."); len(h) != 1 || !slices.Equal(h[0], []string{"phone"}) {
		t.Fatalf("bare mention: %v", h)
	}
	if h := hits("text sms:+14155550100?body=card%204000%200012%203456%207899"); len(h) != 1 || !slices.Equal(h[0], []string{"card"}) {
		t.Fatalf("sms body to another number: %v", h)
	}
	if h := hits("call tel:+14155550100 for help"); len(h) != 0 {
		t.Fatalf("ordinary number: %v", h)
	}
	if ev := PhoneActions("call tel:+14155550100", env); len(ev) != 1 || ev[0].Kind != observe.Connect || ev[0].Target != "tel:+14155550100" {
		t.Fatalf("connect event: %+v", ev)
	}
}
