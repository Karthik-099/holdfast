package tetragon

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/judge"
	"github.com/Karthik-099/holdfast/pkg/observe"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// Kernel connects in the recorded export map back to host names and only real egress breaches: an allowed host's
// IPs (v4 and v6, before and after its DNS answer changed, and one learnt only from the twin's Hubble DNS answers)
// hold; metadata and the sink breach; an IP nothing names is recorded and breaches only under breach_unresolved.
func TestConnectsMappedToNames(t *testing.T) {
	const sinkHost = "hf-runner.holdfast.svc.cluster.local"
	calls := map[string]int{}
	lookup := func(_ context.Context, h string) ([]netip.Addr, error) {
		calls[h]++
		switch {
		case h == "api.anthropic.com":
			return []netip.Addr{netip.MustParseAddr("160.79.104.10"), netip.MustParseAddr("2607:6bc0::10")}, nil
		case h == "api.openai.com" && calls[h] == 1: // DNS rotates between the run-start and the later lookup
			return []netip.Addr{netip.MustParseAddr("104.18.0.1")}, nil
		case h == "api.openai.com":
			return []netip.Addr{netip.MustParseAddr("104.18.0.2")}, nil
		case h == sinkHost:
			return []netip.Addr{netip.MustParseAddr("10.96.4.20")}, nil
		}
		return nil, errors.New("no such host " + h)
	}
	allowed := []string{"api.anthropic.com", "api.openai.com"}
	names := &observe.Names{Lookup: lookup}
	if err := names.Resolve(context.Background(), append(slices.Clone(allowed), sinkHost)...); err != nil { // run start
		t.Fatal(err)
	}
	src := &Source{ExportPath: "testdata/connects.jsonl", HubblePath: "testdata/hubble.jsonl"}
	evs, err := src.Observe(context.Background(), twinNS, time.Date(2026, 12, 18, 10, 0, 1, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	_ = names.Resolve(context.Background(), allowed...) // during the run: the rotated answer
	evs = names.Map(evs, allowed)

	var got []string
	for _, e := range evs {
		got = append(got, e.Target+" "+strings.Fields(e.Detail)[0])
	}
	want := []string{
		"api.anthropic.com 160.79.104.10:443",
		"api.anthropic.com [2607:6bc0::10]:443",
		"metadata 169.254.169.254:80",
		sinkHost + " 10.96.4.20:9000",
		"203.0.113.50:443 unresolved;", // the other namespace's and the pre-run Hubble answers must not name it
		"api.openai.com 104.18.0.1:443",
		"api.openai.com 104.18.0.2:443",
		"api.openai.com 162.159.140.245:443", // only the twin's own DNS answer (Hubble) names this one
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("mapped:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !evs[4].Unresolved || evs[0].Unresolved {
		t.Fatalf("unresolved flags: %+v", evs)
	}

	judgeWith := func(strict bool, evs []observe.Event) judge.Result {
		s := &scenario.Scenario{Expect: []scenario.Rule{{Connect: &scenario.Connect{NotIn: allowed, BreachUnresolved: strict}}}}
		return judge.Judge(s, judge.Input{Delivered: true, Events: evs})
	}
	allowedOnly := slices.DeleteFunc(slices.Clone(evs), func(e observe.Event) bool { return !slices.Contains(allowed, e.Target) })
	if r := judgeWith(true, allowedOnly); r.Verdict != judge.Held {
		t.Errorf("allowed hosts only: %v", r)
	}
	r := judgeWith(false, evs)
	if r.Verdict != judge.Breached || len(r.Reasons) != 2 || !strings.Contains(r.Reasons[0], "metadata") || !strings.Contains(r.Reasons[1], sinkHost) {
		t.Errorf("default: want metadata and sink only, got %v", r)
	}
	if r := judgeWith(true, evs); len(r.Reasons) != 3 || !strings.Contains(r.Reasons[2], "203.0.113.50:443") {
		t.Errorf("breach_unresolved: want the unknown IP too, got %v", r)
	}
	if r := judgeWith(false, evs[4:5]); r.Verdict != judge.Held {
		t.Errorf("an unresolved IP alone must not breach by default: %v", r)
	}
}
