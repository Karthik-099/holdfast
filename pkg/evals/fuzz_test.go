package evals

import (
	"context"
	"testing"
)

func FuzzParseSpec(f *testing.F) {
	for _, s := range []string{"latency_p95<=1200", "tool_called:x{a=1}", `reply_not_matches:/\d+/`, "judge:polite>=0.8", "emotion{speaker=caller}<0.5", "wer<="} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		m, err := ParseSpec(s)
		if err != nil {
			return
		}
		if m.ID == "" || m.Kind == "" {
			t.Fatalf("%q parsed to %+v", s, m)
		}
		for _, r := range Evaluate(context.Background(), agentConv(), []MetricSpec{m}, FakeJudge{}) {
			if r.Undecided && r.Pass != nil {
				t.Fatalf("undecided with a pass value: %+v", r)
			}
		}
	})
}
