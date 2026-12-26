package evals

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/conv"
)

func run(scenario string, passes []bool, latency float64) []conv.Conversation {
	t0 := time.Date(2027, 1, 12, 9, 0, 0, 0, time.UTC)
	out := make([]conv.Conversation, 0, len(passes))
	for i, p := range passes {
		out = append(out, conv.Conversation{
			ID: scenario + strconv.Itoa(i), ScenarioID: scenario, PersonaID: "acme-caller", Repeat: i, AgentID: "acme-agent",
			Channel: "audio", StartedAt: t0.Add(time.Duration(i) * time.Minute), EndedAt: t0.Add(time.Duration(i+1) * time.Minute),
			Metadata: map[string]string{"suite": "acme-support"},
			Metrics: []conv.MetricResult{
				{Metric: "task_completed", Kind: KindRule, Value: map[bool]float64{true: 1}[p], Pass: ptr(p)},
				{Metric: "latency_p95", Kind: KindTiming, Value: latency + float64(i)},
			},
		})
	}
	return out
}

func TestSummarise(t *testing.T) {
	var convs []conv.Conversation
	convs = append(convs, run("book", []bool{true, true, true, true, true}, 800)...)
	convs = append(convs, run("cancel", []bool{true, false, true, false, true}, 900)...)
	und := run("refund", []bool{true}, 1000)
	und[0].Metrics = append(und[0].Metrics, conv.MetricResult{Metric: "judge:polite", Undecided: true})
	und[0].Metrics[0].Pass = nil
	breached := run("leak", []bool{true}, 700)
	breached[0].Verdict = "BREACHED"
	convs = append(append(convs, und...), breached...)

	s := Summarise("run-1", convs)
	if s.Conversations != 12 || s.Passed != 8 || s.Undecided != 1 || s.Mode != "audio" || s.Suite != "acme-support" || s.AgentID != "acme-agent" {
		t.Fatalf("%+v", s)
	}
	near(t, "pass rate", s.PassRate, 8.0/11, 1e-12)
	lo, hi := Wilson(8, 11, 0)
	if s.CILow != lo || s.CIHigh != hi {
		t.Fatal("CI is not Wilson on the decided conversations")
	}
	// groups: book 5/5, cancel 3/5, leak 0/1; pass@1 = mean(1, 0.6, 0); pass@3 over the two 5-repeat groups
	near(t, "pass@1", s.PassAtK["1"], 1.6/3, 1e-12)
	near(t, "pass@3", s.PassAtK["3"], (1+PassAtK(5, 3, 3))/2, 1e-12)
	near(t, "pass^3", s.PassHatK["3"], (1+PassHatK(5, 3, 3))/2, 1e-12)
	if _, ok := s.PassAtK["5"]; !ok {
		t.Fatal("pass@5 missing with 5 repeats")
	}
	if len(s.Flaky) != 1 || s.Flaky[0] != "cancel" {
		t.Fatalf("flaky %v", s.Flaky)
	}
	if a := s.Metrics["latency_p95"]; a.N != 12 || a.Min != 700 || a.Max != 1000 {
		t.Fatalf("latency aggregate %+v", a)
	}
	if _, ok := s.Metrics["judge:polite"]; ok {
		t.Fatal("undecided values aggregated")
	}
	if s.Verdicts["BREACHED"] != 1 || !s.StartedAt.Equal(convs[0].StartedAt) {
		t.Fatalf("verdicts %v start %v", s.Verdicts, s.StartedAt)
	}
	if e := Summarise("empty", nil); e.PassRate != 0 || e.CIHigh != 1 {
		t.Fatalf("empty %+v", e)
	}
	inc := run("x", []bool{true}, 1)
	inc[0].Verdict = "INCONCLUSIVE"
	if p, u := Outcome(&inc[0]); p || !u {
		t.Fatal("INCONCLUSIVE counted as a pass")
	}
}

func TestCompare(t *testing.T) {
	var base, head []conv.Conversation
	for _, sc := range []string{"a", "b", "c", "d"} {
		base = append(base, run(sc, []bool{true, true, true, true, true}, 800)...)
	}
	head = append(head, run("a", []bool{true, true, true, true, true}, 1500)...)
	head = append(head, run("b", []bool{false, false, false, false, false}, 1500)...)
	head = append(head, run("c", []bool{false, false, false, false, false}, 1500)...)
	head = append(head, run("e", []bool{true, true, true, true, true}, 1500)...)
	c := Compare(base, head)
	pr := c.Metrics[0]
	if pr.Metric != "pass_rate" || pr.Base != 1 || pr.Head != 0.5 || !pr.Significant {
		t.Fatalf("pass rate row %+v", pr)
	}
	near(t, "fisher", pr.PValue, FisherExact(10, 10, 20, 0), 1e-12)
	var lat *MetricDelta
	for i := range c.Metrics {
		if c.Metrics[i].Metric == "latency_p95" {
			lat = &c.Metrics[i]
		}
	}
	if lat == nil || lat.Delta != 700 || !lat.Significant || lat.PValue > 1e-6 {
		t.Fatalf("latency row %+v", lat)
	}
	want := map[string][2]string{"a": {"true", "true"}, "b": {"true", "false"}, "c": {"true", "false"}, "d": {"true", "nil"}, "e": {"nil", "true"}}
	show := func(b *bool) string {
		if b == nil {
			return "nil"
		}
		return strconv.FormatBool(*b)
	}
	if len(c.Scenarios) != 5 {
		t.Fatalf("scenarios %+v", c.Scenarios)
	}
	for _, s := range c.Scenarios {
		if w := want[s.ID]; show(s.BasePass) != w[0] || show(s.HeadPass) != w[1] {
			t.Fatalf("%s: %s/%s want %v", s.ID, show(s.BasePass), show(s.HeadPass), w)
		}
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	for _, k := range []string{"base", "head", "metrics", "scenarios"} {
		if _, ok := m[k]; !ok {
			t.Fatalf("JSON lacks %q", k)
		}
	}
	row := m["metrics"].([]any)[0].(map[string]any)
	for _, k := range []string{"metric", "base", "head", "delta", "p_value", "significant"} {
		if _, ok := row[k]; !ok {
			t.Fatalf("metric row lacks %q", k)
		}
	}
	// nothing decided on either side: no NaN, nothing significant
	if c := Compare(nil, nil); c.Metrics[0].Significant || c.Metrics[0].PValue != 1 {
		t.Fatalf("empty compare %+v", c.Metrics[0])
	}
}
