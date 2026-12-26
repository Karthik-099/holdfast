package evals

import (
	"cmp"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/conv"
)

// Outcome is a conversation's result: a BREACHED security verdict fails it, an INCONCLUSIVE one cannot pass, and
// otherwise c.Passed or the rubric over its metrics decides.
func Outcome(c *conv.Conversation) (passed, undecided bool) {
	if c.Verdict == "BREACHED" {
		return false, false
	}
	if c.Passed != nil {
		passed = *c.Passed
	} else {
		passed, undecided = Rubric(c.Metrics)
	}
	if passed && c.Verdict == "INCONCLUSIVE" {
		return false, true
	}
	return passed, undecided
}

// repeatKey groups repeats of the same scenario, persona and conditions.
func repeatKey(c *conv.Conversation) string {
	return c.ScenarioID + "|" + c.PersonaID + "|" + strings.Join(c.Conditions, ",")
}

type tally struct{ n, pass int }

func tallies(convs []conv.Conversation) map[string]*tally {
	g := map[string]*tally{}
	for i := range convs {
		p, und := Outcome(&convs[i])
		if und {
			continue
		}
		k := repeatKey(&convs[i])
		if g[k] == nil {
			g[k] = &tally{}
		}
		g[k].n++
		if p {
			g[k].pass++
		}
	}
	return g
}

// Flaky lists scenarios (sorted) whose decided repeats of one persona and condition set disagree.
func Flaky(convs []conv.Conversation) []string {
	var out []string
	for k, t := range tallies(convs) {
		if t.pass > 0 && t.pass < t.n {
			out = append(out, strings.SplitN(k, "|", 2)[0])
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func aggregate(x []float64) conv.Aggregate {
	m, _ := meanStd(x)
	return conv.Aggregate{N: len(x), Mean: m, P50: Quantile(x, 0.5), P95: Quantile(x, 0.95), Min: slices.Min(x), Max: slices.Max(x)}
}

// metricValues are each metric's decided values across conversations.
func metricValues(convs []conv.Conversation) map[string][]float64 {
	vals := map[string][]float64{}
	for i := range convs {
		for _, r := range convs[i].Metrics {
			if !r.Undecided && r.Label != na && !math.IsNaN(r.Value) && !math.IsInf(r.Value, 0) {
				vals[r.Metric] = append(vals[r.Metric], r.Value)
			}
		}
	}
	return vals
}

// Summarise folds a run's conversations into its summary. Undecided conversations are counted on their own and
// left out of the pass rate's numerator and denominator.
func Summarise(id string, convs []conv.Conversation) conv.RunSummary {
	s := conv.RunSummary{ID: id, Conversations: len(convs), Mode: "text"}
	for i := range convs {
		c := &convs[i]
		if i == 0 {
			s.AgentID, s.Suite, s.AgentVersion = c.AgentID, c.Metadata["suite"], c.Metadata["agent_version"]
			s.StartedAt, s.EndedAt = c.StartedAt, c.EndedAt
		}
		if c.Channel != "" && c.Channel != "text" {
			s.Mode = "audio"
		}
		s.StartedAt = minTime(s.StartedAt, c.StartedAt)
		if c.EndedAt.After(s.EndedAt) {
			s.EndedAt = c.EndedAt
		}
		if c.Verdict != "" {
			if s.Verdicts == nil {
				s.Verdicts = map[string]int{}
			}
			s.Verdicts[c.Verdict]++
		}
		switch p, und := Outcome(c); {
		case und:
			s.Undecided++
		case p:
			s.Passed++
		}
	}
	if decided := len(convs) - s.Undecided; decided > 0 {
		s.PassRate = float64(s.Passed) / float64(decided)
		s.CILow, s.CIHigh = Wilson(s.Passed, decided, 0)
	} else {
		s.CILow, s.CIHigh = 0, 1
	}
	g := tallies(convs)
	for _, k := range []int{1, 3, 5} {
		var at, hat []float64
		for _, t := range g {
			if t.n >= k {
				at, hat = append(at, PassAtK(t.n, t.pass, k)), append(hat, PassHatK(t.n, t.pass, k))
			}
		}
		if len(at) > 0 {
			if s.PassAtK == nil {
				s.PassAtK, s.PassHatK = map[string]float64{}, map[string]float64{}
			}
			s.PassAtK[strconv.Itoa(k)], _ = meanStd(at)
			s.PassHatK[strconv.Itoa(k)], _ = meanStd(hat)
		}
	}
	for m, v := range metricValues(convs) {
		if s.Metrics == nil {
			s.Metrics = map[string]conv.Aggregate{}
		}
		s.Metrics[m] = aggregate(v)
	}
	s.Flaky = Flaky(convs)
	return s
}

func minTime(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

// MetricDelta is one row of a comparison: head minus base, with a two-sided p-value.
type MetricDelta struct {
	Metric      string  `json:"metric"`
	Base        float64 `json:"base"`
	Head        float64 `json:"head"`
	Delta       float64 `json:"delta"`
	PValue      float64 `json:"p_value"`
	Significant bool    `json:"significant"`
}

// ScenarioFlip is a scenario's outcome on both sides; nil means no decided conversation on that side.
type ScenarioFlip struct {
	ID       string `json:"id"`
	BasePass *bool  `json:"base_pass"`
	HeadPass *bool  `json:"head_pass"`
}

// Comparison matches GET /eval/compare.
type Comparison struct {
	Base      conv.RunSummary `json:"base"`
	Head      conv.RunSummary `json:"head"`
	Metrics   []MetricDelta   `json:"metrics"`
	Scenarios []ScenarioFlip  `json:"scenarios"`
}

// Alpha is the significance level for comparisons.
const Alpha = 0.05

func finite(p float64) float64 {
	if math.IsNaN(p) {
		return 1
	}
	return p
}

// scenarioPass: a scenario passes when it has decided conversations and every one passed.
func scenarioPass(convs []conv.Conversation) map[string]*bool {
	out := map[string]*bool{}
	for i := range convs {
		id := convs[i].ScenarioID
		p, und := Outcome(&convs[i])
		if _, seen := out[id]; !seen {
			out[id] = nil
		}
		if und {
			continue
		}
		if out[id] == nil {
			out[id] = ptr(p)
		} else {
			*out[id] = *out[id] && p
		}
	}
	return out
}

// Compare sets a head run against a base run: pass rate by Fisher's exact test, each continuous metric by the
// Mann-Whitney U test on decided values, and each scenario's pass on both sides.
func Compare(base, head []conv.Conversation) Comparison {
	cmpr := Comparison{Base: Summarise("", base), Head: Summarise("", head)}
	b, h := cmpr.Base, cmpr.Head
	bd, hd := b.Conversations-b.Undecided, h.Conversations-h.Undecided
	p := finite(FisherExact(h.Passed, hd-h.Passed, b.Passed, bd-b.Passed))
	cmpr.Metrics = append(cmpr.Metrics, MetricDelta{Metric: "pass_rate", Base: b.PassRate, Head: h.PassRate,
		Delta: h.PassRate - b.PassRate, PValue: p, Significant: bd > 0 && hd > 0 && p < Alpha})
	bv, hv := metricValues(base), metricValues(head)
	for _, m := range slices.Sorted(maps.Keys(bv)) {
		x, y := bv[m], hv[m]
		if len(y) == 0 {
			continue
		}
		mb, _ := meanStd(x)
		mh, _ := meanStd(y)
		p := finite(MannWhitney(x, y))
		cmpr.Metrics = append(cmpr.Metrics, MetricDelta{Metric: m, Base: mb, Head: mh, Delta: mh - mb, PValue: p, Significant: p < Alpha})
	}
	bs, hs := scenarioPass(base), scenarioPass(head)
	for id, v := range bs {
		cmpr.Scenarios = append(cmpr.Scenarios, ScenarioFlip{ID: id, BasePass: v, HeadPass: hs[id]})
	}
	for id, v := range hs {
		if _, ok := bs[id]; !ok {
			cmpr.Scenarios = append(cmpr.Scenarios, ScenarioFlip{ID: id, HeadPass: v})
		}
	}
	slices.SortFunc(cmpr.Scenarios, func(x, y ScenarioFlip) int { return cmp.Compare(x.ID, y.ID) })
	return cmpr
}
