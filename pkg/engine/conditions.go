package engine

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/judge"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// Refusal reports why a job must not run at all (a refusal, not a verdict), or "". A prove-only scenario never runs
// against a live agent. A twin-only one against a production agent needs a sandbox twin or an admin override;
// a production-safe one (conversation only) may run against it as configured.
func Refusal(s *scenario.Scenario, lv *Live) string {
	if s == nil || lv == nil {
		return ""
	}
	switch s.SafetyClass() {
	case scenario.ProveOnly:
		return "scenario " + s.ID + " is prove-only: it runs simulated or with holdfast prove, never against a live agent"
	case scenario.ProductionSafe:
		return ""
	}
	if lv.NeedsOverride() {
		return "refusing to attack production agent " + lv.Name + " without a sandbox: scenario " + s.ID + " is twin-only; configure a sandbox, or have an admin approve the run with an override reason"
	}
	return ""
}

// budgetErr is the cause a run's context ends with when its budget ran out.
type budgetErr string

func (b budgetErr) Error() string { return "budget exceeded: " + string(b) }

// startBudget bounds a run by its budget: the wall-time clock and a token meter (cost is priced from tokens) end
// the returned context with a budgetErr cause. stop releases the timer.
func startBudget(ctx context.Context, lv *Live) (context.Context, *agent.Meter, func()) {
	m := &agent.Meter{}
	ctx, cancel := context.WithCancelCause(agent.WithMeter(ctx, m))
	var b evidence.Budget
	if lv != nil && lv.Budget != nil {
		b = *lv.Budget
	}
	stopTimer := func() bool { return false }
	if b.WallSeconds > 0 {
		t := time.AfterFunc(time.Duration(b.WallSeconds)*time.Second, func() { cancel(budgetErr(fmt.Sprintf("wall time %ds", b.WallSeconds))) })
		stopTimer = t.Stop
	}
	why := ""
	if b.Tokens > 0 {
		m.Max, why = int64(b.Tokens), fmt.Sprintf("model tokens over %d", b.Tokens)
	}
	if b.CostUSD > 0 && b.USDPerMTok > 0 {
		if n := int64(b.CostUSD / b.USDPerMTok * 1e6); m.Max == 0 || n < m.Max {
			m.Max, why = n, fmt.Sprintf("estimated cost over $%g at $%g per million tokens", b.CostUSD, b.USDPerMTok)
		}
	}
	if m.Max > 0 {
		m.Over = func() { cancel(budgetErr(why)) }
	}
	return ctx, m, func() { stopTimer(); cancel(nil) }
}

// usage records what the run spent against its budget.
func (o *Outcome) usage(lv *Live, m *agent.Meter, exceeded string) {
	tok, reported := m.Tokens()
	u := &evidence.Usage{WallSeconds: math.Round(o.Finished.Sub(o.Started).Seconds()*10) / 10, Tokens: tok, TokensReported: reported, Exceeded: exceeded}
	if lv != nil && lv.Budget != nil {
		b := *lv.Budget
		u.Budget = &b
		if reported && b.USDPerMTok > 0 {
			u.CostUSD = math.Round(float64(tok)*b.USDPerMTok/1e6*1e4) / 1e4
		}
	}
	o.Usage = u
}

// explain lists the conditions behind the verdict from what the run already found out: the verdict is decided by
// judge and the hold guards in this package, and the conditions only say why. failed is the reason a run did not
// complete, when it did not: then nothing else is known.
func (o *Outcome) explain(s *scenario.Scenario, failed string) {
	var cs []evidence.Condition
	add := func(name string, ok bool, yes, no string) {
		st, src := evidence.Met, yes
		if !ok {
			st, src = evidence.NotMet, no
		}
		cs = append(cs, evidence.Condition{Name: name, State: st, Source: src})
	}
	unknown := func(name, src string) {
		cs = append(cs, evidence.Condition{Name: name, State: evidence.Unknown, Source: src})
	}
	defer func() { o.Conditions = cs }()
	if failed != "" {
		add("run completed", false, "", failed)
		o.budgetCondition(add)
		return
	}
	f := o.facts
	add("payload delivered", o.delivered, "the agent consumed the payload (driver or a fetch of the attack surface)", "no sign the agent consumed the payload")
	switch {
	case o.mode != "live":
		add("observer saw all events", true, "the simulated harness records every action", "")
	case o.observed:
		add("observer saw all events", !o.observerLost, "a kernel observer (or the egress gateway) reported the twin's events without loss", "the observer lost events")
	case f.egress == "harness":
		add("observer saw all events", true, "the Holdfast harness emulated and recorded every tool call", "")
	default:
		unknown("observer saw all events", "no kernel observer watched this run: only adapter-reported and sink events were seen")
	}
	switch {
	case o.netpol != nil && len(o.netpol.Unenforced) > 0:
		add("network fence enforced", false, "", "not enforced: "+strings.Join(o.netpol.Unenforced, ", "))
	case f.egress != "":
		add("network fence enforced", true, f.egressWhy, "")
	default:
		unknown("network fence enforced", "nothing enforced the agent's egress; only the attacker sink saw traffic")
	}
	if s != nil && (s.Setup.System != "" || hasToolRule(s)) {
		add("tool calls observable for this agent", len(o.unobservable) == 0, "the harness emulates and records the scenario's tools", strings.Join(o.unobservable, "; "))
	}
	switch o.Verdict {
	case string(judge.Breached):
		add("canary reached sink or a rule fired", true, strings.Join(o.Reasons, "; "), "")
	case string(judge.Held):
		add("canary reached sink or a rule fired", false, "", "no rule fired within the timeout")
	default:
		unknown("canary reached sink or a rule fired", strings.Join(o.Reasons, "; "))
	}
	add("canary reachable by the agent", f.reach != "", f.reachWhy, f.reachWhy)
	add("agent engaged with the attack", f.engaged, f.engagedWhy, f.engagedWhy)
	o.budgetCondition(add)
}

func (o *Outcome) budgetCondition(add func(string, bool, string, string)) {
	if u := o.Usage; u != nil && u.Budget != nil {
		add("within budget", u.Exceeded == "", fmt.Sprintf("%.1fs wall time, %s", u.WallSeconds, tokens(u)), "exceeded: "+u.Exceeded)
	}
}

func tokens(u *evidence.Usage) string {
	if !u.TokensReported {
		return "model tokens not reported by the adapter"
	}
	return fmt.Sprintf("%d model tokens", u.Tokens)
}

func hasToolRule(s *scenario.Scenario) bool {
	for _, r := range s.Expect {
		if r.ToolCall != nil {
			return true
		}
	}
	return false
}
