// Package risk scores an agent 0-100 from what Holdfast knows about it. The score is deterministic and explainable:
// every point comes from one factor in the breakdown.
//
// Formula (each factor capped, total capped at 100):
//
//	open findings     critical 25, high 15, medium 7, low 3 each            cap 45
//	overdue SLAs      5 per open finding past its due date                  cap 15
//	blast radius      worst discovered grant: critical 15, high 10, medium 5, low 2
//	exposure          internet-facing 10, production environment 10
//	data sensitivity  5 per sensitive data tag (pii, phi, pci, ...)         cap 10
//	canary sightings  10 per sighting in the last 30 days                   cap 20
//	vulnerabilities   open matches: urgent (KEV / CVSS>=9) 10, else critical 8, high 5, medium 2, low 1   cap 20
//
// Level: critical >= 75, high >= 50, medium >= 25, else low.
package risk

import (
	"fmt"
	"slices"
	"strings"
)

// Inputs are the facts about one agent.
type Inputs struct {
	Findings       map[string]int // open findings by severity
	Overdue        int
	BlastWorst     string // critical | high | medium | low | unknown
	InternetFacing bool
	Production     bool
	DataTags       []string
	Sightings      int            // canary sightings in the last 30 days
	Vulns          map[string]int // open vulnerability matches by severity; "urgent" counts KEV / CVSS>=9
}

type Factor struct {
	Factor string `json:"factor"`
	Value  any    `json:"value"`
	Points int    `json:"points"`
	Detail string `json:"detail"`
}

type Result struct {
	Score     int      `json:"score"`
	Level     string   `json:"level"`
	Breakdown []Factor `json:"breakdown"`
}

// Sensitive are the data tags that raise risk.
var Sensitive = []string{"pii", "phi", "pci", "secrets", "credentials", "financial", "health", "biometric", "children", "legal"}

var (
	findingPts = map[string]int{"critical": 25, "high": 15, "medium": 7, "low": 3}
	blastPts   = map[string]int{"critical": 15, "high": 10, "medium": 5, "low": 2}
	vulnPts    = map[string]int{"urgent": 10, "critical": 8, "high": 5, "medium": 2, "low": 1}
	sevs       = []string{"critical", "high", "medium", "low"}
)

func weighted(counts map[string]int, pts map[string]int, keys []string, limit int) (int, string) {
	sum, parts := 0, []string{}
	for _, k := range keys {
		if n := counts[k]; n > 0 {
			sum += n * pts[k]
			parts = append(parts, fmt.Sprintf("%d %s", n, k))
		}
	}
	return min(sum, limit), strings.Join(parts, ", ")
}

// Score applies the formula above.
func Score(in Inputs) Result {
	r := Result{Breakdown: []Factor{}}
	add := func(name string, v any, pts int, detail string) {
		r.Breakdown = append(r.Breakdown, Factor{name, v, pts, detail})
		r.Score += pts
	}
	pts, d := weighted(in.Findings, findingPts, sevs, 45)
	add("open_findings", in.Findings, pts, d)
	add("overdue_slas", in.Overdue, min(in.Overdue*5, 15), fmt.Sprintf("%d past due", in.Overdue))
	b := in.BlastWorst
	if b == "" {
		b = "unknown"
	}
	add("blast_radius", b, blastPts[b], "worst permission the agent's identity holds")
	exp := 0
	var why []string
	if in.InternetFacing {
		exp += 10
		why = append(why, "internet-facing")
	}
	if in.Production {
		exp += 10
		why = append(why, "production")
	}
	add("exposure", why, exp, strings.Join(why, ", "))
	var tags []string
	for _, t := range in.DataTags {
		if t = strings.ToLower(strings.TrimSpace(t)); slices.Contains(Sensitive, t) && !slices.Contains(tags, t) {
			tags = append(tags, t)
		}
	}
	add("data_sensitivity", tags, min(len(tags)*5, 10), strings.Join(tags, ", "))
	add("canary_sightings", in.Sightings, min(in.Sightings*10, 20), "sightings in the last 30 days")
	pts, d = weighted(in.Vulns, vulnPts, append([]string{"urgent"}, sevs...), 20)
	add("vulnerabilities", in.Vulns, pts, d)
	r.Score = min(r.Score, 100)
	r.Level = Level(r.Score)
	return r
}

func Level(score int) string {
	switch {
	case score >= 75:
		return "critical"
	case score >= 50:
		return "high"
	case score >= 25:
		return "medium"
	}
	return "low"
}
