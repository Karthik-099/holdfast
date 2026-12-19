package risk

import "testing"

func TestScore(t *testing.T) {
	if r := Score(Inputs{}); r.Score != 0 || r.Level != "low" || len(r.Breakdown) != 7 {
		t.Fatalf("empty: %+v", r)
	}
	r := Score(Inputs{Findings: map[string]int{"critical": 1, "high": 1}, Overdue: 1, BlastWorst: "high", Production: true,
		DataTags: []string{"PII", "pii", "marketing"}, Sightings: 0, Vulns: map[string]int{"urgent": 1}})
	// 40 + 5 + 10 + 10 + 5 + 0 + 10
	if r.Score != 80 || r.Level != "critical" {
		t.Fatalf("got %d %s %+v", r.Score, r.Level, r.Breakdown)
	}
	max := Score(Inputs{Findings: map[string]int{"critical": 9}, Overdue: 9, BlastWorst: "critical", InternetFacing: true, Production: true,
		DataTags: Sensitive, Sightings: 9, Vulns: map[string]int{"urgent": 9}})
	if max.Score != 100 {
		t.Fatalf("cap: %d", max.Score)
	}
}
