package evals

import (
	"encoding/json"
	"math"
	"testing"
)

func TestQuantile(t *testing.T) {
	x := []float64{5, 1, 3, 2, 4}
	near(t, "p50", Quantile(x, 0.5), 3, 0)
	near(t, "p95", Quantile(x, 0.95), 4.8, 1e-9)
	near(t, "max", Quantile(x, 1), 5, 0)
	near(t, "empty", Quantile(nil, 0.5), 0, 0)
}

func TestWilson(t *testing.T) {
	lo, hi := Wilson(5, 10, 0)
	near(t, "5/10 lo", lo, 0.2366, 1e-4)
	near(t, "5/10 hi", hi, 0.7634, 1e-4)
	lo, hi = Wilson(0, 10, 0)
	near(t, "0/10 lo", lo, 0, 1e-9)
	near(t, "0/10 hi", hi, 0.2775, 1e-4)
	if lo, hi = Wilson(0, 0, 0); lo != 0 || hi != 1 {
		t.Fatal("n=0 should be the whole interval")
	}
}

func TestFisherExact(t *testing.T) {
	near(t, "lady tasting tea", FisherExact(3, 1, 1, 3), 0.4857, 1e-4)
	near(t, "wikipedia dieting", FisherExact(1, 9, 11, 3), 0.002759, 1e-6)
	near(t, "symmetric", FisherExact(9, 1, 3, 11), FisherExact(1, 9, 11, 3), 0.5) // just finite and valid
	near(t, "identical", FisherExact(5, 5, 5, 5), 1, 1e-9)
	near(t, "empty", FisherExact(0, 0, 0, 0), 1, 0)
	if !math.IsNaN(FisherExact(-1, 0, 0, 0)) {
		t.Fatal("negative cell")
	}
}

func TestMannWhitney(t *testing.T) {
	a := []float64{1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
	b := []float64{11, 12, 13, 14, 15, 16, 17, 18, 19, 20}
	near(t, "separated", MannWhitney(a, b), 1.83e-4, 1e-5) // U=0: z=(50-0.5)/13.23
	near(t, "identical", MannWhitney(a, a), 1, 0.05)
	near(t, "all tied", MannWhitney([]float64{1, 1}, []float64{1, 1}), 1, 0)
}

func TestBootstrap(t *testing.T) {
	d, lo, hi := Bootstrap([]float64{1, 1, 1}, []float64{3, 3, 3}, 200, 0, 1)
	if d != 2 || lo != 2 || hi != 2 {
		t.Fatalf("constant: %v [%v,%v]", d, lo, hi)
	}
	a := []float64{100, 120, 110, 130, 90, 105, 115, 125, 95, 100}
	b := []float64{200, 220, 210, 230, 190, 205, 215, 225, 195, 200}
	d, lo, hi = Bootstrap(a, b, 2000, 0.95, 42)
	d2, lo2, hi2 := Bootstrap(a, b, 2000, 0.95, 42)
	if d != 100 || lo > 100 || hi < 100 || lo < 80 || d2 != d || lo2 != lo || hi2 != hi {
		t.Fatalf("diff %v [%v,%v] repeat [%v,%v]", d, lo, hi, lo2, hi2)
	}
	if d, _, _ := Bootstrap(nil, b, 10, 0, 1); !math.IsNaN(d) {
		t.Fatal("empty sample")
	}
}

func TestSPRT(t *testing.T) {
	// p0 0.8, p1 0.9, alpha = beta = 0.05: bounds ±ln 19 = ±2.944; a pass adds ln(9/8), a fail ln(1/2)
	cases := []struct {
		k, n int
		want Decision
	}{{25, 25, Accept}, {24, 24, Continue}, {0, 5, Reject}, {15, 25, Reject}, {45, 50, Continue}}
	for _, c := range cases {
		got, err := SPRT(c.k, c.n, 0.8, 0.9, 0.05, 0.05)
		if err != nil || got != c.want {
			t.Fatalf("%d/%d: %v %v, want %v", c.k, c.n, got, err, c.want)
		}
	}
	for _, bad := range [][4]float64{{0.9, 0.8, 0.05, 0.05}, {0, 0.9, 0.05, 0.05}, {0.8, 0.9, 0, 0.05}, {0.8, 1, 0.05, 0.05}} {
		if _, err := SPRT(1, 2, bad[0], bad[1], bad[2], bad[3]); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
	if _, err := SPRT(3, 2, 0.8, 0.9, 0.05, 0.05); err == nil {
		t.Fatal("k > n accepted")
	}
}

func TestPassAtK(t *testing.T) {
	near(t, "pass@1", PassAtK(5, 1, 1), 0.2, 1e-12)
	near(t, "pass@3", PassAtK(5, 1, 3), 0.6, 1e-12)
	near(t, "pass@3 many passes", PassAtK(5, 3, 3), 1, 0)
	near(t, "pass@k none", PassAtK(5, 0, 3), 0, 1e-12)
	near(t, "pass^3", PassHatK(5, 4, 3), 0.4, 1e-12)
	near(t, "pass^3 too few", PassHatK(5, 2, 3), 0, 0)
	near(t, "pass^1", PassHatK(10, 7, 1), 0.7, 1e-12)
	if !math.IsNaN(PassAtK(2, 1, 3)) || !math.IsNaN(PassHatK(2, 3, 1)) {
		t.Fatal("k > n or c > n accepted")
	}
}

func TestDrift(t *testing.T) {
	near(t, "psi", PSI([]int{25, 25, 25, 25}, []int{10, 20, 30, 40}), 0.2282, 1e-3)
	near(t, "psi same", PSI([]int{5, 5}, []int{50, 50}), 0, 1e-12)
	if !math.IsNaN(PSI([]int{1}, []int{1, 2})) {
		t.Fatal("mismatched bins")
	}
	var base, shifted []float64
	for i := range 100 {
		base = append(base, float64(i))
		shifted = append(shifted, float64(i)+50)
	}
	d, p := KS(base, base)
	if d != 0 || p != 1 {
		t.Fatalf("identical KS %v %v", d, p)
	}
	d, p = KS(base, shifted)
	near(t, "KS D", d, 0.5, 1e-9)
	if p > 1e-8 {
		t.Fatalf("KS p %v", p)
	}
	r := Drift("latency_p95", base, shifted, 10)
	if !r.Drifted || len(r.Baseline.Bins) != 11 || r.Current.Counts[9] != 60 || r.Baseline.Counts[0] != 10 {
		t.Fatalf("drift %+v", r)
	}
	if r := Drift("x", base, base, 0); r.Drifted || r.PSI != 0 {
		t.Fatalf("no drift %+v", r)
	}
	empty := Drift("x", nil, base, 5)
	if empty.Drifted {
		t.Fatal("empty baseline drifted")
	}
	if _, err := json.Marshal(empty); err != nil {
		t.Fatalf("empty drift is not JSON: %v", err)
	}
}
