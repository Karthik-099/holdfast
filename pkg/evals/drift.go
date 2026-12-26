package evals

import (
	"math"
	"slices"
)

// Histogram is counts over fixed bins; Bins holds the len(Counts)+1 edges.
type Histogram struct {
	Bins   []float64 `json:"bins"`
	Counts []int     `json:"counts"`
}

// DriftResult matches GET /eval/drift.
type DriftResult struct {
	Metric   string    `json:"metric"`
	Baseline Histogram `json:"baseline"`
	Current  Histogram `json:"current"`
	PSI      float64   `json:"psi"`
	KSD      float64   `json:"ks_d"`
	KSP      float64   `json:"ks_p"`
	Drifted  bool      `json:"drifted"`
}

// Edges are n equal-width bins over the baseline's range, fixed so later windows are binned the same way.
func Edges(base []float64, n int) []float64 {
	if len(base) == 0 || n <= 0 {
		return nil
	}
	lo, hi := slices.Min(base), slices.Max(base)
	if hi == lo {
		hi = lo + 1
	}
	e := make([]float64, n+1)
	for i := range e {
		e[i] = lo + (hi-lo)*float64(i)/float64(n)
	}
	return e
}

// Bin counts x into the bins edges define; values outside go to the first or last bin.
func Bin(x, edges []float64) Histogram {
	h := Histogram{Bins: edges}
	if len(edges) < 2 {
		return h
	}
	h.Counts = make([]int, len(edges)-1)
	for _, v := range x {
		i, _ := slices.BinarySearch(edges, v)
		h.Counts[min(max(i-1, 0), len(h.Counts)-1)]++
	}
	return h
}

// PSI is the population stability index between two histograms over the same bins. Empty bins are smoothed so a
// bin that appears from nothing gives a large but finite index.
func PSI(base, cur []int) float64 {
	if len(base) != len(cur) || len(base) == 0 {
		return math.NaN()
	}
	var nb, nc float64
	for i := range base {
		nb, nc = nb+float64(base[i]), nc+float64(cur[i])
	}
	if nb == 0 || nc == 0 {
		return math.NaN()
	}
	const eps = 1e-4
	psi := 0.0
	for i := range base {
		b, c := math.Max(float64(base[i])/nb, eps), math.Max(float64(cur[i])/nc, eps)
		psi += (c - b) * math.Log(c/b)
	}
	return psi
}

// KS is the two-sample Kolmogorov-Smirnov statistic D and its asymptotic p-value (Numerical Recipes' Q_KS with
// the small-sample correction).
func KS(a, b []float64) (d, p float64) {
	if len(a) == 0 || len(b) == 0 {
		return math.NaN(), math.NaN()
	}
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	for i, j := 0, 0; i < len(x) && j < len(y); {
		v := math.Min(x[i], y[j])
		for i < len(x) && x[i] <= v {
			i++
		}
		for j < len(y) && y[j] <= v {
			j++
		}
		d = math.Max(d, math.Abs(float64(i)/float64(len(x))-float64(j)/float64(len(y))))
	}
	en := math.Sqrt(float64(len(x)) * float64(len(y)) / float64(len(x)+len(y)))
	lambda := (en + 0.12 + 0.11/en) * d
	return d, qks(lambda)
}

func qks(l float64) float64 {
	if l < 0.2 {
		return 1
	}
	sum, sign := 0.0, 1.0
	for j := 1; j <= 100; j++ {
		t := sign * math.Exp(-2*float64(j*j)*l*l)
		sum += t
		if math.Abs(t) < 1e-10 {
			break
		}
		sign = -sign
	}
	return math.Min(1, math.Max(0, 2*sum))
}

// Drifted applies the alerting rule: PSI over 0.25 (a major shift) or a KS p-value under 0.01.
func Drifted(psi, ksP float64) bool { return psi > 0.25 || ksP < 0.01 }

// Drift compares a current window of a metric with its baseline over bins fixed from the baseline [10]. An empty
// window reports no drift.
func Drift(metric string, base, cur []float64, bins int) DriftResult {
	if bins <= 0 {
		bins = 10
	}
	e := Edges(base, bins)
	r := DriftResult{Metric: metric, Baseline: Bin(base, e), Current: Bin(cur, e)}
	r.PSI = PSI(r.Baseline.Counts, r.Current.Counts)
	r.KSD, r.KSP = KS(base, cur)
	if len(base) == 0 || len(cur) == 0 { // nothing to compare: report no drift rather than NaN, which JSON cannot carry
		r.PSI, r.KSD, r.KSP = 0, 0, 1
	}
	r.Drifted = Drifted(r.PSI, r.KSP)
	return r
}
