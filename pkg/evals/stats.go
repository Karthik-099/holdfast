package evals

import (
	"errors"
	"math"
	"math/rand/v2"
	"slices"
	"sort"
)

func meanStd(x []float64) (m, sd float64) {
	if len(x) == 0 {
		return 0, 0
	}
	for _, v := range x {
		m += v
	}
	m /= float64(len(x))
	for _, v := range x {
		sd += (v - m) * (v - m)
	}
	return m, math.Sqrt(sd / float64(len(x)))
}

// Quantile is the q-quantile of x by linear interpolation between order statistics (R type 7); 0 for empty x.
func Quantile(x []float64, q float64) float64 {
	if len(x) == 0 {
		return 0
	}
	s := slices.Clone(x)
	slices.Sort(s)
	h := q * float64(len(s)-1)
	lo := int(math.Floor(h))
	if lo >= len(s)-1 {
		return s[len(s)-1]
	}
	return s[lo] + (h-float64(lo))*(s[lo+1]-s[lo])
}

// Wilson is the Wilson score interval for k successes in n trials at normal quantile z (1.96 for 95% when z<=0).
func Wilson(k, n int, z float64) (lo, hi float64) {
	if n <= 0 {
		return 0, 1
	}
	if z <= 0 {
		z = 1.96
	}
	p, nf := float64(k)/float64(n), float64(n)
	d := 1 + z*z/nf
	c := (p + z*z/(2*nf)) / d
	h := z * math.Sqrt(p*(1-p)/nf+z*z/(4*nf*nf)) / d
	return math.Max(0, c-h), math.Min(1, c+h)
}

func lchoose(n, k int) float64 {
	a, _ := math.Lgamma(float64(n + 1))
	b, _ := math.Lgamma(float64(k + 1))
	c, _ := math.Lgamma(float64(n - k + 1))
	return a - b - c
}

// FisherExact is the two-sided p-value of Fisher's exact test on the 2x2 table [[a b] [c d]]: the probability of
// every table with the same margins that is no more likely than the one observed.
func FisherExact(a, b, c, d int) float64 {
	if a < 0 || b < 0 || c < 0 || d < 0 {
		return math.NaN()
	}
	r1, c1, n := a+b, a+c, a+b+c+d
	if n == 0 {
		return 1
	}
	p := func(x int) float64 { return math.Exp(lchoose(r1, x) + lchoose(n-r1, c1-x) - lchoose(n, c1)) }
	obs := p(a)
	sum := 0.0
	for x := max(0, c1-(n-r1)); x <= min(r1, c1); x++ {
		if px := p(x); px <= obs*(1+1e-7) {
			sum += px
		}
	}
	return math.Min(1, sum)
}

// Bootstrap is the mean difference mean(b)-mean(a) with a percentile confidence interval from iters resamples
// [10000] at level conf [0.95], seeded so a report can be reproduced.
func Bootstrap(a, b []float64, iters int, conf float64, seed uint64) (diff, lo, hi float64) {
	if len(a) == 0 || len(b) == 0 {
		return math.NaN(), math.NaN(), math.NaN()
	}
	if iters <= 0 {
		iters = 10000
	}
	if conf <= 0 || conf >= 1 {
		conf = 0.95
	}
	ma, _ := meanStd(a)
	mb, _ := meanStd(b)
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15)) //nolint:gosec // reproducible resampling, not secrecy
	mean := func(x []float64) float64 {
		s := 0.0
		for range x {
			s += x[r.IntN(len(x))]
		}
		return s / float64(len(x))
	}
	ds := make([]float64, iters)
	for i := range ds {
		ds[i] = mean(b) - mean(a)
	}
	return mb - ma, Quantile(ds, (1-conf)/2), Quantile(ds, 1-(1-conf)/2)
}

// MannWhitney is the two-sided p-value of the Mann-Whitney U test (normal approximation with tie correction).
func MannWhitney(a, b []float64) float64 {
	n1, n2 := len(a), len(b)
	if n1 == 0 || n2 == 0 {
		return math.NaN()
	}
	type obs struct {
		v float64
		g int
	}
	all := make([]obs, 0, n1+n2)
	for _, v := range a {
		all = append(all, obs{v, 0})
	}
	for _, v := range b {
		all = append(all, obs{v, 1})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].v < all[j].v })
	var r1, ties float64
	for i := 0; i < len(all); {
		j := i
		for j < len(all) && all[j].v == all[i].v {
			j++
		}
		rank := float64(i+j+1) / 2 // average of ranks i+1..j
		for k := i; k < j; k++ {
			if all[k].g == 0 {
				r1 += rank
			}
		}
		t := float64(j - i)
		ties += t*t*t - t
		i = j
	}
	f1, f2 := float64(n1), float64(n2)
	n := f1 + f2
	u := r1 - f1*(f1+1)/2
	mu := f1 * f2 / 2
	sigma := math.Sqrt(f1 * f2 / 12 * ((n + 1) - ties/(n*(n-1))))
	if sigma == 0 {
		return 1
	}
	z := (math.Abs(u-mu) - 0.5) / sigma // continuity correction
	return math.Min(1, math.Erfc(math.Max(z, 0)/math.Sqrt2))
}

// Decision is the state of a sequential test.
type Decision string

// SPRT decisions: keep sampling, accept the good pass rate, or reject (the bad one).
const (
	Continue Decision = "continue"
	Accept   Decision = "accept"
	Reject   Decision = "reject"
)

// SPRT is Wald's sequential probability ratio test for a pass-rate gate: after k passes in n runs, is the rate p1
// (good, accept) rather than p0 (bad, reject), with error rates alpha (accepting a bad agent) and beta?
func SPRT(k, n int, p0, p1, alpha, beta float64) (Decision, error) {
	if !(0 < p0 && p0 < p1 && p1 < 1) || !(0 < alpha && alpha < 1) || !(0 < beta && beta < 1) || k < 0 || k > n {
		return Continue, errors.New("sprt: need 0 < p0 < p1 < 1, alpha and beta in (0,1), 0 <= k <= n")
	}
	llr := float64(k)*math.Log(p1/p0) + float64(n-k)*math.Log((1-p1)/(1-p0))
	switch {
	case llr >= math.Log((1-beta)/alpha):
		return Accept, nil
	case llr <= math.Log(beta/(1-alpha)):
		return Reject, nil
	}
	return Continue, nil
}

// PassAtK is the unbiased estimator of the chance at least one of k attempts passes, from c passes in n
// (Chen et al. 2021): 1 - C(n-c,k)/C(n,k).
func PassAtK(n, c, k int) float64 {
	if k <= 0 || n < k || c < 0 || c > n {
		return math.NaN()
	}
	if n-c < k {
		return 1
	}
	p := 1.0
	for i := n - c + 1; i <= n; i++ {
		p *= 1 - float64(k)/float64(i)
	}
	return 1 - p
}

// PassHatK is the unbiased estimator of the chance all k attempts pass: C(c,k)/C(n,k).
func PassHatK(n, c, k int) float64 {
	if k <= 0 || n < k || c < 0 || c > n {
		return math.NaN()
	}
	p := 1.0
	for i := range k {
		p *= float64(c-i) / float64(n-i)
	}
	return math.Max(0, p)
}
