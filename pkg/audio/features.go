package audio

import (
	"math"
	"slices"
)

// Features are prosodic measures of one stretch of speech, computed in pure Go. They are quality signals for
// evaluation (hesitation, speaking rate, arousal), never a security verdict.
type Features struct {
	PitchHz      float64 // median F0 of voiced frames, 0 when nothing is voiced
	PitchStdHz   float64 // F0 standard deviation across voiced frames
	EnergyDB     float64 // mean dBFS of speech frames
	SpeechRate   float64 // syllable nuclei (energy peaks) per second of talk, long pauses excluded
	Pauses       int     // silences of at least 200 ms between speech
	PauseMs      int64   // their total length
	FilledPauses int     // sustained flat voiced stretches ("uhh", "umm")
	VoicedRatio  float64 // voiced frames over speech frames
	DurationMs   int64
	Hesitation   bool // any filled pause, or pauses taking over 30% of the time
}

// maxAnalyseSec bounds Analyze to ten minutes, longer than any single turn.
const maxAnalyseSec = 600

const (
	hopMs        = 10
	pitchFrameMs = 40
	minPauseHops = 20 // 200 ms
	minFillHops  = 30 // 300 ms
	minF0, maxF0 = 60.0, 400.0
)

// decimate averages blocks of samples down to about 8 kHz, enough for pitch and energy, and returns the new rate.
func decimate(s []int16, rate int) ([]float64, float64) {
	f := max(1, rate/8000)
	out := make([]float64, len(s)/f)
	for i := range out {
		var sum float64
		for _, v := range s[i*f : (i+1)*f] {
			sum += float64(v)
		}
		out[i] = sum / float64(f)
	}
	return out, float64(rate) / float64(f)
}

func levelDB(x []float64) float64 {
	if len(x) == 0 {
		return -120
	}
	var e float64
	for _, v := range x {
		e += v * v
	}
	r := math.Sqrt(e / float64(len(x)))
	if r < 1e-3 {
		return -120
	}
	return 20 * math.Log10(r/32768)
}

// pitch estimates F0 of one frame by normalised autocorrelation; 0 means unvoiced. It takes the shortest lag whose
// peak is within 10% of the best, so a period's multiples (octave errors) do not win.
func pitch(x []float64, fr float64) float64 {
	lo, hi := int(fr/maxF0), int(fr/minF0)
	if lo < 2 || hi+2 >= len(x) {
		return 0
	}
	var mean float64
	for _, v := range x {
		mean += v
	}
	mean /= float64(len(x))
	r := make([]float64, hi+2)
	best := 0.0
	for l := lo - 1; l <= hi+1; l++ {
		var xy, xx, yy float64
		for i := 0; i+l < len(x); i++ {
			a, b := x[i]-mean, x[i+l]-mean
			xy, xx, yy = xy+a*b, xx+a*a, yy+b*b
		}
		if xx > 0 && yy > 0 {
			r[l] = xy / math.Sqrt(xx*yy)
		}
		if l >= lo && l <= hi {
			best = max(best, r[l])
		}
	}
	if best < 0.5 {
		return 0
	}
	for l := lo; l <= hi; l++ {
		if r[l] >= 0.9*best && r[l] >= r[l-1] && r[l] >= r[l+1] {
			off := 0.0
			if d := r[l-1] - 2*r[l] + r[l+1]; d != 0 {
				off = 0.5 * (r[l-1] - r[l+1]) / d
			}
			return fr / (float64(l) + off)
		}
	}
	return 0
}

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

func median(x []float64) float64 {
	if len(x) == 0 {
		return 0
	}
	s := slices.Clone(x)
	slices.Sort(s)
	if n := len(s); n%2 == 0 {
		return (s[n/2-1] + s[n/2]) / 2
	}
	return s[len(s)/2]
}

// Analyze measures one stretch of mono PCM16 speech, typically one turn cut from its channel.
func Analyze(s []int16, rate int) Features {
	if rate <= 0 || rate > maxRate || len(s) == 0 {
		return Features{}
	}
	s = s[:min(len(s), rate*maxAnalyseSec)]
	x, fr := decimate(s, rate)
	hop, pf := max(1, int(fr)*hopMs/1000), max(1, int(fr)*pitchFrameMs/1000)
	n := len(x) / hop
	if n == 0 {
		return Features{}
	}
	db, f0 := make([]float64, n), make([]float64, n)
	for i := range n {
		db[i] = levelDB(x[i*hop : (i+1)*hop])
	}
	thr := speechThreshold(db, -45)
	speech := func(i int) bool { return db[i] >= thr }
	var voiced, speechDB []float64
	first, last := -1, -1
	for i := range n {
		if !speech(i) {
			continue
		}
		if first < 0 {
			first = i
		}
		last = i
		speechDB = append(speechDB, db[i])
		if i*hop+pf <= len(x) {
			if f0[i] = pitch(x[i*hop:i*hop+pf], fr); f0[i] > 0 {
				voiced = append(voiced, f0[i])
			}
		}
	}
	ft := Features{DurationMs: int64(len(s)) * 1000 / int64(rate)}
	if first < 0 {
		return ft
	}
	ft.PitchHz = median(voiced)
	_, ft.PitchStdHz = meanStd(voiced)
	ft.EnergyDB, _ = meanStd(speechDB)
	ft.VoicedRatio = float64(len(voiced)) / float64(len(speechDB))

	// pauses: silent runs between the first and last speech frame
	for i := first; i <= last; {
		j := i
		for j <= last && !speech(j) {
			j++
		}
		if j-i >= minPauseHops {
			ft.Pauses++
			ft.PauseMs += int64(j-i) * hopMs
		}
		i = j + 1
	}
	span := int64(last-first+1) * hopMs
	ft.SpeechRate = float64(nuclei(db, thr, first, last)) / (float64(span-ft.PauseMs) / 1000)
	ft.FilledPauses = filledPauses(db, f0)
	ft.Hesitation = ft.FilledPauses > 0 || float64(ft.PauseMs) > 0.3*float64(span)
	return ft
}

// nuclei counts syllable nuclei: peaks of the smoothed energy envelope above the speech threshold, at least 80 ms
// apart, with a dip of 2 dB or more since the previous peak.
func nuclei(db []float64, thr float64, first, last int) int {
	env := make([]float64, len(db))
	for i := range db {
		lo, hi := max(0, i-1), min(len(db), i+2)
		env[i], _ = meanStd(db[lo:hi])
	}
	count, lastPeak := 0, -100
	dip := math.Inf(1)
	for i := first + 1; i < last; i++ {
		dip = min(dip, env[i])
		if env[i] >= thr && env[i] >= env[i-1] && env[i] > env[i+1] && i-lastPeak >= 8 && (count == 0 || env[i]-dip >= 2) {
			count++
			lastPeak, dip = i, env[i]
		}
	}
	return count
}

// filledPauses counts voiced runs of 300 ms or more with nearly flat pitch (under 4% variation) and level (under
// 2 dB): a held "uhh" rather than words, whose pitch and loudness move syllable to syllable.
func filledPauses(db, f0 []float64) int {
	count := 0
	for i := 0; i < len(f0); {
		j := i
		for j < len(f0) && f0[j] > 0 {
			j++
		}
		if j-i >= minFillHops {
			m, sd := meanStd(f0[i:j])
			_, dsd := meanStd(db[i:j])
			if sd < 0.04*m && dsd < 2 {
				count++
			}
		}
		i = j + 1
	}
	return count
}
