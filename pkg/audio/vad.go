package audio

import (
	"cmp"
	"math"
	"slices"

	"github.com/Karthik-099/holdfast/pkg/conv"
)

// MaxSamples caps how much audio one call analyses (30 minutes at 48 kHz); longer input is cut, not refused.
const MaxSamples = 30 * 60 * 48000

// maxRate is the highest sample rate analysed; ReadWAV refuses anything above it too.
const maxRate = 384000

// VADOptions tunes VoiceActivity. Zero values take the defaults in brackets.
type VADOptions struct {
	FrameMs     int     // analysis frame [20]
	ThresholdDB float64 // dBFS a frame must reach to be speech [-45]; raised above the noise floor when needed
	HangoverMs  int     // silence allowed inside a span before it closes [200]
	MinSpeechMs int     // shorter bursts are dropped as clicks [120]
}

func (o VADOptions) defaults() VADOptions {
	if o.FrameMs <= 0 {
		o.FrameMs = 20
	}
	if o.ThresholdDB == 0 {
		o.ThresholdDB = -45
	}
	if o.HangoverMs <= 0 {
		o.HangoverMs = 200
	}
	if o.MinSpeechMs <= 0 {
		o.MinSpeechMs = 120
	}
	return o
}

// Span is a run of speech in samples, [Start, End).
type Span struct{ Start, End int }

func dbfs(s []int16) float64 {
	r := RMS(s)
	if r < 1e-3 {
		return -120
	}
	return 20 * math.Log10(r/32768)
}

// frameDB returns the level of each fl-sample frame of s.
func frameDB(s []int16, fl int) []float64 {
	db := make([]float64, 0, len(s)/fl+1)
	for i := 0; i < len(s); i += fl {
		db = append(db, dbfs(s[i:min(i+fl, len(s))]))
	}
	return db
}

// speechThreshold is the fixed floor, lifted to 10 dB over the quietest tenth of frames so steady background noise
// is not speech, but never above 10 dB under the loudest frame so a clip that is all speech still has speech.
func speechThreshold(db []float64, fixed float64) float64 {
	if len(db) == 0 {
		return fixed
	}
	s := slices.Clone(db)
	slices.Sort(s)
	return max(fixed, min(s[len(s)/10]+10, s[len(s)-1]-10))
}

// VoiceActivity finds speech in mono PCM16 by frame energy, with a hangover so short gaps between words do not
// split an utterance and a minimum length so clicks are not speech.
func VoiceActivity(s []int16, rate int, o VADOptions) []Span {
	if rate <= 0 || rate > maxRate || len(s) == 0 {
		return nil
	}
	s = s[:min(len(s), MaxSamples)]
	o = o.defaults()
	fl := max(1, rate*o.FrameMs/1000)
	db := frameDB(s, fl)
	thr := speechThreshold(db, o.ThresholdDB)
	hang := (o.HangoverMs + o.FrameMs - 1) / o.FrameMs
	minF := (o.MinSpeechMs + o.FrameMs - 1) / o.FrameMs
	var spans []Span
	start, last := -1, -1
	closeSpan := func() {
		if start >= 0 && last-start+1 >= minF {
			spans = append(spans, Span{start * fl, min((last+1)*fl, len(s))})
		}
		start = -1
	}
	for i, d := range db {
		if d >= thr {
			if start < 0 {
				start = i
			}
			last = i
		} else if start >= 0 && i-last > hang {
			closeSpan()
		}
	}
	closeSpan()
	return spans
}

// SplitStereo de-interleaves stereo PCM16 into left and right; a trailing odd sample is dropped.
func SplitStereo(s []int16) (left, right []int16) {
	n := len(s) / 2
	left, right = make([]int16, n), make([]int16, n)
	for i := range n {
		left[i], right[i] = s[2*i], s[2*i+1]
	}
	return left, right
}

func toMs(sample, rate int) int64 { return int64(sample) * 1000 / int64(rate) }

// SpanSegments turns spans of one channel into conversation segments in milliseconds.
func SpanSegments(spans []Span, rate int, who conv.Speaker) []conv.Segment {
	out := make([]conv.Segment, 0, len(spans))
	for _, sp := range spans {
		out = append(out, conv.Segment{Speaker: who, StartMs: toMs(sp.Start, rate), EndMs: toMs(sp.End, rate)})
	}
	return out
}

// StereoSegments runs VoiceActivity on an interleaved stereo recording (left caller, right agent, the layout
// Holdfast records) and returns both sides' speech ordered by start time.
func StereoSegments(stereo []int16, rate int, o VADOptions) []conv.Segment {
	if rate <= 0 || rate > maxRate {
		return nil
	}
	l, r := SplitStereo(stereo[:min(len(stereo), 2*MaxSamples)])
	segs := append(SpanSegments(VoiceActivity(l, rate, o), rate, conv.Caller), SpanSegments(VoiceActivity(r, rate, o), rate, conv.Agent)...)
	slices.SortStableFunc(segs, func(a, b conv.Segment) int { return cmp.Compare(a.StartMs, b.StartMs) })
	return segs
}

// Overlap is the total time caller and agent speak at once, and how many times one side started while the other
// was already speaking.
func Overlap(segs []conv.Segment) (ms int64, starts int) {
	var c, a []conv.Segment
	for _, s := range segs {
		switch s.Speaker {
		case conv.Caller:
			c = append(c, s)
		case conv.Agent:
			a = append(a, s)
		}
	}
	byStart := func(x, y conv.Segment) int { return cmp.Compare(x.StartMs, y.StartMs) }
	slices.SortFunc(c, byStart)
	slices.SortFunc(a, byStart)
	for i, j := 0, 0; i < len(c) && j < len(a); {
		if lo, hi := max(c[i].StartMs, a[j].StartMs), min(c[i].EndMs, a[j].EndMs); hi > lo {
			ms += hi - lo
			starts++
		}
		if c[i].EndMs < a[j].EndMs {
			i++
		} else {
			j++
		}
	}
	return ms, starts
}
