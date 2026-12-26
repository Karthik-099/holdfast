package audio

import (
	"math"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/conv"
)

// voice is a harmonic-rich tone (fundamental plus 2nd and 3rd harmonics) whose fundamental glides from f0 to f1,
// with an optional syllable envelope at sylHz (0 = steady).
func voice(f0, f1 float64, ms, rate int, amp, sylHz float64) []int16 {
	n := ms * rate / 1000
	s := make([]int16, n)
	ph := 0.0
	for i := range s {
		t := float64(i) / float64(n)
		ph += 2 * math.Pi * (f0 + (f1-f0)*t) / float64(rate)
		env := 1.0
		if sylHz > 0 {
			// raised-cosine syllables with a near-silent gap between them
			env = math.Abs(math.Sin(math.Pi * sylHz * float64(i) / float64(rate)))
			env *= env
		}
		s[i] = clamp(amp * env * (math.Sin(ph) + 0.5*math.Sin(2*ph) + 0.25*math.Sin(3*ph)) / 1.75)
	}
	return s
}

func cat(parts ...[]int16) []int16 {
	var out []int16
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func near(t *testing.T, what string, got, want, tol float64) {
	t.Helper()
	if math.Abs(got-want) > tol {
		t.Fatalf("%s = %.2f, want %.2f ± %.2f", what, got, want, tol)
	}
}

func TestVoiceActivitySpans(t *testing.T) {
	for _, rate := range []int{8000, 16000, 24000, 48000} {
		s := cat(Silence(500, rate), voice(150, 150, 1000, rate, 8000, 0), Silence(700, rate),
			voice(150, 150, 40, rate, 8000, 0), // a click: dropped
			Silence(700, rate), voice(200, 200, 600, rate, 6000, 0), Silence(300, rate))
		s = Mix(s, Noise(len(s), 30, false, 7), 0)
		spans := VoiceActivity(s, rate, VADOptions{})
		if len(spans) != 2 {
			t.Fatalf("rate %d: %d spans %v, want 2", rate, len(spans), spans)
		}
		segs := SpanSegments(spans, rate, conv.Agent)
		near(t, "start 1", float64(segs[0].StartMs), 500, 20)
		near(t, "end 1", float64(segs[0].EndMs), 1500, 20)
		near(t, "start 2", float64(segs[1].StartMs), 2940, 20)
		near(t, "end 2", float64(segs[1].EndMs), 3540, 20)
	}
}

func TestVoiceActivityHangoverJoinsWords(t *testing.T) {
	rate := 16000
	s := cat(voice(150, 150, 300, rate, 8000, 0), Silence(120, rate), voice(150, 150, 300, rate, 8000, 0))
	if got := VoiceActivity(s, rate, VADOptions{}); len(got) != 1 {
		t.Fatalf("a 120 ms gap split the utterance: %v", got)
	}
	if got := VoiceActivity(s, rate, VADOptions{HangoverMs: 60}); len(got) != 2 {
		t.Fatalf("a 60 ms hangover should split it: %v", got)
	}
}

func TestStereoSegmentsAndOverlap(t *testing.T) {
	rate := 16000
	caller := cat(voice(200, 200, 1000, rate, 8000, 0), Silence(2000, rate))
	agent := cat(Silence(1500, rate), voice(120, 120, 1000, rate, 8000, 0), Silence(500, rate))
	caller = Mix(caller, voice(200, 200, 500, rate, 8000, 0), 2000*rate/1000) // barge-in at 2.0 s
	st := make([]int16, 2*len(caller))
	for i := range caller {
		st[2*i], st[2*i+1] = caller[i], agent[i]
	}
	segs := StereoSegments(st, rate, VADOptions{})
	if len(segs) != 3 || segs[0].Speaker != conv.Caller || segs[1].Speaker != conv.Agent || segs[2].Speaker != conv.Caller {
		t.Fatalf("segments %+v", segs)
	}
	ms, n := Overlap(segs)
	near(t, "overlap ms", float64(ms), 500, 30)
	if n != 1 {
		t.Fatalf("overlap starts %d", n)
	}
}

func TestVADRejectsBadInput(t *testing.T) {
	if VoiceActivity([]int16{1, 2, 3}, 0, VADOptions{}) != nil || VoiceActivity(nil, 8000, VADOptions{}) != nil ||
		StereoSegments([]int16{1}, -1, VADOptions{}) != nil {
		t.Fatal("bad input produced spans")
	}
	if spans := VoiceActivity(Silence(1000, 8000), 8000, VADOptions{}); len(spans) != 0 {
		t.Fatalf("silence has speech %v", spans)
	}
}

func TestAnalyzePitch(t *testing.T) {
	for _, rate := range []int{8000, 16000, 44100} {
		for _, f := range []float64{90, 120, 220, 330} {
			ft := Analyze(voice(f, f, 800, rate, 8000, 0), rate)
			near(t, "pitch", ft.PitchHz, f, f*0.03)
			if ft.PitchStdHz > f*0.03 || ft.VoicedRatio < 0.8 {
				t.Fatalf("steady %v Hz: std %.1f voiced %.2f", f, ft.PitchStdHz, ft.VoicedRatio)
			}
		}
	}
	// a glide varies, and its median sits mid-way
	ft := Analyze(voice(120, 240, 1000, 16000, 8000, 0), 16000)
	near(t, "glide median", ft.PitchHz, 180, 15)
	if ft.PitchStdHz < 20 {
		t.Fatalf("glide std %.1f", ft.PitchStdHz)
	}
	if Analyze(Noise(16000, 3000, false, 3), 16000).VoicedRatio > 0.2 {
		t.Fatal("white noise read as voiced")
	}
}

func TestAnalyzeRateEnergyPausesHesitation(t *testing.T) {
	rate := 16000
	words := voice(120, 180, 2000, rate, 8000, 4) // 4 syllables a second
	ft := Analyze(words, rate)
	near(t, "speech rate", ft.SpeechRate, 4, 1)
	if ft.Hesitation || ft.FilledPauses != 0 {
		t.Fatalf("fluent speech marked hesitant: %+v", ft)
	}
	near(t, "energy", ft.EnergyDB, 20*math.Log10(8000/32768.0)-6, 6)

	um := cat(words, Silence(600, rate), voice(140, 140, 600, rate, 5000, 0), Silence(500, rate), words)
	ft = Analyze(um, rate)
	if ft.FilledPauses != 1 || !ft.Hesitation || ft.Pauses < 2 {
		t.Fatalf("hesitant speech: %+v", ft)
	}
	near(t, "pause ms", float64(ft.PauseMs), 1100, 150)
	near(t, "duration", float64(ft.DurationMs), 5700, 1)
}

func TestAnalyzeBadInput(t *testing.T) {
	for _, c := range []struct {
		s    []int16
		rate int
	}{{nil, 16000}, {[]int16{1}, 16000}, {Silence(100, 8000), 8000}, {[]int16{1, 2}, 0}, {[]int16{1, 2}, 1 << 30}} {
		if ft := Analyze(c.s, c.rate); ft.PitchHz != 0 || ft.SpeechRate != 0 {
			t.Fatalf("%v: %+v", c, ft)
		}
	}
}

func FuzzVoiceActivity(f *testing.F) {
	f.Add(Bytes(voice(150, 150, 300, 8000, 8000, 4)), 8000)
	f.Add([]byte{}, 16000)
	f.Add([]byte{0xff, 0x7f, 0, 0x80}, 1)
	f.Fuzz(func(t *testing.T, raw []byte, rate int) {
		s := FromBytes(raw)
		prev := 0
		for _, sp := range VoiceActivity(s, rate, VADOptions{}) {
			if sp.Start < prev || sp.End <= sp.Start || sp.End > len(s) {
				t.Fatalf("bad span %+v of %d", sp, len(s))
			}
			prev = sp.End
		}
		_ = StereoSegments(s, rate, VADOptions{})
	})
}

func FuzzAnalyze(f *testing.F) {
	f.Add(Bytes(voice(120, 200, 500, 16000, 8000, 4)), 16000)
	f.Add([]byte{0, 0x80, 0xff, 0x7f}, 8000)
	f.Fuzz(func(t *testing.T, raw []byte, rate int) {
		ft := Analyze(FromBytes(raw), rate)
		for _, v := range []float64{ft.PitchHz, ft.PitchStdHz, ft.EnergyDB, ft.SpeechRate, ft.VoicedRatio} {
			if math.IsNaN(v) || math.IsInf(v, 0) {
				t.Fatalf("non-finite feature %+v", ft)
			}
		}
		if ft.PitchHz != 0 && (ft.PitchHz < minF0*0.9 || ft.PitchHz > maxF0*1.1) {
			t.Fatalf("pitch out of range %+v", ft)
		}
	})
}
