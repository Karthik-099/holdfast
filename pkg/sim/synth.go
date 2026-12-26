package sim

import (
	"context"
	"hash/fnv"
	"math"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/audio"
)

// speechLike renders text as a deterministic voiced signal with the timing of speech: one harmonic burst per
// word at the given pace and pitch, short gaps between words and longer ones after punctuation. No recogniser can
// read it; it exists so turn-taking, barge-in, noise and loss are exercised offline without a TTS service.
func speechLike(text string, wps, pitch float64) []int16 {
	words := strings.Fields(text)
	if len(words) == 0 {
		return nil
	}
	gap := int(0.22 / wps * SampleRate)
	out := make([]int16, 0, int(float64(len(words))/wps*SampleRate))
	for i, w := range words {
		d := 0.78 / wps * (0.6 + 0.08*float64(len(w)))
		d = min(max(d, 0.12), 0.9)
		n := int(d * SampleRate)
		f := pitch * (1 + 0.06*math.Sin(float64(i)*1.7)) // gentle intonation
		ramp := SampleRate * 15 / 1000
		for j := range n {
			t := float64(j) / SampleRate
			env := min(1, float64(j)/float64(ramp), float64(n-j)/float64(ramp))
			v := math.Sin(2*math.Pi*f*t) + 0.5*math.Sin(4*math.Pi*f*t) + 0.25*math.Sin(6*math.Pi*f*t)
			out = append(out, int16(5200*env*v))
		}
		g := gap
		if strings.ContainsAny(w[len(w)-1:], ".,?!") {
			g *= 3
		}
		if i < len(words)-1 {
			out = append(out, make([]int16, g)...)
		}
	}
	return out
}

// pitchFor gives each voice name a stable pitch in a typical adult speaking range.
func pitchFor(voice string) float64 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(voice))
	return 105 + float64(h.Sum32()%120)
}

// speak returns 16 kHz caller audio for text from tts, or the offline speech-like signal when tts is nil.
func speak(ctx context.Context, tts audio.Speaker, text string, p *Persona, speed float64) ([]int16, error) {
	if speed == 0 {
		speed = 1
	}
	if tts == nil {
		return speechLike(text, p.Pace*speed, pitchFor(p.Voice+p.ID)), nil
	}
	pcm, rate, err := tts.Speak(ctx, text, p.Voice)
	if err != nil {
		return nil, err
	}
	pcm = audio.Resample(pcm, rate, SampleRate)
	if speed != 1 {
		pcm = audio.Speed(pcm, speed)
	}
	return pcm, nil
}
