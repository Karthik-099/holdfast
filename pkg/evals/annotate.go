package evals

import (
	"errors"
	"slices"

	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/conv"
)

// Annotate fills per-turn audio features and tags from the conversation's stereo recording (interleaved PCM16,
// left caller, right agent, at c.SampleRate). It fills c.Segments from voice activity when they are missing, so
// timing metrics use the audio rather than transcript timestamps.
func Annotate(c *conv.Conversation, stereo []int16) error {
	rate := c.SampleRate
	if rate < 1000 || rate > 384000 {
		return errors.New("annotate: conversation has no usable sample_rate")
	}
	left, right := audio.SplitStereo(stereo[:min(len(stereo), 2*audio.MaxSamples)])
	if len(c.Segments) == 0 {
		c.Segments = audio.StereoSegments(stereo, rate, audio.VADOptions{})
	}
	durMs := int64(len(left)) * 1000 / int64(rate)
	idx := func(ms int64) int { return int(min(max(ms, 0), durMs) * int64(rate) / 1000) }
	for i := range c.Turns {
		t := &c.Turns[i]
		ch := map[conv.Speaker][]int16{conv.Caller: left, conv.Agent: right}[t.Speaker]
		a, b := idx(t.StartMs), idx(t.EndMs)
		if ch == nil || b <= a {
			continue
		}
		f := audio.Analyze(ch[a:b], rate)
		if t.Features == nil {
			t.Features = map[string]float64{}
		}
		for k, v := range map[string]float64{"pitch_hz": f.PitchHz, "pitch_std_hz": f.PitchStdHz, "energy_db": f.EnergyDB,
			"speech_rate_sps": f.SpeechRate, "pause_count": float64(f.Pauses), "pause_ms": float64(f.PauseMs),
			"filled_pauses": float64(f.FilledPauses), "voiced_ratio": f.VoicedRatio, "arousal": Arousal(f)} {
			t.Features[k] = v
		}
		if f.Hesitation {
			t.Tags = addTag(t.Tags, "hesitation")
		}
		if f.PitchHz > 0 {
			t.Tags = addTag(t.Tags, "emotion:"+EmotionLabel(Arousal(f)))
		}
		if slices.ContainsFunc(c.Segments, func(s conv.Segment) bool {
			return s.Speaker != t.Speaker && s.Speaker != conv.System && s.StartMs < t.EndMs && s.EndMs > t.StartMs
		}) {
			t.Tags = addTag(t.Tags, "overlap")
		}
	}
	return nil
}

func addTag(tags []string, tag string) []string {
	if slices.Contains(tags, tag) {
		return tags
	}
	return append(tags, tag)
}
