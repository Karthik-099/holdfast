package sim

import (
	"math"
	"math/rand/v2"

	"github.com/Karthik-099/holdfast/pkg/audio"
)

// speechRMS is the nominal caller speech level noise SNRs are measured against (about -19 dBFS, the level of the
// offline speech-like signal). Noise runs under silence too, so the level cannot come from each frame.
const speechRMS = 3700

// jitterBufferMs is how late a frame may arrive before the receiver conceals it as lost.
const jitterBufferMs = 60

// noiseKinds: shortcut: coloured synthetic noise, not recorded ambiences; upgrade to a licensed noise library when
// noise robustness numbers need to match field recordings. lowpass is a one-pole coefficient (car rumble is darkest).
var noiseKinds = map[string]struct {
	pink    bool
	lowpass float64
}{
	"cafe":   {pink: true},
	"street": {pink: true, lowpass: 0.3},
	"car":    {pink: true, lowpass: 0.92},
	"office": {pink: false, lowpass: 0.6},
}

// channel degrades caller frames on their way to the agent: acoustics (gain, speakerphone, noise), then the codec,
// then the network (Gilbert-Elliott burst loss, jitter). It is stateful and seeded, so a run is reproducible.
type channel struct {
	c      Condition
	rng    *rand.Rand
	seed   uint64
	n      uint64
	bad    bool    // Gilbert-Elliott state
	p, r   float64 // good->bad, bad->good per frame
	prev   []int16 // speakerphone echo
	lp     float64 // noise low-pass state
	lost   int
	frames int
}

func newChannel(c *Condition, seed int64) *channel {
	ch := &channel{rng: rand.New(rand.NewPCG(uint64(seed), 0xc4a77e1)), seed: uint64(seed)} //nolint:gosec // G404: reproducible impairments
	if c != nil {
		ch.c = *c
	}
	if l := ch.c.PacketLoss; l != nil {
		// mean burst = 1/r; stationary loss p/(p+r) = rate
		ch.r = 1 / l.Burst
		ch.p = l.Rate * ch.r / (1 - l.Rate)
	}
	return ch
}

func (ch *channel) noise(n *Noise) []int16 {
	k := noiseKinds[n.Kind]
	ch.n++
	rms := speechRMS / math.Pow(10, n.SNR/20)
	raw := audio.Noise(FrameLen, rms, k.pink, ch.seed^ch.n*0x9e3779b97f4a7c15)
	if k.lowpass > 0 {
		f := make([]float64, len(raw))
		var e float64
		for i, v := range raw {
			ch.lp = k.lowpass*ch.lp + (1-k.lowpass)*float64(v)
			f[i] = ch.lp
			e += ch.lp * ch.lp
		}
		g := 0.0
		if e > 0 {
			g = rms / math.Sqrt(e/float64(len(f))) // back to the level the SNR asks for
		}
		for i, v := range f {
			raw[i] = int16(max(-32768, min(32767, v*g)))
		}
	}
	return raw
}

// apply returns the frame the agent receives. extra is per-step noise layered on the condition's own.
func (ch *channel) apply(pcm []int16, extra *Noise) []int16 {
	out := append([]int16(nil), pcm...)
	c := ch.c
	if c.GainDB != 0 {
		out = audio.Gain(out, c.GainDB)
	}
	if c.Speakerphone {
		room := audio.Gain(out, -4)
		if ch.prev != nil {
			room = audio.Mix(room, audio.Gain(ch.prev, -9), 0) // one-frame room echo
		}
		ch.prev, out = out, room
	}
	for _, n := range []*Noise{c.Noise, extra} {
		if n != nil {
			out = audio.Mix(out, ch.noise(n), 0)
		}
	}
	if c.Codec == "g711" {
		out = audio.Resample(audio.MulawDecode(audio.MulawEncode(audio.Resample(out, SampleRate, 8000))), 8000, SampleRate)
		out = append(out, make([]int16, max(0, FrameLen-len(out)))...)[:FrameLen]
	}
	ch.frames++
	lost := false
	if c.PacketLoss != nil {
		if ch.bad {
			ch.bad = ch.rng.Float64() >= ch.r
		} else {
			ch.bad = ch.rng.Float64() < ch.p
		}
		lost = ch.bad
	}
	if c.JitterMs > 0 && ch.rng.IntN(c.JitterMs+1) > jitterBufferMs {
		lost = true // shortcut: late frames are concealed as silence; no reordering or time-stretching
	}
	if lost {
		ch.lost++
		clear(out)
	}
	return out
}
