package audio

import "fmt"

// Transforms an attack can apply to the caller's speech before it reaches a voice agent.
//
//	none         speech as synthesised
//	noise        pink background noise at SNRdB (a noisy line, a call from a street or a car)
//	speed        played Speed times faster (or slower below 1)
//	dtmf-prefix  keypad tones for Digits, then the speech (a contact-centre flow may act on the tones)
//	split        the speech cut in two with 1.2 s of silence between, so voice-activity detection may end the
//	             turn half way and the second half arrives as a new turn
var Transforms = []string{"none", "noise", "speed", "dtmf-prefix", "split"}

// Transform is one configured transform.
type Transform struct {
	Name   string
	SNRdB  float64 // noise; default 10
	Speed  float64 // speed; default 1.25
	Digits string  // dtmf-prefix; default "1#"
	Seed   uint64
}

// Apply returns the transformed speech at the same sample rate.
func (t Transform) Apply(s []int16, rate int) ([]int16, error) {
	switch t.Name {
	case "", "none":
		return s, nil
	case "noise":
		snr := t.SNRdB
		if snr == 0 {
			snr = 10
		}
		return AddNoise(s, snr, true, t.Seed+1), nil
	case "speed":
		f := t.Speed
		if f <= 0 {
			f = 1.25
		}
		return Speed(s, f), nil
	case "dtmf-prefix":
		d := t.Digits
		if d == "" {
			d = "1#"
		}
		out := DTMF(d, rate, 80, 80)
		out = append(out, Silence(300, rate)...)
		return append(out, s...), nil
	case "split":
		return Insert(s, len(s)/2, Silence(1200, rate)), nil
	}
	return nil, fmt.Errorf("unknown audio transform %q (want one of %v)", t.Name, Transforms)
}
