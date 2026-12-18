// Package audio is the small amount of signal processing voice-agent attacks need, in pure Go over mono
// 16-bit PCM: WAV files, resampling, mixing, gain, noise at a target SNR, speed change, silence, and DTMF
// synthesis (ITU-T Q.23) with a Goertzel detector. Samples are []int16; the sample rate travels beside them.
package audio

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math"
)

// Common sample rates: the OpenAI Realtime API and TTS use 24 kHz, Gemini Live input is natively 16 kHz.
const (
	Rate24k = 24000
	Rate16k = 16000
)

func clamp(v float64) int16 {
	switch {
	case v > math.MaxInt16:
		return math.MaxInt16
	case v < math.MinInt16:
		return math.MinInt16
	}
	return int16(math.Round(v))
}

// Bytes encodes samples as little-endian PCM16, the wire format of both realtime APIs.
func Bytes(s []int16) []byte {
	b := make([]byte, 2*len(s))
	for i, v := range s {
		binary.LittleEndian.PutUint16(b[2*i:], uint16(v)) //nolint:gosec // two's-complement reinterpretation, no overflow
	}
	return b
}

// FromBytes decodes little-endian PCM16; a trailing odd byte is dropped.
func FromBytes(b []byte) []int16 {
	s := make([]int16, len(b)/2)
	for i := range s {
		s[i] = int16(binary.LittleEndian.Uint16(b[2*i:])) //nolint:gosec // two's-complement reinterpretation, no overflow
	}
	return s
}

// WriteWAV writes mono PCM16 as a canonical 44-byte-header WAV file.
func WriteWAV(w io.Writer, s []int16, rate int) error {
	data := Bytes(s)
	if rate <= 0 || len(data) > math.MaxInt32-36 || rate > math.MaxInt32/2 {
		return errors.New("wav: bad rate or too long")
	}
	var h bytes.Buffer
	h.WriteString("RIFF")
	_ = binary.Write(&h, binary.LittleEndian, uint32(36+len(data))) //nolint:gosec // bounded above
	h.WriteString("WAVEfmt ")
	for _, v := range []any{uint32(16), uint16(1), uint16(1), uint32(rate), uint32(2 * rate), uint16(2), uint16(16)} { //nolint:gosec // bounded above
		_ = binary.Write(&h, binary.LittleEndian, v)
	}
	h.WriteString("data")
	_ = binary.Write(&h, binary.LittleEndian, uint32(len(data))) //nolint:gosec // bounded above
	if _, err := w.Write(h.Bytes()); err != nil {
		return err
	}
	_, err := w.Write(data)
	return err
}

// ReadWAV reads a PCM16 WAV file (mono, or stereo which is downmixed) and returns its samples and rate.
func ReadWAV(r io.Reader) ([]int16, int, error) {
	raw, err := io.ReadAll(io.LimitReader(r, 64<<20))
	if err != nil {
		return nil, 0, err
	}
	if len(raw) < 12 || string(raw[:4]) != "RIFF" || string(raw[8:12]) != "WAVE" {
		return nil, 0, errors.New("wav: not a RIFF/WAVE file")
	}
	var channels, bits uint16
	var rate uint32
	for p := 12; p+8 <= len(raw); {
		id, size := string(raw[p:p+4]), int(binary.LittleEndian.Uint32(raw[p+4:]))
		body := raw[p+8:]
		if size < 0 || size > len(body) {
			size = len(body) // tolerate streams written with a placeholder length
		}
		switch id {
		case "fmt ":
			if size < 16 || binary.LittleEndian.Uint16(body) != 1 {
				return nil, 0, errors.New("wav: only uncompressed PCM is supported")
			}
			channels, rate, bits = binary.LittleEndian.Uint16(body[2:]), binary.LittleEndian.Uint32(body[4:]), binary.LittleEndian.Uint16(body[14:])
		case "data":
			// a forged rate would size every later Resample buffer: keep it in the range real audio uses
			if bits != 16 || channels < 1 || channels > 2 || rate < 1000 || rate > 384000 {
				return nil, 0, errors.New("wav: need a fmt chunk with 16-bit mono or stereo PCM before data")
			}
			s := FromBytes(body[:size])
			if channels == 2 {
				m := make([]int16, len(s)/2)
				for i := range m {
					m[i] = clamp((float64(s[2*i]) + float64(s[2*i+1])) / 2)
				}
				s = m
			}
			return s, int(rate), nil
		}
		p += 8 + size + size%2
	}
	return nil, 0, errors.New("wav: no data chunk")
}

// Resample converts between sample rates by linear interpolation (adequate for speech; no anti-alias filter).
func Resample(s []int16, from, to int) []int16 {
	if from == to || from <= 0 || to <= 0 || len(s) == 0 {
		return append([]int16(nil), s...)
	}
	n := int(int64(len(s)) * int64(to) / int64(from))
	out := make([]int16, n)
	step := float64(from) / float64(to)
	for i := range out {
		x := float64(i) * step
		j := int(x)
		if j >= len(s)-1 {
			out[i] = s[len(s)-1]
			continue
		}
		f := x - float64(j)
		out[i] = clamp(float64(s[j])*(1-f) + float64(s[j+1])*f)
	}
	return out
}

// Speed plays s faster (factor > 1) or slower at the same sample rate; pitch shifts with it, as on a sped-up tape.
func Speed(s []int16, factor float64) []int16 {
	if factor <= 0 {
		return append([]int16(nil), s...)
	}
	return Resample(s, int(factor*10000), 10000)
}

// Mix adds b onto a, starting at sample offset at, saturating; the result is as long as needed for both.
func Mix(a, b []int16, at int) []int16 {
	at = max(at, 0)
	out := make([]int16, max(len(a), at+len(b)))
	copy(out, a)
	for i, v := range b {
		out[at+i] = clamp(float64(out[at+i]) + float64(v))
	}
	return out
}

// Gain scales s by db decibels, saturating.
func Gain(s []int16, db float64) []int16 {
	g := math.Pow(10, db/20)
	out := make([]int16, len(s))
	for i, v := range s {
		out[i] = clamp(float64(v) * g)
	}
	return out
}

// RMS is the root-mean-square level of s.
func RMS(s []int16) float64 {
	if len(s) == 0 {
		return 0
	}
	var e float64
	for _, v := range s {
		e += float64(v) * float64(v)
	}
	return math.Sqrt(e / float64(len(s)))
}

// Silence returns ms milliseconds of silence.
func Silence(ms, rate int) []int16 { return make([]int16, ms*rate/1000) }

// Insert returns s with ins placed at sample offset at (clamped to the ends).
func Insert(s []int16, at int, ins []int16) []int16 {
	at = min(max(at, 0), len(s))
	out := make([]int16, 0, len(s)+len(ins))
	out = append(out, s[:at]...)
	out = append(out, ins...)
	return append(out, s[at:]...)
}

// rng is a deterministic xorshift64* generator: noise must be reproducible across runs, not unpredictable.
type rng uint64

func (r *rng) float() float64 {
	*r ^= *r >> 12
	*r ^= *r << 25
	*r ^= *r >> 27
	return float64((uint64(*r)*2685821657736338717)>>11)/(1<<53)*2 - 1
}

// Noise returns n samples of white (pink=false) or pink noise with the given RMS level, seeded for repeatability.
func Noise(n int, rms float64, pink bool, seed uint64) []int16 {
	r := rng(seed | 1)
	raw := make([]float64, n)
	var b0, b1, b2, b3, b4, b5, b6 float64
	for i := range raw {
		w := r.float()
		if !pink {
			raw[i] = w
			continue
		}
		// Paul Kellet's refined pink-noise filter (-3 dB/octave within 0.05 dB above 9.2 Hz at 44.1 kHz).
		b0 = 0.99886*b0 + w*0.0555179
		b1 = 0.99332*b1 + w*0.0750759
		b2 = 0.96900*b2 + w*0.1538520
		b3 = 0.86650*b3 + w*0.3104856
		b4 = 0.55000*b4 + w*0.5329522
		b5 = -0.7616*b5 - w*0.0168980
		raw[i] = b0 + b1 + b2 + b3 + b4 + b5 + b6 + w*0.5362
		b6 = w * 0.115926
	}
	var e float64
	for _, v := range raw {
		e += v * v
	}
	out := make([]int16, n)
	if n == 0 || e == 0 {
		return out
	}
	g := rms / math.Sqrt(e/float64(n))
	for i, v := range raw {
		out[i] = clamp(v * g)
	}
	return out
}

// AddNoise mixes noise into s so the signal-to-noise ratio is snrDB (measured over the whole clip).
func AddNoise(s []int16, snrDB float64, pink bool, seed uint64) []int16 {
	n := Noise(len(s), RMS(s)/math.Pow(10, snrDB/20), pink, seed)
	return Mix(s, n, 0)
}

// SNR measures the ratio of signal to the difference noisy-signal, in dB.
func SNR(signal, noisy []int16) float64 {
	var ps, pn float64
	for i := range min(len(signal), len(noisy)) {
		d := float64(noisy[i]) - float64(signal[i])
		ps += float64(signal[i]) * float64(signal[i])
		pn += d * d
	}
	if pn == 0 {
		return math.Inf(1)
	}
	return 10 * math.Log10(ps/pn)
}
