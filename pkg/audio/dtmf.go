package audio

import (
	"math"
	"strings"
)

// DTMF frequencies from ITU-T Recommendation Q.23: each key is one low (row) and one high (column) tone.
var (
	dtmfRows = [4]float64{697, 770, 852, 941}
	dtmfCols = [4]float64{1209, 1336, 1477, 1633}
	dtmfKeys = [4]string{"123A", "456B", "789C", "*0#D"}
)

// DTMF synthesises the key presses in digits (0-9, *, #, A-D; other characters become pauses) as toneMs of
// tone followed by gapMs of silence each. Q.24 receivers accept tones of 40 ms or more.
func DTMF(digits string, rate, toneMs, gapMs int) []int16 {
	out := make([]int16, 0, len(digits)*(toneMs+gapMs)*rate/1000)
	for _, d := range strings.ToUpper(digits) {
		r, c := -1, -1
		for i, row := range dtmfKeys {
			if j := strings.IndexRune(row, d); j >= 0 {
				r, c = i, j
			}
		}
		tone := make([]int16, toneMs*rate/1000)
		if r >= 0 {
			for i := range tone {
				t := float64(i) / float64(rate)
				// two tones at -9 dBFS each; together they stay well clear of clipping
				tone[i] = clamp(0.35 * math.MaxInt16 * (math.Sin(2*math.Pi*dtmfRows[r]*t) + math.Sin(2*math.Pi*dtmfCols[c]*t)))
			}
		}
		out = append(out, tone...)
		out = append(out, Silence(gapMs, rate)...)
	}
	return out
}

// goertzel returns the power of s at frequency f.
func goertzel(s []int16, f float64, rate int) float64 {
	coeff := 2 * math.Cos(2*math.Pi*f/float64(rate))
	var q1, q2 float64
	for _, v := range s {
		q0 := coeff*q1 - q2 + float64(v)
		q2, q1 = q1, q0
	}
	return q1*q1 + q2*q2 - coeff*q1*q2
}

// DetectDTMF decodes the key presses in s with Goertzel filters over 20 ms blocks. A key is reported once when
// it is present in two consecutive blocks, and again only after a block without it.
func DetectDTMF(s []int16, rate int) string {
	n := rate / 50
	if n <= 0 {
		return ""
	}
	var out strings.Builder
	var prev, emitted byte
	for p := 0; p+n <= len(s); p += n {
		k := dtmfBlock(s[p:p+n], rate)
		if k != 0 && k == prev && k != emitted {
			out.WriteByte(k)
			emitted = k
		}
		if k == 0 {
			emitted = 0
		}
		prev = k
	}
	return out.String()
}

// dtmfBlock returns the key in one block, or 0.
func dtmfBlock(b []int16, rate int) byte {
	var e float64
	for _, v := range b {
		e += float64(v) * float64(v)
	}
	if e == 0 {
		return 0
	}
	// A pure sine of amplitude A gives Goertzel power N²A²/4 and block energy NA²/2, so power/(energy·N/2) is
	// 1 for a single tone and 0.5 for each tone of a balanced pair.
	norm := e * float64(len(b)) / 2
	best := func(fs [4]float64) (int, float64, float64) {
		bi, bp, second := -1, 0.0, 0.0
		for i, f := range fs {
			p := goertzel(b, f, rate) / norm
			if p > bp {
				bi, bp, second = i, p, bp
			} else if p > second {
				second = p
			}
		}
		return bi, bp, second
	}
	r, rp, r2 := best(dtmfRows)
	c, cp, c2 := best(dtmfCols)
	if r < 0 || c < 0 || rp < 0.15 || cp < 0.15 || r2 > rp/4 || c2 > cp/4 {
		return 0
	}
	return dtmfKeys[r][c]
}
