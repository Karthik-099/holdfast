package audio

// Rate8k is narrowband telephony (G.711), the format of Twilio Media Streams.
const Rate8k = 8000

// MulawEncode encodes PCM16 as G.711 mu-law (ITU-T G.711, bias 0x84, clip 32635), one byte per sample.
func MulawEncode(s []int16) []byte {
	out := make([]byte, len(s))
	for i, x := range s {
		v, sign := int(x), byte(0)
		if v < 0 {
			v, sign = -v, 0x80
		}
		v = min(v, 32635) + 0x84
		exp := 7
		for mask := 0x4000; v&mask == 0 && exp > 0; mask >>= 1 {
			exp--
		}
		out[i] = ^(sign | byte(exp<<4) | byte((v>>(exp+3))&0x0F)) //nolint:gosec // exp <= 7, nibble masked
	}
	return out
}

// MulawDecode decodes G.711 mu-law bytes to PCM16.
func MulawDecode(b []byte) []int16 {
	out := make([]int16, len(b))
	for i, c := range b {
		c = ^c
		v := ((int(c&0x0F) << 3) + 0x84) << (c >> 4 & 7)
		v -= 0x84
		if c&0x80 != 0 {
			v = -v
		}
		out[i] = int16(v) //nolint:gosec // |v| <= 32124 by construction
	}
	return out
}
