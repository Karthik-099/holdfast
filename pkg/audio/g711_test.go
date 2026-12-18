package audio

import "testing"

func TestMulaw(t *testing.T) {
	// G.711 reference points: 0 -> 0xFF, full-scale negative code 0x00 -> -32124, 0x80 -> +32124
	if b := MulawEncode([]int16{0}); b[0] != 0xFF {
		t.Fatalf("encode(0) = %#x", b[0])
	}
	if d := MulawDecode([]byte{0x00, 0x80, 0xFF, 0x7F}); d[0] != -32124 || d[1] != 32124 || d[2] != 0 || d[3] != 0 {
		t.Fatalf("decode = %v", d)
	}
	// every code decodes and re-encodes to itself (0x7F and 0xFF are both zero)
	for c := range 256 {
		if c == 0x7F {
			continue
		}
		if got := MulawEncode(MulawDecode([]byte{byte(c)}))[0]; got != byte(c) {
			t.Fatalf("code %#x -> %#x", c, got)
		}
	}
	// round trip of speech-level audio stays within mu-law's quantisation (about 38 dB SNR)
	s := sine(440, 8000, Rate8k, 12000)
	if snr := SNR(s, MulawDecode(MulawEncode(s))); snr < 30 {
		t.Fatalf("round-trip SNR %.1f dB", snr)
	}
	if d := MulawDecode(MulawEncode([]int16{32767, -32768})); d[0] != 32124 || d[1] != -32124 {
		t.Fatalf("clip %v", d)
	}
}
