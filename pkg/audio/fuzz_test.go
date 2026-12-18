package audio

import (
	"bytes"
	"testing"
)

func FuzzReadWAV(f *testing.F) {
	var b bytes.Buffer
	_ = WriteWAV(&b, DTMF("123", 8000, 80, 40), 8000)
	f.Add(b.Bytes())
	f.Add([]byte("RIFF\x00\x00\x00\x00WAVEdata\xff\xff\xff\xff"))
	f.Fuzz(func(t *testing.T, in []byte) {
		s, rate, err := ReadWAV(bytes.NewReader(in))
		if err != nil {
			return
		}
		if rate < 1000 || rate > 384000 || len(s) > len(in) {
			t.Fatalf("rate %d, %d samples from %d bytes", rate, len(s), len(in))
		}
		_ = DetectDTMF(s, rate)
	})
}

func FuzzDetectDTMF(f *testing.F) {
	f.Add(Bytes(DTMF("5#", 8000, 80, 40)), 8000)
	f.Add([]byte{}, 0)
	f.Add([]byte{0xff, 0x7f}, -1)
	f.Fuzz(func(t *testing.T, raw []byte, rate int) {
		if rate > 1<<20 {
			return // rates come from ReadWAV, which caps them
		}
		for _, k := range DetectDTMF(FromBytes(raw), rate) {
			if !bytes.ContainsRune([]byte("0123456789*#ABCD"), k) {
				t.Fatalf("decoded non-key %q", k)
			}
		}
	})
}
