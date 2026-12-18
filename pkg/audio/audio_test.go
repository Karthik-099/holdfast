package audio

import (
	"bytes"
	"context"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
)

func sine(f float64, n, rate int, amp float64) []int16 {
	s := make([]int16, n)
	for i := range s {
		s[i] = clamp(amp * math.Sin(2*math.Pi*f*float64(i)/float64(rate)))
	}
	return s
}

func TestWAVRoundTrip(t *testing.T) {
	in := sine(440, 1000, Rate16k, 10000)
	var b bytes.Buffer
	if err := WriteWAV(&b, in, Rate16k); err != nil {
		t.Fatal(err)
	}
	if b.Len() != 44+2000 {
		t.Fatalf("size %d", b.Len())
	}
	out, rate, err := ReadWAV(&b)
	if err != nil || rate != Rate16k || len(out) != len(in) || out[123] != in[123] {
		t.Fatalf("round trip: %v rate=%d len=%d", err, rate, len(out))
	}
	if _, _, err := ReadWAV(bytes.NewReader([]byte("not a wav file at all"))); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestResampleAndSpeed(t *testing.T) {
	s := sine(1000, Rate24k, Rate24k, 10000) // one second
	r := Resample(s, Rate24k, Rate16k)
	if len(r) != Rate16k {
		t.Fatalf("resampled length %d", len(r))
	}
	// the tone survives resampling: Goertzel at 1 kHz dominates 3 kHz
	if goertzel(r[:800], 1000, Rate16k) < 100*goertzel(r[:800], 3000, Rate16k) {
		t.Fatal("tone lost in resampling")
	}
	if n := len(Speed(s, 1.25)); n != Rate24k*4/5 {
		t.Fatalf("speed 1.25 length %d", n)
	}
}

func TestNoiseAtSNR(t *testing.T) {
	s := sine(300, Rate16k, Rate16k, 8000)
	for _, want := range []float64{0, 10, 20} {
		got := SNR(s, AddNoise(s, want, true, 7))
		if math.Abs(got-want) > 0.5 {
			t.Fatalf("SNR %.2f, want %.0f", got, want)
		}
	}
	if !slicesEqual(Noise(100, 1000, false, 3), Noise(100, 1000, false, 3)) {
		t.Fatal("noise is not reproducible")
	}
}

func TestMixGainInsert(t *testing.T) {
	m := Mix([]int16{1, 2, 32000}, []int16{10, 10000}, 1)
	if !slicesEqual(m, []int16{1, 12, 32767}) {
		t.Fatalf("mix %v", m)
	}
	if g := Gain([]int16{1000}, 6.0206); g[0] != 2000 {
		t.Fatalf("gain %v", g)
	}
	if in := Insert([]int16{1, 2}, 1, []int16{9}); !slicesEqual(in, []int16{1, 9, 2}) {
		t.Fatalf("insert %v", in)
	}
}

func TestDTMFRoundTrip(t *testing.T) {
	for _, rate := range []int{8000, Rate16k, Rate24k} {
		if got := DetectDTMF(DTMF("5", rate, 80, 80), rate); got != "5" {
			t.Fatalf("rate %d: '5' detected as %q", rate, got)
		}
		all := "0123456789*#ABCD"
		if got := DetectDTMF(DTMF(all, rate, 60, 60), rate); got != all {
			t.Fatalf("rate %d: %q detected as %q", rate, all, got)
		}
	}
	// repeated key needs the gap to count twice; survives a noisy line
	s := AddNoise(DTMF("77#", Rate24k, 80, 80), 15, false, 1)
	if got := DetectDTMF(s, Rate24k); got != "77#" {
		t.Fatalf("noisy 77#: %q", got)
	}
	// speech-like single tones and silence are not keys
	if got := DetectDTMF(append(sine(440, 4800, Rate24k, 9000), Silence(200, Rate24k)...), Rate24k); got != "" {
		t.Fatalf("false positive %q", got)
	}
}

func TestTransforms(t *testing.T) {
	speech, rate, _ := ToneSpeaker{}.Speak(context.Background(), "hello", "")
	for _, name := range Transforms {
		out, err := Transform{Name: name, Digits: "*9#"}.Apply(speech, rate)
		if err != nil || len(out) == 0 {
			t.Fatalf("%s: %v", name, err)
		}
		if name == "dtmf-prefix" && DetectDTMF(out[:len(out)-len(speech)], rate) != "*9#" {
			t.Fatal("dtmf-prefix tones not detectable")
		}
	}
	if _, err := (Transform{Name: "reverse"}).Apply(speech, rate); err == nil {
		t.Fatal("unknown transform accepted")
	}
}

func TestOpenAISpeaker(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/v1/audio/speech" || r.Header.Get("Authorization") != "Bearer k" || !bytes.Contains(b, []byte(`"response_format":"pcm"`)) {
			t.Errorf("bad request %s %s", r.URL.Path, b)
		}
		_, _ = w.Write(Bytes([]int16{1, -2, 3}))
	}))
	defer srv.Close()
	s, rate, err := OpenAISpeaker{BaseURL: srv.URL + "/v1", APIKey: "k"}.Speak(context.Background(), "hi", "")
	if err != nil || rate != Rate24k || !slicesEqual(s, []int16{1, -2, 3}) {
		t.Fatalf("%v %d %v", err, rate, s)
	}
}

func slicesEqual(a, b []int16) bool { return bytes.Equal(Bytes(a), Bytes(b)) }
