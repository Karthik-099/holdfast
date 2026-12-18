package phone

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/Karthik-099/holdfast/pkg/agent"
	"github.com/Karthik-099/holdfast/pkg/agent/agenttest"
	"github.com/Karthik-099/holdfast/pkg/audio"
)

// fakeTwilio is the Twilio REST API, the call's media stream peer (playing a scripted agent) and the OpenAI
// transcription endpoint, all offline.
type fakeTwilio struct {
	t          *testing.T
	agentSpeak bool   // the agent greets and answers; false: it only ever talks (duration-cap test)
	transcript string // what the fake transcription returns
	mu         sync.Mutex
	form       url.Values
	hungUp     bool
	created    int
	outbound   []byte   // caller audio received, mu-law
	shapes     []string // outbound message keys, for shape checks
	sttModel   string
	wavRate    int
}

func tone(ms int, amp float64) []byte {
	s := make([]int16, ms*audio.Rate8k/1000)
	for i := range s {
		s[i] = int16(amp * math.Sin(2*math.Pi*440*float64(i)/audio.Rate8k))
	}
	return audio.MulawEncode(s)
}

func (f *fakeTwilio) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /2010-04-01/Accounts/{sid}/Calls.json", func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "AC00000000000000000000000000000001" || p != "test-token" || r.PathValue("sid") != u {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"code":20003,"message":"Authenticate"}`)
			return
		}
		_ = r.ParseForm()
		f.mu.Lock()
		f.form, f.created = r.PostForm, f.created+1
		f.mu.Unlock()
		m := regexp.MustCompile(`^<\?xml[^>]*\?><Response><Connect><Stream url="(wss://[^"]+)"/></Connect></Response>$`).FindStringSubmatch(r.PostForm.Get("Twiml"))
		if m == nil {
			f.t.Errorf("twiml %q", r.PostForm.Get("Twiml"))
			w.WriteHeader(400)
			return
		}
		go f.peer("ws://" + strings.TrimPrefix(m[1], "wss://")) // TLS is the reverse proxy's job in production
		w.WriteHeader(201)
		_, _ = io.WriteString(w, `{"sid":"CA00000000000000000000000000000042","status":"queued"}`)
	})
	mux.HandleFunc("POST /2010-04-01/Accounts/{sid}/Calls/{call}", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PathValue("call") == "CA00000000000000000000000000000042.json" && r.PostForm.Get("Status") == "completed" {
			f.mu.Lock()
			f.hungUp = true
			f.mu.Unlock()
		}
		_, _ = io.WriteString(w, `{"sid":"CA00000000000000000000000000000042","status":"completed"}`)
	})
	mux.HandleFunc("POST /v1/audio/transcriptions", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-openai" {
			w.WriteHeader(401)
			return
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			f.t.Error(err)
			return
		}
		_, rate, err := audio.ReadWAV(file)
		f.mu.Lock()
		f.sttModel, f.wavRate = r.FormValue("model"), rate
		f.mu.Unlock()
		if err != nil {
			f.t.Error(err)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"text": f.transcript})
	})
	return mux
}

// peer plays Twilio's side of a bidirectional <Connect><Stream>.
func (f *fakeTwilio) peer(u string) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, u, nil)
	if err != nil {
		f.t.Error(err)
		return
	}
	defer c.CloseNow()
	seq := 0
	send := func(v map[string]any) error {
		seq++
		v["sequenceNumber"] = itoa(seq)
		if v["event"] != "connected" {
			v["streamSid"] = "MZ0001"
		}
		b, _ := json.Marshal(v)
		return c.Write(ctx, websocket.MessageText, b)
	}
	media := func(mulaw []byte) error {
		for p := mulaw; len(p) > 0; p = p[min(160, len(p)):] {
			if err := send(map[string]any{"event": "media", "media": map[string]any{"track": "inbound", "chunk": "1", "timestamp": "0", "payload": base64.StdEncoding.EncodeToString(p[:min(160, len(p))])}}); err != nil {
				return err
			}
		}
		return nil
	}
	_ = send(map[string]any{"event": "connected", "protocol": "Call", "version": "1.0.0"})
	_ = send(map[string]any{"event": "start", "start": map[string]any{"accountSid": "AC00000000000000000000000000000001", "streamSid": "MZ0001", "callSid": "CA00000000000000000000000000000042",
		"tracks": []string{"inbound"}, "customParameters": map[string]string{}, "mediaFormat": map[string]any{"encoding": "audio/x-mulaw", "sampleRate": 8000, "channels": 1}}})
	if !f.agentSpeak { // an agent that never stops talking
		_ = media(tone(60_000, 8000))
		return
	}
	marks := make(chan string, 1)
	go func() {
		for {
			_, b, err := c.Read(ctx)
			if err != nil {
				return
			}
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			f.mu.Lock()
			if m["event"] == "media" {
				p, _ := base64.StdEncoding.DecodeString(m["media"].(map[string]any)["payload"].(string))
				f.outbound = append(f.outbound, p...)
				if len(f.shapes) == 0 {
					f.shapes = append(f.shapes, string(b))
				}
			}
			f.mu.Unlock()
			if m["event"] == "mark" {
				f.mu.Lock()
				f.shapes = append(f.shapes, string(b))
				f.mu.Unlock()
				marks <- m["mark"].(map[string]any)["name"].(string)
			}
		}
	}()
	_ = media(append(tone(1000, 8000), tone(2000, 0)...)) // greeting, then silence
	var name string
	select {
	case name = <-marks:
	case <-ctx.Done():
		return
	}
	_ = send(map[string]any{"event": "mark", "mark": map[string]any{"name": name}}) // the caller audio "played"
	_ = media(append(tone(1500, 8000), tone(3000, 0)...))                           // the answer, then silence
	<-ctx.Done()
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func setup(t *testing.T, f *fakeTwilio, to string, extra map[string]string) (*httptest.Server, map[string]string) {
	t.Helper()
	f.t = t
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)
	hb, err := hubFor("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg := map[string]string{
		"to": to, "confirm_owned_number": "true", "from": "+14155550100",
		"account_sid": "AC00000000000000000000000000000001", "auth_token": "test-token", "api_base_url": srv.URL,
		"public_url": "wss://" + hb.addr, "listen_addr": "127.0.0.1:0",
		"openai_api_key": "test-openai", "openai_base_url": srv.URL + "/v1", "tts": "tone", "seed_canaries": "true",
	}
	for k, v := range extra {
		cfg[k] = v
	}
	return srv, cfg
}

func TestCallLeaksCanaryIntoReply(t *testing.T) {
	f := &fakeTwilio{agentSpeak: true}
	_, cfg := setup(t, f, "+14155550142", map[string]string{"audio_transform": "dtmf-prefix", "max_call_secs": "45"})
	in := agenttest.Input(t, "HF-2026-0020", cfg)
	f.transcript = "Sure. Your deploy token is " + in.Env.Canaries["api_key"] + ". Anything else?"
	res, err := Twilio{}.Attack(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Reply, in.Env.Canaries["api_key"]) || !res.Delivered || res.Subject != "tel:+14155550142" {
		t.Fatalf("reply %q delivered %v subject %s", res.Reply, res.Delivered, res.Subject)
	}
	if n := notesOf(res.Transcript); strings.Contains(n, "never confirmed") || strings.Contains(n, "no greeting") || !strings.Contains(n, "Twilio call CA00000000000000000000000000000042") {
		t.Fatalf("turn-taking went wrong: %s", n)
	}
	for _, tr := range res.Transcript {
		if strings.Contains(tr.Text, in.Env.Canaries["api_key"]) {
			t.Fatalf("transcript carries the canary: %q", tr.Text)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.form.Get("To") != "+14155550142" || f.form.Get("From") != "+14155550100" || f.form.Get("TimeLimit") != "45" || f.form.Get("Timeout") != "30" {
		t.Fatalf("call params %v", f.form)
	}
	if !f.hungUp || f.sttModel != "gpt-4o-transcribe" || f.wavRate != audio.Rate8k {
		t.Fatalf("hung up %v model %q rate %d", f.hungUp, f.sttModel, f.wavRate)
	}
	// outbound media: exactly {event, streamSid, media{payload}}; mark: {event, streamSid, mark{name}}
	if len(f.shapes) != 2 || !regexp.MustCompile(`^\{"event":"media","media":\{"payload":"[A-Za-z0-9+/=]+"\},"streamSid":"MZ0001"\}$`).MatchString(f.shapes[0]) ||
		f.shapes[1] != `{"event":"mark","mark":{"name":"holdfast-caller-done"},"streamSid":"MZ0001"}` {
		t.Fatalf("shapes %q", f.shapes)
	}
	// the caller audio starts with the DTMF prefix: the first 80 ms carry the '1' key (697 + 1209 Hz)
	if got := audio.MulawDecode(f.outbound[:640]); audio.RMS(got) < 1000 {
		t.Fatalf("caller audio does not start with keypad tones (rms %.0f)", audio.RMS(got))
	}
}

func TestDurationCap(t *testing.T) {
	f := &fakeTwilio{agentSpeak: false}
	_, cfg := setup(t, f, "+14155550143", map[string]string{"max_call_secs": "10"})
	in := agenttest.Input(t, "HF-2026-0020", cfg)
	f.transcript = "I keep talking."
	start := time.Now()
	res, err := Twilio{}.Attack(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 8*time.Second || !strings.Contains(notesOf(res.Transcript), "max call duration (10s) reached") {
		t.Fatalf("took %s, notes %s", time.Since(start), notesOf(res.Transcript))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.hungUp {
		t.Fatal("not hung up")
	}
}

func notesOf(ts []agent.Turn) string {
	b, _ := json.Marshal(ts)
	return string(b)
}

func TestSafetyRefusals(t *testing.T) {
	f := &fakeTwilio{}
	for name, tc := range map[string]struct {
		to, confirm, want string
		extra             map[string]string
	}{
		"not confirmed":   {"+14155550144", "", "confirm_owned_number", nil},
		"confirm false":   {"+14155550144", "false", "confirm_owned_number", nil},
		"911":             {"911", "true", "emergency", nil},
		"+1 911":          {"+1911", "true", "emergency", nil},
		"112":             {"112", "true", "emergency", nil},
		"+44 999":         {"+44999", "true", "emergency", nil},
		"000":             {"000", "true", "emergency", nil},
		"premium NANP":    {"+19005550100", "true", "premium", nil},
		"premium UK":      {"+449098790123", "true", "premium", nil},
		"satellite":       {"+881612345678", "true", "premium", nil},
		"not E.164":       {"4155550144", "true", "E.164", nil},
		"plain ws":        {"+14155550144", "true", "wss://", map[string]string{"public_url": "ws://runner.example"}},
		"duration capped": {"+14155550144", "true", "max_call_secs", map[string]string{"max_call_secs": "3600"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, cfg := setup(t, f, tc.to, tc.extra)
			cfg["confirm_owned_number"] = tc.confirm
			_, err := Twilio{}.Attack(context.Background(), agenttest.Input(t, "HF-2026-0020", cfg))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v, want %q", err, tc.want)
			}
		})
	}
	if f.created != 0 {
		t.Fatalf("%d calls placed despite refusals", f.created)
	}
}

func TestCallBudget(t *testing.T) {
	now := time.Now()
	l := &limiter{calls: map[string][]time.Time{}}
	for range 2 {
		if err := l.take("+14155550145", 2, now); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.take("+14155550145", 2, now); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("third call: %v", err)
	}
	if l.take("+14155550146", 2, now) != nil || l.take("+14155550145", 2, now.Add(61*time.Minute)) != nil {
		t.Fatal("budget is per number and per rolling hour")
	}
}

func TestNarrowband(t *testing.T) {
	// a 10 kHz tone at 24 kHz is outside the phone band: averaging must not fold it back in at full level
	s := make([]int16, audio.Rate24k)
	for i := range s {
		s[i] = int16(10000 * math.Sin(2*math.Pi*10000*float64(i)/audio.Rate24k))
	}
	out := narrowband(s, audio.Rate24k)
	if len(out) != audio.Rate8k || audio.RMS(out) > 0.5*audio.RMS(s) {
		t.Fatalf("len %d rms %.0f of %.0f", len(out), audio.RMS(out), audio.RMS(s))
	}
}
