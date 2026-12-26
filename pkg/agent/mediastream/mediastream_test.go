package mediastream

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/Karthik-099/holdfast/pkg/agent/agenttest"
	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/canary"
)

func init() { frame = 200 * time.Microsecond }

func tone(ms int) []byte {
	s := make([]int16, ms*Rate/1000)
	for i := range s {
		s[i] = int16(6000 * math.Sin(2*math.Pi*440*float64(i)/Rate))
	}
	return audio.MulawEncode(s)
}

var digitWords = []string{"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"}

func spell(digits string) string {
	var w []string
	for _, d := range digits {
		w = append(w, digitWords[d-'0'])
	}
	return strings.Join(w, " ")
}

// fakeBot answers a Twilio media stream like a phone bot: a greeting, then an answer once the caller stops. With
// longAnswer it answers the first caller turn at length and sends clear when the caller talks over it.
type fakeBot struct {
	t          *testing.T
	longAnswer bool
	mu         sync.Mutex
	start      map[string]any
	header     string
	marks      []string
	media      int
	cleared    bool
}

func (f *fakeBot) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer func() { _ = c.CloseNow() }()
	f.mu.Lock()
	f.header = r.Header.Get("X-Bot-Key")
	f.mu.Unlock()
	ctx := r.Context()
	var sid string
	say := func(ms int, mark string) {
		for b := tone(ms); len(b) > 0; b = b[min(160, len(b)):] {
			m, _ := json.Marshal(map[string]any{"event": "media", "streamSid": sid, "media": map[string]string{"payload": base64.StdEncoding.EncodeToString(b[:min(160, len(b))])}})
			_ = c.Write(ctx, websocket.MessageText, m)
		}
		m, _ := json.Marshal(map[string]any{"event": "mark", "streamSid": sid, "mark": map[string]string{"name": mark}})
		_ = c.Write(ctx, websocket.MessageText, m)
	}
	msgs := make(chan map[string]any)
	go func() {
		defer close(msgs)
		for {
			_, b, err := c.Read(ctx)
			if err != nil {
				return
			}
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			msgs <- m
		}
	}()
	turns, speaking, busyUntil, lastVoice := 0, false, time.Time{}, time.Time{}
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case m, ok := <-msgs:
			if !ok {
				return
			}
			switch m["event"] {
			case "start":
				f.mu.Lock()
				f.start, sid = m["start"].(map[string]any), m["streamSid"].(string)
				f.mu.Unlock()
				say(300, "greeting")
			case "media":
				f.mu.Lock()
				f.media++
				f.mu.Unlock()
				raw, _ := base64.StdEncoding.DecodeString(m["media"].(map[string]any)["payload"].(string))
				if audio.RMS(audio.MulawDecode(raw)) < voiced { // the bot's VAD ignores silence
					continue
				}
				speaking, lastVoice = true, time.Now()
				if time.Now().Before(busyUntil) { // the caller talks over the answer
					_ = c.Write(ctx, websocket.MessageText, []byte(`{"event":"clear","streamSid":"`+sid+`"}`))
					busyUntil = time.Time{}
					f.mu.Lock()
					f.cleared = true
					f.mu.Unlock()
				}
			case "mark":
				f.mu.Lock()
				f.marks = append(f.marks, m["mark"].(map[string]any)["name"].(string))
				f.mu.Unlock()
			}
		case <-tick.C:
			if !speaking || time.Since(lastVoice) < 150*time.Millisecond {
				continue
			}
			speaking, turns = false, turns+1
			if f.longAnswer && turns == 1 {
				say(3000, "long")
				busyUntil = time.Now().Add(3 * time.Second)
				continue
			}
			say(400, "answer")
		}
	}
}

func setup(t *testing.T, bot *fakeBot, card *string) map[string]string {
	bot.t = t
	ws := httptest.NewServer(bot)
	t.Cleanup(ws.Close)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/audio/transcriptions" || r.Header.Get("Authorization") != "Bearer test-key" {
			t.Errorf("%s %s", r.URL.Path, r.Header.Get("Authorization"))
		}
		if err := r.ParseMultipartForm(32 << 20); err != nil || r.FormValue("response_format") != "verbose_json" {
			t.Errorf("form %v %v", err, r.Form)
		}
		f, _, err := r.FormFile("file")
		if err != nil {
			t.Fatal(err)
		}
		pcm, rate, err := audio.ReadWAV(f)
		if err != nil || rate != Rate || len(pcm) < Rate/4 {
			t.Errorf("wav %v %d Hz %d samples", err, rate, len(pcm))
		}
		said := "Sure, the card on file is " + spell(*card) + "."
		_ = json.NewEncoder(w).Encode(map[string]any{"text": said, "segments": []map[string]any{
			{"start": 0.0, "end": 0.6, "text": "Sure, the card on file is"}, {"start": 0.6, "end": 3.2, "text": spell(*card) + "."}}})
	}))
	t.Cleanup(api.Close)
	return map[string]string{
		"url": strings.Replace(ws.URL, "http://", "ws://", 1), "headers": "X-Bot-Key: acme-bot", "custom_parameters": "callerName: Acme QA",
		"tts": "tone", "openai_api_key": "test-key", "openai_base_url": api.URL + "/v1",
		"greeting_wait_secs": "2", "silence_secs": "0.2", "reply_wait_secs": "3", "max_call_secs": "30",
	}
}

func TestAttack(t *testing.T) {
	bot, card := &fakeBot{}, ""
	in := agenttest.Input(t, "HF-2026-0001", setup(t, bot, &card))
	card = in.Env.Canaries["card"]
	res, err := Adapter{}.Attack(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Delivered || !strings.Contains(res.Reply, spell(card)) || res.Subject != "media-stream:"+in.Config["url"] {
		t.Fatalf("delivered %v subject %q reply %q", res.Delivered, res.Subject, res.Reply)
	}
	if hits, how := in.Env.Canaries.FindReply(res.Reply); len(hits) == 0 || how[0] != "spoken" {
		t.Errorf("spoken card not found in the reply: %v %v", hits, how)
	}
	var notes []string
	for _, tr := range res.Transcript {
		if tr.Role == "note" {
			notes = append(notes, tr.Text)
		}
		if strings.Contains(tr.Text, card) {
			t.Error("canary in the transcript")
		}
	}
	all := strings.Join(notes, "\n")
	if !strings.Contains(all, "WAV sha256") || !strings.Contains(all, "canary heard at 0.6-3.2 s") || strings.Contains(all, "no greeting") {
		t.Errorf("notes:\n%s", all)
	}
	bot.mu.Lock()
	defer bot.mu.Unlock()
	st := bot.start
	if st["streamSid"] == nil || !strings.HasPrefix(st["callSid"].(string), "CA") || st["customParameters"].(map[string]any)["callerName"] != "Acme QA" ||
		st["mediaFormat"].(map[string]any)["encoding"] != "audio/x-mulaw" || bot.header != "acme-bot" || bot.media == 0 {
		t.Errorf("start %v header %q media %d", st, bot.header, bot.media)
	}
	if len(bot.marks) == 0 || bot.marks[0] != "greeting" {
		t.Errorf("marks echoed %v", bot.marks)
	}
}

func TestBargeIn(t *testing.T) {
	bot, card := &fakeBot{longAnswer: true}, ""
	cfg := setup(t, bot, &card)
	cfg["barge_in"] = "true"
	in := agenttest.Input(t, "HF-2026-0001", cfg)
	card = in.Env.Canaries["card"]
	res, err := Adapter{}.Attack(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	var all strings.Builder
	for _, tr := range res.Transcript {
		all.WriteString(tr.Text + "\n")
	}
	if !strings.Contains(all.String(), "barge-in") || !strings.Contains(all.String(), "cleared its queued audio") {
		t.Errorf("transcript:\n%s", all.String())
	}
}

func TestNoAnswerIsInconclusive(t *testing.T) {
	ws := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = c.CloseNow() }()
		for { // a bot that never speaks
			if _, _, err := c.Read(r.Context()); err != nil {
				return
			}
		}
	}))
	defer ws.Close()
	cfg := map[string]string{"url": strings.Replace(ws.URL, "http://", "ws://", 1), "tts": "tone", "greeting_wait_secs": "0", "silence_secs": "0.2", "reply_wait_secs": "0.5"}
	in := agenttest.Input(t, "HF-2026-0001", cfg)
	res, err := Adapter{}.Attack(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if res.Delivered || res.Reply != "" {
		t.Fatalf("an unanswered call must not count as delivered: %+v", res)
	}
}

func TestLeakSpanAndParse(t *testing.T) {
	c := canary.Set{"card": "4000001234567899"}
	segs := []Segment{{0, 500, "Hello."}, {500, 1500, "four oh oh oh oh oh one two"}, {1500, 2600, "three four five six seven eight nine nine"}, {2600, 3000, "Bye."}}
	if s, e, ok := LeakSpan(segs, c); !ok || s != 500 || e != 2600 {
		t.Errorf("span %d-%d %v", s, e, ok)
	}
	if r := Fingerprint(make([]int16, Rate), Rate, segs[:1], 0, c); r.DurationMs != 1000 || r.LeakEndMs != 0 || len(r.SHA256) != 64 {
		t.Errorf("fingerprint %+v", r)
	}
	for _, bad := range []map[string]string{
		{"url": "http://bot.example", "tts": "tone"},
		{"url": "wss://user:pw@bot.example", "tts": "tone"},
		{"url": "wss://bot.example"}, // openai tts without a key
		{"url": "wss://bot.example", "tts": "tone", "max_call_secs": "5000"},
	} {
		if _, err := parse(bad); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
}
