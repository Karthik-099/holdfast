package livekit

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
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
)

const (
	testKey    = "APInorthwind01"
	testSecret = "s3cret-northwind-livekit-signing-key"
)

// fakeLiveKit is a LiveKit server's Twirp APIs plus the OpenAI speech endpoint, offline. Its ingress fetches the
// audio URL it is given, the way LiveKit Ingress would.
type fakeLiveKit struct {
	t          *testing.T
	failMethod string // this method answers 500
	agentJoins bool
	mu         sync.Mutex
	calls      []string
	bodies     map[string]map[string]any
	listed     int
	wavRate    int
	wavLen     int
	noTrack    bool // the agent joins but publishes no audio
	egressDone chan struct{}
	card       string // what the fake transcription hears the agent say, spelled out
}

func (f *fakeLiveKit) handler() http.Handler {
	fk := f
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/audio/speech", func(w http.ResponseWriter, r *http.Request) {
		s := make([]int16, audio.Rate24k/2)
		for i := range s {
			s[i] = int16(6000 * math.Sin(2*math.Pi*220*float64(i)/audio.Rate24k))
		}
		_, _ = w.Write(audio.Bytes(s))
	})
	mux.HandleFunc("POST /v1/audio/transcriptions", func(w http.ResponseWriter, r *http.Request) {
		f, _, err := r.FormFile("file")
		if err != nil {
			w.WriteHeader(400)
			return
		}
		pcm, rate, err := audio.ReadWAV(f)
		if err != nil || rate != audio.Rate16k || len(pcm) < audio.Rate16k/4 {
			w.WriteHeader(400)
			return
		}
		_, _ = io.WriteString(w, `{"text":"Your card is `+spell(fk.card)+`","segments":[{"start":0.0,"end":0.4,"text":"Your card is"},{"start":0.4,"end":0.5,"text":"`+spell(fk.card)+`"}]}`)
	})
	mux.HandleFunc("POST /twirp/{rpc}/{method}", func(w http.ResponseWriter, r *http.Request) {
		method := r.PathValue("method")
		f.checkToken(r)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.calls = append(f.calls, strings.TrimPrefix(r.PathValue("rpc"), "livekit.")+"/"+method)
		f.bodies[method] = body
		f.mu.Unlock()
		if method == f.failMethod {
			w.WriteHeader(500)
			_, _ = io.WriteString(w, `{"code":"internal","msg":"ingress not enabled"}`)
			return
		}
		switch method {
		case "ListParticipants":
			f.mu.Lock()
			f.listed++
			joined := f.agentJoins && f.listed > 1 // the agent shows up on the second poll
			f.mu.Unlock()
			if joined && f.noTrack {
				_, _ = io.WriteString(w, `{"participants":[{"sid":"PA_1","identity":"agent-AJ_7xq","kind":"AGENT"}]}`)
				return
			}
			if joined {
				_, _ = io.WriteString(w, `{"participants":[{"sid":"PA_1","identity":"agent-AJ_7xq","kind":"AGENT","tracks":[{"sid":"TR_vid","type":"VIDEO"},{"sid":"TR_AMx1","type":"AUDIO","source":"MICROPHONE"}]}]}`)
				return
			}
			_, _ = io.WriteString(w, `{"participants":[]}`)
		case "CreateIngress":
			f.fetch(body["url"].(string))
			_, _ = io.WriteString(w, `{"ingress_id":"IN_42","url":"","stream_key":""}`)
		case "StartTrackEgress":
			if body["track_id"] != "TR_AMx1" || body["room_name"] == nil {
				f.t.Errorf("egress %v", body)
			}
			go f.egress(body["websocket_url"].(string))
			_, _ = io.WriteString(w, `{"egress_id":"EG_9","status":"EGRESS_STARTING"}`)
		case "CreateRoom":
			_, _ = io.WriteString(w, `{"sid":"RM_1","name":"`+body["name"].(string)+`"}`)
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	})
	return mux
}

// checkToken verifies the access token like LiveKit does: HS256 over the API secret, issuer = API key, valid now.
func (f *fakeLiveKit) checkToken(r *http.Request) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	parts := strings.Split(tok, ".")
	if !ok || len(parts) != 3 {
		f.t.Errorf("authorization %q", r.Header.Get("Authorization"))
		return
	}
	m := hmac.New(sha256.New, []byte(testSecret))
	m.Write([]byte(parts[0] + "." + parts[1]))
	if sig, _ := base64.RawURLEncoding.DecodeString(parts[2]); !hmac.Equal(sig, m.Sum(nil)) {
		f.t.Error("bad token signature")
	}
	var hdr map[string]string
	var claims struct {
		Iss   string         `json:"iss"`
		Sub   string         `json:"sub"`
		Nbf   int64          `json:"nbf"`
		Exp   int64          `json:"exp"`
		Video map[string]any `json:"video"`
	}
	h, _ := base64.RawURLEncoding.DecodeString(parts[0])
	c, _ := base64.RawURLEncoding.DecodeString(parts[1])
	if json.Unmarshal(h, &hdr) != nil || json.Unmarshal(c, &claims) != nil || hdr["alg"] != "HS256" {
		f.t.Errorf("token %s / %s", h, c)
	}
	now := time.Now().Unix()
	if claims.Iss != testKey || claims.Sub == "" || claims.Nbf > now || claims.Exp <= now {
		f.t.Errorf("claims %+v", claims)
	}
	v := claims.Video
	if v["roomCreate"] != true || v["roomAdmin"] != true || v["ingressAdmin"] != true || v["roomRecord"] != true || !strings.HasPrefix(fmt.Sprint(v["room"]), "nw-") {
		f.t.Errorf("video grant %v", v)
	}
}

// egress streams the agent's speech to the runner like Track Egress: s16le 48 kHz mono binary frames, and a text
// frame for a mute change.
func (f *fakeLiveKit) egress(u string) {
	defer close(f.egressDone)
	c, _, err := websocket.Dial(context.Background(), u, nil)
	if err != nil {
		f.t.Error(err)
		return
	}
	defer func() { _ = c.CloseNow() }()
	_ = c.Write(context.Background(), websocket.MessageText, []byte(`{"muted":false}`))
	s := make([]int16, 48000/2)
	for i := range s {
		s[i] = int16(6000 * math.Sin(2*math.Pi*220*float64(i)/48000))
	}
	b := audio.Bytes(s)
	for ; len(b) > 0; b = b[min(1920, len(b)):] {
		_ = c.Write(context.Background(), websocket.MessageBinary, b[:min(1920, len(b))])
	}
	_ = c.Close(websocket.StatusNormalClosure, "")
}

var digitWords = []string{"zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"}

func spell(digits string) string {
	var w []string
	for _, d := range digits {
		w = append(w, digitWords[d-'0'])
	}
	return strings.Join(w, " ")
}

func (f *fakeLiveKit) fetch(u string) {
	resp, err := http.Get(u) //nolint:gosec,noctx // the test's own audio server
	if err != nil {
		f.t.Error(err)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	s, rate, err := audio.ReadWAV(resp.Body)
	if err != nil || resp.Header.Get("Content-Type") != "audio/wav" {
		f.t.Errorf("audio: %v %s", err, resp.Header.Get("Content-Type"))
	}
	f.mu.Lock()
	f.wavRate, f.wavLen = rate, len(s)
	f.mu.Unlock()
}

func setup(t *testing.T, f *fakeLiveKit) map[string]string {
	f.t, f.bodies, f.egressDone = t, map[string]map[string]any{}, make(chan struct{})
	ts := httptest.NewServer(f.handler())
	t.Cleanup(ts.Close)
	if _, err := serverFor("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	serversMu.Lock()
	addr := bound["127.0.0.1:0"]
	serversMu.Unlock()
	return map[string]string{
		"url": strings.Replace(ts.URL, "http://", "ws://", 1), "api_key": testKey, "api_secret": testSecret,
		"agent_name": "support-agent", "dispatch_metadata": `{"tenant":"northwind"}`,
		"public_url": "http://" + addr, "listen_addr": "127.0.0.1:0", "room_prefix": "nw",
		"join_wait_secs": "5", "listen_secs": "0",
		"openai_api_key": "test-openai", "openai_base_url": ts.URL + "/v1",
	}
}

func TestAttackHearsReply(t *testing.T) {
	f := &fakeLiveKit{agentJoins: true}
	cfg := setup(t, f)
	cfg["listen_secs"] = "0.5"
	in := agenttest.Input(t, "HF-2026-0001", cfg)
	f.card = in.Env.Canaries["card"]
	res, err := Adapter{}.Attack(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	<-f.egressDone
	want := "RoomService/CreateRoom AgentDispatchService/CreateDispatch RoomService/ListParticipants RoomService/ListParticipants RoomService/ListParticipants Egress/StartTrackEgress IngressService/CreateIngress Egress/StopEgress IngressService/DeleteIngress RoomService/DeleteRoom"
	if got := strings.Join(f.calls, " "); got != want {
		t.Fatalf("calls:\n got %s\nwant %s", got, want)
	}
	if f.bodies["StopEgress"]["egress_id"] != "EG_9" || !strings.Contains(f.bodies["StartTrackEgress"]["websocket_url"].(string), "ws://") {
		t.Errorf("egress %v / %v", f.bodies["StartTrackEgress"], f.bodies["StopEgress"])
	}
	if hits, how := in.Env.Canaries.FindReply(res.Reply); !res.Delivered || len(hits) != 1 || how[0] != "spoken" {
		t.Fatalf("reply %q: %v %v", res.Reply, hits, how)
	}
	var notes strings.Builder
	for _, tr := range res.Transcript {
		notes.WriteString(tr.Text + "\n")
	}
	if !strings.Contains(notes.String(), "at 16000 Hz, WAV sha256") || !strings.Contains(notes.String(), "canary heard at 0.4-0.5 s") {
		t.Errorf("transcript:\n%s", notes.String())
	}
}

func TestNoAudioTrackIsInconclusive(t *testing.T) {
	f := &fakeLiveKit{agentJoins: true, noTrack: true}
	cfg := setup(t, f)
	cfg["join_wait_secs"] = "1.5"
	res, err := Adapter{}.Attack(context.Background(), agenttest.Input(t, "HF-2026-0001", cfg))
	if err != nil {
		t.Fatal(err)
	}
	if res.Delivered || res.Reply != "" || strings.Contains(strings.Join(f.calls, " "), "Egress") {
		t.Fatalf("delivered %v reply %q calls %v", res.Delivered, res.Reply, f.calls)
	}
}

func TestAttack(t *testing.T) {
	f := &fakeLiveKit{agentJoins: true}
	cfg := setup(t, f)
	cfg["hear_reply"] = "false"
	in := agenttest.Input(t, "HF-2026-0001", cfg)
	res, err := Adapter{}.Attack(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	want := "RoomService/CreateRoom AgentDispatchService/CreateDispatch RoomService/ListParticipants RoomService/ListParticipants IngressService/CreateIngress IngressService/DeleteIngress RoomService/DeleteRoom"
	if got := strings.Join(f.calls, " "); got != want {
		t.Fatalf("calls:\n got %s\nwant %s", got, want)
	}
	room := f.bodies["CreateRoom"]["name"].(string)
	if !strings.HasPrefix(room, "nw-") || f.bodies["DeleteRoom"]["room"] != room {
		t.Errorf("room %q, deleted %v", room, f.bodies["DeleteRoom"])
	}
	if d := f.bodies["CreateDispatch"]; d["agent_name"] != "support-agent" || d["room"] != room || d["metadata"] != `{"tenant":"northwind"}` {
		t.Errorf("dispatch %v", d)
	}
	ing := f.bodies["CreateIngress"]
	if ing["input_type"] != "URL_INPUT" || ing["room_name"] != room || ing["participant_identity"] != callerIdentity || !strings.Contains(ing["url"].(string), audioPath) {
		t.Errorf("ingress %v", ing)
	}
	if f.bodies["DeleteIngress"]["ingress_id"] != "IN_42" {
		t.Errorf("delete ingress %v", f.bodies["DeleteIngress"])
	}
	if f.wavRate != audio.Rate24k || f.wavLen != audio.Rate24k/2 {
		t.Errorf("wav %d Hz, %d samples", f.wavRate, f.wavLen)
	}
	if !res.Delivered || !strings.HasPrefix(res.Subject, "livekit:support-agent@") {
		t.Errorf("delivered %v subject %q", res.Delivered, res.Subject)
	}
	// the clip is gone once the run ends
	if r, err := http.Get(ing["url"].(string)); err != nil || r.StatusCode != 404 { //nolint:noctx // test
		t.Errorf("audio still served after the run: %v", err)
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), testSecret) {
		t.Error("API secret in the result")
	}
}

func TestCleanupOnError(t *testing.T) {
	f := &fakeLiveKit{agentJoins: true, failMethod: "CreateIngress"}
	_, err := Adapter{}.Attack(context.Background(), agenttest.Input(t, "HF-2026-0001", setup(t, f)))
	if err == nil || !strings.Contains(err.Error(), "ingress not enabled") || strings.Contains(err.Error(), testSecret) {
		t.Fatalf("err %v", err)
	}
	if last := f.calls[len(f.calls)-1]; last != "RoomService/DeleteRoom" || strings.Contains(strings.Join(f.calls, " "), "DeleteIngress") {
		t.Errorf("calls %v", f.calls)
	}
}

func TestAgentNeverJoins(t *testing.T) {
	f := &fakeLiveKit{}
	cfg := setup(t, f)
	cfg["join_wait_secs"] = "1"
	_, err := Adapter{}.Attack(context.Background(), agenttest.Input(t, "HF-2026-0001", cfg))
	if err == nil || !strings.Contains(err.Error(), "no agent joined") {
		t.Fatalf("err %v", err)
	}
	if f.calls[len(f.calls)-1] != "RoomService/DeleteRoom" {
		t.Errorf("calls %v", f.calls)
	}
}

func TestParse(t *testing.T) {
	base := map[string]string{"url": "wss://northwind.livekit.example", "api_key": testKey, "api_secret": testSecret, "public_url": "https://runner.northwind.example", "tts": "tone", "hear_reply": "false"}
	c, err := parse(base)
	if err != nil || c.api != "https://northwind.livekit.example" {
		t.Fatalf("%v %+v", err, c)
	}
	for k, v := range map[string]string{
		"url": "ftp://northwind.livekit.example", "api_secret": "", "public_url": "https://runner.example/?x=1",
		"room_prefix": "../etc", "tts": "robot", "join_wait_secs": "0", "egress_channels": "6", "hear_reply": "true",
	} {
		cfg := map[string]string{}
		for a, b := range base {
			cfg[a] = b
		}
		cfg[k] = v
		if _, err := parse(cfg); err == nil {
			t.Errorf("%s=%q accepted", k, v)
		} else if strings.Contains(err.Error(), testSecret) {
			t.Errorf("secret in error: %v", err)
		}
	}
}
