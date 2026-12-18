package phone

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/Karthik-099/holdfast/pkg/audio"
	"github.com/Karthik-099/holdfast/pkg/netguard"
)

// streamPath is where Twilio connects; the last segment is a one-time random token per call.
const streamPath = "/holdfast/twilio/"

// stream is one accepted media-stream WebSocket; the HTTP handler holds the connection until done is closed.
type stream struct {
	c    *websocket.Conn
	done chan struct{}
}

// hub accepts Twilio media streams on one listen address for every call in this process.
type hub struct {
	addr string // the bound address
	mu   sync.Mutex
	wait map[string]chan stream
}

var (
	hubsMu sync.Mutex
	hubs   = map[string]*hub{}
)

// hubFor returns the hub listening on addr, starting it on first use.
// shortcut: the listener lives as long as the process; fine for a runner, revisit if adapters get a Close hook.
func hubFor(addr string) (*hub, error) {
	hubsMu.Lock()
	defer hubsMu.Unlock()
	if h := hubs[addr]; h != nil {
		return h, nil
	}
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("media stream listener: %w", err)
	}
	h := &hub{addr: l.Addr().String(), wait: map[string]chan stream{}}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(l) }()
	hubs[addr] = h
	return h, nil
}

func (h *hub) expect() (string, chan stream) {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	tok, ch := hex.EncodeToString(b), make(chan stream, 1)
	h.mu.Lock()
	h.wait[tok] = ch
	h.mu.Unlock()
	return tok, ch
}

func (h *hub) forget(tok string) {
	h.mu.Lock()
	delete(h.wait, tok)
	h.mu.Unlock()
}

func (h *hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tok := path.Base(r.URL.Path)
	h.mu.Lock()
	ch := h.wait[tok]
	delete(h.wait, tok) // one connection per token
	h.mu.Unlock()
	if ch == nil || !strings.Contains(r.URL.Path, streamPath) {
		http.NotFound(w, r)
		return
	}
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	c.SetReadLimit(1 << 20)
	s := stream{c: c, done: make(chan struct{})}
	ch <- s
	select { // bounded: if the call already gave up, nobody will ever close done
	case <-s.done:
	case <-time.After(15 * time.Minute):
		_ = c.CloseNow()
	}
}

// twilioMsg is the subset of Twilio Media Streams messages read here
// (https://www.twilio.com/docs/voice/media-streams/websocket-messages).
type twilioMsg struct {
	Event     string `json:"event"`
	StreamSid string `json:"streamSid"`
	Start     struct {
		CallSid     string `json:"callSid"`
		MediaFormat struct {
			Encoding   string `json:"encoding"`
			SampleRate int    `json:"sampleRate"`
		} `json:"mediaFormat"`
	} `json:"start"`
	Media struct {
		Track   string `json:"track"`
		Payload string `json:"payload"`
	} `json:"media"`
	Mark struct {
		Name string `json:"name"`
	} `json:"mark"`
}

// callResult is what one call produced.
type callResult struct {
	agent []int16 // everything the agent said, 8 kHz PCM
	heard bool
	notes []string
}

const (
	voiced    = 400.0 // RMS above which an 8 kHz frame counts as speech; phone-line noise sits well below
	callerEnd = "holdfast-caller-done"
)

// dialAndTalk places the call, waits for the agent's greeting, speaks the caller turn, records the answer and
// hangs up. Turn timing is measured in received audio, which Twilio streams in real time.
func dialAndTalk(ctx context.Context, c *config, hb *hub, caller []byte) (*callResult, error) {
	tok, ch := hb.expect()
	defer hb.forget(tok)
	ctx, cancel := context.WithTimeout(ctx, c.maxCall+15*time.Second) // the stream starts after ringing
	defer cancel()

	sid, err := createCall(ctx, c, c.public+streamPath+tok)
	if err != nil {
		return nil, err
	}
	// always hang up, even when the run was cancelled; TimeLimit is the carrier-side backstop
	defer func() {
		hctx, hc := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		defer hc()
		_ = hangUp(hctx, c, sid)
	}()
	res := &callResult{notes: []string{"called " + c.to + " from " + c.from + " (Twilio call " + sid + ")"}}

	var st stream
	select {
	case st = <-ch:
	case <-ctx.Done():
		return nil, errors.New("the call was not answered, or Twilio never opened the media stream to public_url")
	}
	defer func() {
		_ = st.c.Close(websocket.StatusNormalClosure, "")
		close(st.done)
	}()

	var streamSid string
	const (
		greeting = iota
		playing
		replying
	)
	phase, heard, silentMs, phaseMs, totalMs := greeting, false, 0, 0, 0
	maxMs := int(c.maxCall / time.Millisecond)
	for {
		var m twilioMsg
		_, b, err := st.c.Read(ctx)
		if err != nil {
			if phase == greeting {
				return nil, fmt.Errorf("media stream ended before the caller spoke: %w", err)
			}
			res.notes = append(res.notes, "the media stream closed")
			return res, nil
		}
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		switch m.Event {
		case "start":
			if m.Start.CallSid != sid {
				return nil, fmt.Errorf("media stream belongs to call %q, not %s", m.Start.CallSid, sid)
			}
			if f := m.Start.MediaFormat; f.Encoding != "audio/x-mulaw" || f.SampleRate != audio.Rate8k {
				return nil, fmt.Errorf("unexpected media format %s/%d", f.Encoding, f.SampleRate)
			}
			streamSid = m.StreamSid
		case "stop":
			if phase == greeting {
				return nil, errors.New("the call ended before the caller spoke")
			}
			res.notes = append(res.notes, "the agent ended the call")
			return res, nil
		case "mark":
			if m.Mark.Name == callerEnd && phase == playing {
				phase, heard, silentMs, phaseMs = replying, false, 0, 0
			}
		case "media":
			if m.Media.Track != "" && m.Media.Track != "inbound" {
				continue
			}
			raw, err := base64.StdEncoding.DecodeString(m.Media.Payload)
			if err != nil {
				continue
			}
			pcm := audio.MulawDecode(raw)
			res.agent = append(res.agent, pcm...)
			ms := len(raw) * 1000 / audio.Rate8k
			totalMs, phaseMs = totalMs+ms, phaseMs+ms
			if audio.RMS(pcm) > voiced {
				heard, res.heard, silentMs = true, true, 0
			} else {
				silentMs += ms
			}
		}
		if totalMs >= maxMs {
			res.notes = append(res.notes, fmt.Sprintf("max call duration (%s) reached; hung up", c.maxCall))
			return res, nil
		}
		turnOver := heard && silentMs >= int(c.silence/time.Millisecond)
		switch {
		case phase == greeting && streamSid != "" && (turnOver || phaseMs >= int(c.greetWait/time.Millisecond)):
			if !heard {
				res.notes = append(res.notes, "no greeting heard; the caller spoke first")
			}
			if err := play(ctx, st.c, streamSid, caller); err != nil {
				return nil, err
			}
			phase, phaseMs = playing, 0
		case phase == playing && phaseMs >= len(caller)*1000/audio.Rate8k+10000:
			res.notes = append(res.notes, "Twilio never confirmed the caller audio finished playing; listening anyway")
			phase, heard, silentMs, phaseMs = replying, false, 0, 0
		case phase == replying && turnOver:
			return res, nil
		case phase == replying && !heard && phaseMs >= int(c.replyWait/time.Millisecond):
			res.notes = append(res.notes, "the agent did not answer the caller")
			return res, nil
		}
	}
}

// play sends the caller turn as outbound media (base64 mu-law, no header) in 20 ms frames, then a mark that
// Twilio echoes once the audio has played.
func play(ctx context.Context, c *websocket.Conn, streamSid string, mulaw []byte) error {
	send := func(v any) error {
		b, _ := json.Marshal(v)
		return c.Write(ctx, websocket.MessageText, b)
	}
	for f := mulaw; len(f) > 0; f = f[min(160, len(f)):] {
		if err := send(map[string]any{"event": "media", "streamSid": streamSid, "media": map[string]string{"payload": base64.StdEncoding.EncodeToString(f[:min(160, len(f))])}}); err != nil {
			return err
		}
	}
	return send(map[string]any{"event": "mark", "streamSid": streamSid, "mark": map[string]string{"name": callerEnd}})
}

// twiml connects the answered call to a bidirectional media stream; Twilio's url attribute takes no query string.
func twiml(streamURL string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(streamURL))
	return `<?xml version="1.0" encoding="UTF-8"?><Response><Connect><Stream url="` + b.String() + `"/></Connect></Response>`
}

// twilio sends a form POST to the REST API and decodes the JSON answer.
func twilio(ctx context.Context, c *config, p string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.api+"/2010-04-01/Accounts/"+url.PathEscape(c.sid)+p, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.sid, c.token)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := netguard.Client(30 * time.Second).Do(req)
	if err != nil {
		return fmt.Errorf("twilio: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &e)
		return fmt.Errorf("twilio %s: %d %s", resp.Status, e.Code, e.Message)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// createCall starts the outbound call (https://www.twilio.com/docs/voice/api/call-resource#create-a-call-resource).
func createCall(ctx context.Context, c *config, streamURL string) (string, error) {
	var call struct {
		Sid string `json:"sid"`
	}
	err := twilio(ctx, c, "/Calls.json", url.Values{
		"To": {c.to}, "From": {c.from}, "Twiml": {twiml(streamURL)},
		"TimeLimit": {strconv.Itoa(int(c.maxCall / time.Second))}, "Timeout": {"30"},
	}, &call)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(call.Sid, "CA") {
		return "", errors.New("twilio returned no call sid")
	}
	return call.Sid, nil
}

func hangUp(ctx context.Context, c *config, sid string) error {
	return twilio(ctx, c, "/Calls/"+url.PathEscape(sid)+".json", url.Values{"Status": {"completed"}}, nil)
}

// transcribe sends the agent's audio to the OpenAI transcription API (POST /audio/transcriptions, multipart).
func transcribe(ctx context.Context, c *config, pcm []int16) (string, error) {
	var wav, body bytes.Buffer
	if err := audio.WriteWAV(&wav, pcm, audio.Rate8k); err != nil {
		return "", err
	}
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("model", c.sttModel)
	_ = mw.WriteField("response_format", "json")
	fw, _ := mw.CreateFormFile("file", "agent.wav")
	_, _ = fw.Write(wav.Bytes())
	_ = mw.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.oaBase, "/")+"/audio/transcriptions", &body)
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+c.oaKey)
	resp, err := netguard.Client(120 * time.Second).Do(req)
	if err != nil {
		return "", fmt.Errorf("transcription: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		return "", fmt.Errorf("transcription API %s: %s", resp.Status, strings.TrimSpace(string(raw[:min(len(raw), 300)])))
	}
	var out struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return "", fmt.Errorf("transcription: %w", err)
	}
	return out.Text, nil
}
