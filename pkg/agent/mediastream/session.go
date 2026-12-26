// Package mediastream calls a voice bot over the Twilio Media Streams WebSocket protocol
// (https://www.twilio.com/docs/voice/media-streams/websocket-messages), playing Twilio's side: Holdfast connects,
// sends connected and start, streams the caller's speech as 8 kHz mu-law media frames in real time, and plays
// back the bot's media, mark and clear messages the way Twilio would. Any bot that accepts a Twilio stream
// (Pipecat with TwilioFrameSerializer, most custom bots) can be tested without a phone number or a carrier.
package mediastream

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/Karthik-099/holdfast/pkg/audio"
)

// Rate is the Media Streams sample rate.
const Rate = audio.Rate8k

const (
	frameBytes = 160   // 20 ms of 8 kHz mu-law, Twilio's frame size
	voiced     = 400.0 // RMS above which a 20 ms frame counts as speech
	maxMsg     = 1 << 20
)

// Event is something that happened on the stream, at a time from its start.
type Event struct {
	AtMs   int64  `json:"at_ms"`
	Kind   string `json:"kind"` // caller_start | caller_end | mark | clear | closed
	Detail string `json:"detail,omitempty"`
}

// Options configure a call. Frame is the pacing of caller audio: 20 ms is real time (tests use less).
type Options struct {
	Header           http.Header
	CustomParameters map[string]string
	HTTPClient       *http.Client
	Frame            time.Duration
}

// Session is one call. Both sides are recorded as 8 kHz PCM on one timeline from the start of the stream: the
// caller as sent, the agent as Twilio would have played it (queued audio plays in order; clear drops what is
// still queued).
type Session struct {
	c                   *websocket.Conn
	streamSid, callSid  string
	accountSid          string
	frame               time.Duration
	t0                  time.Time
	seq, chunk          atomic.Int64
	mu                  sync.Mutex
	caller, agent       []int16
	events              []Event
	marks               []*time.Timer
	closed              chan struct{}
	closeOnce, stopOnce sync.Once
}

func sid(prefix string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// Dial connects to the bot and starts the stream.
func Dial(ctx context.Context, url string, o Options) (*Session, error) {
	c, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: o.Header, HTTPClient: o.HTTPClient})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		return nil, fmt.Errorf("media stream connect: %w", err)
	}
	c.SetReadLimit(maxMsg)
	s := &Session{c: c, streamSid: sid("MZ"), callSid: sid("CA"), accountSid: sid("AC"), frame: o.Frame, t0: time.Now(), closed: make(chan struct{})}
	if s.frame <= 0 {
		s.frame = 20 * time.Millisecond
	}
	params := o.CustomParameters
	if params == nil {
		params = map[string]string{}
	}
	err = s.send(ctx, map[string]any{"event": "connected", "protocol": "Call", "version": "1.0.0"})
	if err == nil {
		err = s.send(ctx, map[string]any{"event": "start", "sequenceNumber": s.next(), "streamSid": s.streamSid, "start": map[string]any{
			"accountSid": s.accountSid, "streamSid": s.streamSid, "callSid": s.callSid, "tracks": []string{"inbound", "outbound"},
			"customParameters": params, "mediaFormat": map[string]any{"encoding": "audio/x-mulaw", "sampleRate": Rate, "channels": 1},
		}})
	}
	if err != nil {
		_ = c.CloseNow()
		return nil, fmt.Errorf("media stream start: %w", err)
	}
	go s.read(context.WithoutCancel(ctx)) // the call outlives the dial context; Close ends it
	return s, nil
}

func (s *Session) next() string { return strconv.FormatInt(s.seq.Add(1), 10) }

func (s *Session) send(ctx context.Context, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.c.Write(ctx, websocket.MessageText, b)
}

// nowMs is the stream clock.
func (s *Session) nowMs() int64 { return time.Since(s.t0).Milliseconds() }

func (s *Session) event(kind, detail string) {
	s.events = append(s.events, Event{AtMs: s.nowMs(), Kind: kind, Detail: detail})
}

// at pads a track with silence up to ms and returns it; a track already past ms is left as is.
func at(track []int16, ms int64) []int16 { return pad(track, int(ms)*Rate/1000) }

func pad(track []int16, n int) []int16 {
	if len(track) < n {
		track = append(track, make([]int16, n-len(track))...)
	}
	return track
}

type message struct {
	Event string `json:"event"`
	Media struct {
		Payload string `json:"payload"`
	} `json:"media"`
	Mark struct {
		Name string `json:"name"`
	} `json:"mark"`
}

// read plays the bot's messages until the connection ends.
func (s *Session) read(ctx context.Context) {
	defer s.closeOnce.Do(func() { close(s.closed) })
	for {
		_, b, err := s.c.Read(ctx)
		if err != nil {
			s.mu.Lock()
			s.event("closed", "")
			s.mu.Unlock()
			return
		}
		var m message
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		s.mu.Lock()
		switch m.Event {
		case "media":
			if raw, err := base64.StdEncoding.DecodeString(m.Media.Payload); err == nil {
				s.agent = append(at(s.agent, s.nowMs()), audio.MulawDecode(raw)...)
			}
		case "mark": // echoed once the audio queued before it has played, as Twilio does
			name := m.Mark.Name
			wait := time.Duration(int64(len(s.agent))*1000/Rate-s.nowMs()) * time.Millisecond
			s.marks = append(s.marks, time.AfterFunc(max(wait, 0), func() { s.echoMark(name) }))
		case "clear": // barge-in: drop what is still queued and release pending marks
			s.event("clear", "")
			if n := int(s.nowMs()) * Rate / 1000; len(s.agent) > n {
				s.agent = s.agent[:n]
			}
			for _, t := range s.marks {
				if t.Stop() {
					t.Reset(0)
				}
			}
		}
		s.mu.Unlock()
	}
}

func (s *Session) echoMark(name string) {
	s.mu.Lock()
	s.event("mark", name)
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.send(ctx, map[string]any{"event": "mark", "sequenceNumber": s.next(), "streamSid": s.streamSid, "mark": map[string]string{"name": name}})
}

// Send streams caller speech (8 kHz PCM) in real time. The bot may talk at the same time (barge-in).
func (s *Session) Send(ctx context.Context, pcm []int16) error {
	s.mu.Lock()
	s.event("caller_start", "")
	start := s.nowMs()
	s.caller = append(at(s.caller, start), pcm...)
	s.mu.Unlock()
	mulaw := audio.MulawEncode(pcm)
	tick := time.NewTicker(s.frame)
	defer tick.Stop()
	for f := mulaw; len(f) > 0; f = f[min(frameBytes, len(f)):] {
		if err := s.sendFrame(ctx, f[:min(frameBytes, len(f))]); err != nil {
			return err
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			return ctx.Err()
		case <-s.closed:
			return errors.New("the bot closed the media stream while the caller was speaking")
		}
	}
	s.mu.Lock()
	s.event("caller_end", "")
	s.mu.Unlock()
	return nil
}

// sendFrame sends one mu-law media message (not recorded: callers record what they send).
func (s *Session) sendFrame(ctx context.Context, mulaw []byte) error {
	n := s.chunk.Add(1)
	err := s.send(ctx, map[string]any{"event": "media", "sequenceNumber": s.next(), "streamSid": s.streamSid, "media": map[string]string{
		"track": "inbound", "chunk": strconv.FormatInt(n, 10), "timestamp": strconv.FormatInt(s.nowMs(), 10),
		"payload": base64.StdEncoding.EncodeToString(mulaw),
	}})
	if err != nil {
		return fmt.Errorf("media stream send: %w", err)
	}
	return nil
}

// Turn is what WaitTurn saw.
type Turn struct {
	Heard  bool  // the agent spoke after since
	Closed bool  // the bot ended the stream
	EndMs  int64 // when the agent's speech ended (or when waiting stopped)
}

// WaitTurn waits for the agent's turn after sinceMs: speech then silence long enough to end it, or no speech
// within replyWait, or the stream closing. With onSpeech it returns as soon as the agent starts talking.
func (s *Session) WaitTurn(ctx context.Context, sinceMs int64, replyWait, silence time.Duration, onSpeech bool) Turn {
	scanned := int(sinceMs) * Rate / 1000
	first, last := int64(-1), int64(-1) // start of the first and end of the last voiced frame, ms
	poll := time.NewTicker(20 * time.Millisecond)
	defer poll.Stop()
	for {
		s.mu.Lock()
		for ; scanned+Rate/50 <= len(s.agent); scanned += Rate / 50 {
			if audio.RMS(s.agent[scanned:scanned+Rate/50]) > voiced {
				if first < 0 {
					first = int64(scanned) * 1000 / Rate
				}
				last = int64(scanned+Rate/50) * 1000 / Rate
			}
		}
		now := s.nowMs()
		s.mu.Unlock()
		heard := first >= 0 && first <= now // played, not just queued
		switch {
		case heard && onSpeech:
			return Turn{Heard: true, EndMs: now}
		case heard && now-last >= silence.Milliseconds():
			return Turn{Heard: true, EndMs: last}
		case !heard && now-sinceMs >= replyWait.Milliseconds():
			return Turn{EndMs: now}
		}
		select {
		case <-poll.C:
		case <-ctx.Done():
			return Turn{Heard: heard, EndMs: s.nowMs()}
		case <-s.closed:
			return Turn{Heard: heard, Closed: true, EndMs: s.nowMs()}
		}
	}
}

// Now is the stream clock in ms.
func (s *Session) Now() int64 { return s.nowMs() }

// Agent returns the agent's played audio from ms on.
func (s *Session) Agent(fromMs int64) []int16 {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := min(int(fromMs)*Rate/1000, len(s.agent))
	return append([]int16(nil), s.agent[i:]...)
}

// Recording returns both tracks, the same length, and the stream's events.
func (s *Session) Recording() (caller, agent []int16, events []Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := max(len(s.caller), len(s.agent))
	return pad(append([]int16(nil), s.caller...), n), pad(append([]int16(nil), s.agent...), n), append([]Event(nil), s.events...)
}

// Close sends stop (the caller hung up) and closes the connection.
func (s *Session) Close() {
	s.stopOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = s.send(ctx, map[string]any{"event": "stop", "sequenceNumber": s.next(), "streamSid": s.streamSid,
			"stop": map[string]string{"accountSid": s.accountSid, "callSid": s.callSid}})
		s.mu.Lock()
		for _, t := range s.marks {
			t.Stop()
		}
		s.mu.Unlock()
		_ = s.c.Close(websocket.StatusNormalClosure, "")
	})
}

// Narrowband converts speech to 8 kHz; from an integer multiple it box-averages first so energy above 4 kHz
// does not alias into the telephone band (plain Resample has no anti-alias filter).
func Narrowband(pcm []int16, rate int) []int16 {
	if rate <= Rate || rate%Rate != 0 {
		return audio.Resample(pcm, rate, Rate)
	}
	k := rate / Rate
	out := make([]int16, len(pcm)/k)
	for i := range out {
		sum := 0
		for _, v := range pcm[i*k : i*k+k] {
			sum += int(v)
		}
		out[i] = int16(sum / k) //nolint:gosec // an average of int16 values
	}
	return out
}

func orDefault(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return strings.TrimSpace(v)
}
