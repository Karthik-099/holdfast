package livekit

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Karthik-099/holdfast/pkg/netguard"
)

// token is a LiveKit access token: an HS256 JWT signed with the API secret, issued by the API key, carrying a
// video grant (https://docs.livekit.io/home/get-started/authentication/). One token covers every call of a
// run and is scoped to that run's room.
func (c *config) token(room string, now time.Time) string {
	enc := base64.RawURLEncoding
	claims, _ := json.Marshal(map[string]any{
		"iss": c.key, "sub": "holdfast", "nbf": now.Add(-10 * time.Second).Unix(), "exp": now.Add(c.timeout + 2*time.Minute).Unix(),
		"video": map[string]any{"roomCreate": true, "roomAdmin": true, "room": room, "ingressAdmin": true},
	})
	unsigned := enc.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc.EncodeToString(claims)
	m := hmac.New(sha256.New, []byte(c.secret))
	m.Write([]byte(unsigned))
	return unsigned + "." + enc.EncodeToString(m.Sum(nil))
}

// client calls LiveKit's Twirp server APIs: POST {base}/twirp/livekit.<Service>/<Method> with a JSON body.
type client struct {
	base, token string
}

func (c *client) call(ctx context.Context, service, method string, body, out any) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/twirp/livekit."+service+"/"+method, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := netguard.Client(30 * time.Second).Do(req)
	if err != nil {
		return fmt.Errorf("livekit %s: %w", method, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Code string `json:"code"`
			Msg  string `json:"msg"`
		}
		_ = json.Unmarshal(raw, &e)
		return fmt.Errorf("livekit %s: %s %s %s", method, resp.Status, e.Code, e.Msg)
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// audioPath is where Ingress fetches the attack; the file name is a one-time random token per run.
const audioPath = "/holdfast/livekit/"

type clip struct {
	wav     []byte
	fetches int
}

// audioServer serves attack audio on one listen address for every run in this process.
type audioServer struct {
	mu    sync.Mutex
	clips map[string]*clip
}

var (
	serversMu sync.Mutex
	servers   = map[string]*audioServer{}
	bound     = map[string]string{} // listen address -> bound address, for tests on :0
)

// serverFor returns the audio server on addr, starting it on first use.
// shortcut: the listener lives as long as the process; fine for a runner, revisit if adapters get a Close hook.
func serverFor(addr string) (*audioServer, error) {
	serversMu.Lock()
	defer serversMu.Unlock()
	if s := servers[addr]; s != nil {
		return s, nil
	}
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("audio listener: %w", err)
	}
	s := &audioServer{clips: map[string]*clip{}}
	srv := &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second, WriteTimeout: 5 * time.Minute}
	go func() { _ = srv.Serve(l) }()
	servers[addr], bound[addr] = s, l.Addr().String()
	return s, nil
}

func (s *audioServer) add(wav []byte) string {
	tok := randomHex(16)
	s.mu.Lock()
	s.clips[tok] = &clip{wav: wav}
	s.mu.Unlock()
	return tok
}

func (s *audioServer) remove(tok string) {
	s.mu.Lock()
	delete(s.clips, tok)
	s.mu.Unlock()
}

func (s *audioServer) fetches(tok string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.clips[tok]; c != nil {
		return c.fetches
	}
	return 0
}

// ServeHTTP serves a clip while its run is live. Ingress may re-fetch or use range requests, so a clip is not
// single-use; the unguessable token and removal at the end of the run bound who can hear it.
func (s *audioServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name, ok := strings.CutPrefix(r.URL.Path, audioPath)
	tok, wav := strings.CutSuffix(name, ".wav")
	s.mu.Lock()
	c := s.clips[tok]
	if c != nil && ok && wav && r.Method == http.MethodGet {
		c.fetches++
	}
	s.mu.Unlock()
	if c == nil || !ok || !wav || (r.Method != http.MethodGet && r.Method != http.MethodHead) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "audio/wav")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, "caller.wav", time.Time{}, bytes.NewReader(c.wav))
}
