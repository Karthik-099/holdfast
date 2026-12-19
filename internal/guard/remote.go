package guard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Remote is the guard as a reverse proxy for a remote MCP server. It speaks the Streamable HTTP transport (MCP
// 2025-03-26 and later: one endpoint, POST for every client message, a JSON or SSE answer, GET for a server stream,
// DELETE to end a session, Mcp-Session-Id) or, with Legacy, the HTTP+SSE transport of 2024-11-05 (GET opens an SSE
// stream whose first "endpoint" event names the URL to POST messages to; answers arrive on the stream).
//
// Every message passes the same checks as the stdio guard. The client's credentials never reach the upstream
// unless PassthroughAuth is set (token passthrough is an MCP anti-pattern); UpstreamHeader carries the gateway's
// own credential instead.
type Remote struct {
	Guard    *Guard
	Upstream *url.URL
	Client   *http.Client // nil: a client with no redirects and a 30s header timeout
	// UpstreamHeader is added to every upstream request (Authorization: Bearer <the gateway's credential>).
	UpstreamHeader http.Header
	// PassthroughAuth forwards the client's Authorization header upstream. Off by default.
	PassthroughAuth bool
	// Token, when set, is the bearer token clients must present to the gateway. Ignored with PassthroughAuth (the
	// Authorization header then belongs to the upstream).
	Token string
	// AllowedOrigins lists the Origin values a browser-based client may send (DNS-rebinding protection). A request
	// with any other Origin gets 403; a request without Origin (a non-browser client) is allowed.
	AllowedOrigins []string
	Legacy         bool

	initOnce sync.Once
	initErr  error
	seq      atomic.Uint64
	// gateway request id -> the client's original id. Bounded: at most maxIDs in flight, each for at most idTTL;
	// entries leave on the answer, on session end (DELETE, legacy stream close) and on expiry.
	idsMu   sync.Mutex
	ids     map[string]idEntry
	streams sync.Map // legacy: gateway session -> *legacyStream
}

type idEntry struct {
	orig    json.RawMessage
	session string
	at      time.Time
}

var (
	maxIDs = 10000
	idTTL  = 10 * time.Minute
)

// putID records a gateway id; false when maxIDs requests are already in flight (the request is refused, never an
// older entry evicted: an evicted entry's answer would be dropped).
func (rp *Remote) putID(gid string, orig json.RawMessage, session string) bool {
	rp.idsMu.Lock()
	defer rp.idsMu.Unlock()
	if rp.ids == nil {
		rp.ids = map[string]idEntry{}
	}
	if len(rp.ids) >= maxIDs {
		now := time.Now()
		for k, e := range rp.ids {
			if now.Sub(e.at) > idTTL {
				rp.dropLocked(k)
			}
		}
		if len(rp.ids) >= maxIDs {
			return false
		}
	}
	rp.ids[gid] = idEntry{orig: orig, session: session, at: time.Now()}
	return true
}

// takeID removes a gateway id; ok is false when it is unknown or expired.
func (rp *Remote) takeID(gid string) (json.RawMessage, bool) {
	rp.idsMu.Lock()
	defer rp.idsMu.Unlock()
	e, ok := rp.ids[gid]
	if !ok {
		return nil, false
	}
	rp.dropLocked(gid)
	if time.Since(e.at) > idTTL {
		return nil, false
	}
	return e.orig, true
}

// knownID reports whether a gateway id is still in flight (not answered, expired or dropped with its session).
func (rp *Remote) knownID(gid string) bool {
	rp.idsMu.Lock()
	defer rp.idsMu.Unlock()
	e, ok := rp.ids[gid]
	return ok && time.Since(e.at) <= idTTL
}

// dropSession forgets every id of one session.
func (rp *Remote) dropSession(session string) {
	if session == "" {
		return
	}
	rp.idsMu.Lock()
	defer rp.idsMu.Unlock()
	for k, e := range rp.ids {
		if e.session == session {
			rp.dropLocked(k)
		}
	}
}

func (rp *Remote) dropLocked(gid string) {
	delete(rp.ids, gid)
	key, _ := json.Marshal(gid)
	rp.Guard.forget(string(key))
}

const (
	maxBody     = 4 << 20  // one client message
	maxUpstream = 32 << 20 // one upstream JSON answer (same bound as the stdio scanner)
	idPrefix    = "hfg-"
)

// forwarded are the client headers the upstream may see; nothing else (cookies, client auth) is passed on.
var forwarded = []string{"Accept", "Content-Type", "Mcp-Session-Id", "Mcp-Protocol-Version", "Last-Event-Id"}

func (rp *Remote) client() *http.Client {
	if rp.Client != nil {
		return rp.Client
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = 30 * time.Second
	// a redirect could carry the upstream credential to another host
	rp.Client = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return rp.Client
}

func jsonError(w http.ResponseWriter, status, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(rpcError(nil, code, message))
}

func (rp *Remote) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if rp.initOnce.Do(func() { rp.initErr = rp.Guard.Init() }); rp.initErr != nil {
		jsonError(w, http.StatusInternalServerError, -32603, "Holdfast gateway: "+rp.initErr.Error())
		return
	}
	if o := r.Header.Get("Origin"); o != "" && !slices.Contains(rp.AllowedOrigins, o) {
		rp.Guard.audit("request.refused", map[string]any{"reason": "origin not allowed", "origin": o})
		jsonError(w, http.StatusForbidden, -32600, "Holdfast gateway: origin not allowed")
		return
	}
	if rp.Token != "" && !rp.PassthroughAuth {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(rp.Token)) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			jsonError(w, http.StatusUnauthorized, -32600, "Holdfast gateway: missing or wrong bearer token")
			return
		}
	}
	switch {
	case rp.Legacy && r.Method == http.MethodGet:
		rp.legacyStream(w, r)
	case rp.Legacy && r.Method == http.MethodPost:
		rp.legacyPost(w, r)
	case !rp.Legacy && r.Method == http.MethodPost:
		rp.post(w, r)
	case !rp.Legacy && (r.Method == http.MethodGet || r.Method == http.MethodDelete):
		if r.Method == http.MethodDelete {
			defer rp.dropSession(r.Header.Get("Mcp-Session-Id"))
		}
		rp.forward(w, r, r.Method, rp.Upstream.String(), nil)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		jsonError(w, http.StatusMethodNotAllowed, -32600, "method not allowed")
	}
}

// fromClient checks one client message. A request gets a gateway-unique id first, so the guard's bookkeeping cannot
// mix up two sessions that both use id 1; answers get the client's id back (restore).
func (rp *Remote) fromClient(body []byte, session string) (out, refusal []byte) {
	body = bytes.TrimSpace(body)
	var m map[string]json.RawMessage
	if json.Unmarshal(body, &m) == nil && len(m["id"]) > 0 && string(m["id"]) != "null" && len(m["method"]) > 0 {
		gid := idPrefix + strconv.FormatUint(rp.seq.Add(1), 36)
		if !rp.putID(gid, m["id"], session) {
			rp.Guard.audit("request.refused", map[string]any{"reason": "too many requests in flight"})
			return nil, rpcError(m["id"], -32603, "Holdfast gateway: too many requests in flight")
		}
		m["id"], _ = json.Marshal(gid)
		body, _ = json.Marshal(m)
	}
	out, refusal = rp.Guard.fromClient(body)
	if refusal != nil {
		return nil, rp.restore(refusal)
	}
	return out, nil
}

// restore gives an answer the id the client used. Messages that are not answers to a gateway id pass unchanged.
func (rp *Remote) restore(b []byte) []byte {
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil {
		return b
	}
	var id string
	if json.Unmarshal(m["id"], &id) != nil || !strings.HasPrefix(id, idPrefix) || len(m["method"]) > 0 {
		return b
	}
	orig, ok := rp.takeID(id)
	if !ok {
		return b
	}
	m["id"] = orig
	out, _ := json.Marshal(m)
	return out
}

// fromServer checks one server message (a batch element by element) and restores client ids. nil: drop it.
func (rp *Remote) fromServer(b []byte) []byte {
	if rp.staleAnswer(b) {
		rp.Guard.audit("response.dropped", map[string]any{"reason": "answer to an unknown or expired gateway id"})
		return nil
	}
	out := rp.Guard.fromServer(b)
	if len(out) == 0 {
		return nil
	}
	if out[0] == '[' {
		var batch []json.RawMessage
		_ = json.Unmarshal(out, &batch)
		for i := range batch {
			batch[i] = rp.restore(batch[i])
		}
		out, _ = json.Marshal(batch)
		return out
	}
	return rp.restore(out)
}

// staleAnswer reports an answer (or a batch holding one) to a gateway id that is no longer in flight. The guard
// would pass it unchecked (it no longer knows what was asked), so it is dropped instead.
func (rp *Remote) staleAnswer(b []byte) bool {
	b = bytes.TrimSpace(b)
	msgs := []json.RawMessage{b}
	if len(b) > 0 && b[0] == '[' {
		msgs = nil
		_ = json.Unmarshal(b, &msgs)
	}
	for _, raw := range msgs {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		var id string
		if json.Unmarshal(raw, &m) == nil && m.Method == "" && json.Unmarshal(m.ID, &id) == nil &&
			strings.HasPrefix(id, idPrefix) && !rp.knownID(id) {
			return true
		}
	}
	return false
}

func readBody(r *http.Request, w http.ResponseWriter) ([]byte, bool) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		jsonError(w, http.StatusRequestEntityTooLarge, -32600, "Holdfast gateway: message too large or unreadable")
		return nil, false
	}
	return b, true
}

func (rp *Remote) post(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(r, w)
	if !ok {
		return
	}
	out, refusal := rp.fromClient(body, r.Header.Get("Mcp-Session-Id"))
	switch {
	case refusal != nil:
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(refusal)
	case out == nil: // a dropped notification: answer as the server would have
		w.WriteHeader(http.StatusAccepted)
	default:
		rp.forward(w, r, http.MethodPost, rp.Upstream.String(), out)
	}
}

// forward sends one request upstream and relays the answer through the guard: a JSON body as one message, an SSE
// stream event by event. Other answers (202, errors) pass with their status and a bounded body.
func (rp *Remote) forward(w http.ResponseWriter, r *http.Request, method, target string, body []byte) {
	// target is the configured upstream, or the legacy message URL checked to be on the upstream's origin
	req, err := http.NewRequestWithContext(r.Context(), method, target, bytes.NewReader(body)) //nolint:gosec // G704: see above
	if err != nil {
		jsonError(w, http.StatusBadGateway, -32603, "Holdfast gateway: bad upstream request")
		return
	}
	if body == nil {
		req.Body, req.ContentLength = http.NoBody, 0
	}
	for _, h := range forwarded {
		if v := r.Header.Get(h); v != "" {
			req.Header.Set(h, v)
		}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		if req.Header.Get("Accept") == "" {
			req.Header.Set("Accept", "application/json, text/event-stream")
		}
	}
	for k, vs := range rp.UpstreamHeader {
		req.Header[k] = vs
	}
	if rp.PassthroughAuth && r.Header.Get("Authorization") != "" {
		req.Header.Set("Authorization", r.Header.Get("Authorization"))
	}
	resp, err := rp.client().Do(req) //nolint:gosec // G704: the upstream the operator configured
	if err != nil {
		rp.Guard.audit("upstream.error", map[string]any{"error": err.Error()})
		jsonError(w, http.StatusBadGateway, -32603, "Holdfast gateway: upstream unreachable")
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		w.Header().Set("Mcp-Session-Id", sid)
	}
	ct := resp.Header.Get("Content-Type")
	switch {
	case strings.HasPrefix(ct, "text/event-stream"):
		rp.pipeSSE(r.Context(), w, resp.Body, nil, nil)
	case strings.HasPrefix(ct, "application/json") && resp.StatusCode < 300:
		b, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstream+1))
		if err != nil || len(b) > maxUpstream {
			jsonError(w, http.StatusBadGateway, -32603, "Holdfast gateway: upstream answer too large or unreadable")
			return
		}
		out := rp.fromServer(b)
		if out == nil {
			jsonError(w, http.StatusBadGateway, -32603, "Holdfast gateway: upstream answer withheld")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(out)
	default:
		// 202 Accepted, 404 (session expired), 405, errors: status and a short body only; a JSON error body is
		// passed through the guard like any message
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		if strings.HasPrefix(ct, "application/json") && len(bytes.TrimSpace(b)) > 0 {
			b = rp.fromServer(b)
			w.Header().Set("Content-Type", "application/json")
		} else if len(b) > 0 {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(b)
	}
}

type sseEvent struct {
	id, event, retry string
	data             []string
	comment          bool
}

// readSSE parses an event stream (WHATWG server-sent events) and sends each event to out until the body ends.
func readSSE(body io.Reader, out chan<- sseEvent) error {
	defer close(out)
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 64<<10), maxUpstream)
	var ev sseEvent
	pending := false
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			if pending {
				out <- ev
			}
			ev, pending = sseEvent{}, false
			continue
		}
		if strings.HasPrefix(line, ":") {
			out <- sseEvent{comment: true} // keep-alive; the text is not passed on
			continue
		}
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimPrefix(value, " ")
		pending = true
		switch field {
		case "id":
			ev.id = value
		case "event":
			ev.event = value
		case "retry":
			ev.retry = value
		case "data":
			ev.data = append(ev.data, value)
		}
	}
	if pending {
		out <- ev
	}
	return sc.Err()
}

// clean keeps an SSE field value on one line, so an upstream cannot inject fields into the client's stream.
func clean(s string) string { return strings.NewReplacer("\r", "", "\n", "").Replace(s) }

func writeEvent(w io.Writer, ev sseEvent, data string) {
	var b strings.Builder
	if ev.id != "" {
		b.WriteString("id: " + clean(ev.id) + "\n")
	}
	if ev.event != "" {
		b.WriteString("event: " + clean(ev.event) + "\n")
	}
	if _, err := strconv.Atoi(ev.retry); err == nil {
		b.WriteString("retry: " + ev.retry + "\n")
	}
	b.WriteString("data: " + clean(data) + "\n\n")
	_, _ = io.WriteString(w, b.String())
}

// pipeSSE relays an upstream event stream to the client, checking every message event. endpoint (legacy only)
// rewrites the "endpoint" event; inject delivers gateway messages (legacy refusals) on the same stream.
func (rp *Remote) pipeSSE(ctx context.Context, w http.ResponseWriter, body io.Reader, endpoint func(string) (string, bool), inject <-chan []byte) {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	fl, _ := w.(http.Flusher)
	flush := func() {
		if fl != nil {
			fl.Flush()
		}
	}
	flush()
	events := make(chan sseEvent, 16)
	go func() {
		if err := readSSE(body, events); err != nil && ctx.Err() == nil {
			rp.Guard.audit("upstream.error", map[string]any{"error": "event stream: " + err.Error()})
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case b := <-inject:
			writeEvent(w, sseEvent{event: "message"}, string(b))
			flush()
		case ev, ok := <-events:
			if !ok {
				return
			}
			switch {
			case ev.comment:
				_, _ = io.WriteString(w, ":\n\n")
			case ev.event == "endpoint" && endpoint != nil:
				u, ok := endpoint(strings.Join(ev.data, "\n"))
				if !ok {
					rp.Guard.audit("upstream.error", map[string]any{"error": "endpoint event names another origin"})
					return
				}
				writeEvent(w, ev, u)
			case len(ev.data) == 0 || strings.TrimSpace(strings.Join(ev.data, "")) == "":
				writeEvent(w, ev, "") // priming event: keep the id so the client can resume
			default:
				out := rp.fromServer([]byte(strings.Join(ev.data, "\n")))
				if out == nil {
					writeEvent(w, sseEvent{id: ev.id}, "") // dropped: the id still advances the client's cursor
				} else {
					writeEvent(w, ev, string(out))
				}
			}
			flush()
		}
	}
}

// --- legacy HTTP+SSE (2024-11-05) ---

type legacyStream struct {
	post   atomic.Pointer[string] // the upstream message URL from the endpoint event
	inject chan []byte            // refusals for the client, delivered on its stream
}

func (rp *Remote) legacyStream(w http.ResponseWriter, r *http.Request) {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, rp.Upstream.String(), http.NoBody)
	if err != nil {
		jsonError(w, http.StatusBadGateway, -32603, "Holdfast gateway: bad upstream request")
		return
	}
	req.Header.Set("Accept", "text/event-stream")
	for k, vs := range rp.UpstreamHeader {
		req.Header[k] = vs
	}
	if rp.PassthroughAuth && r.Header.Get("Authorization") != "" {
		req.Header.Set("Authorization", r.Header.Get("Authorization"))
	}
	resp, err := rp.client().Do(req)
	if err != nil {
		jsonError(w, http.StatusBadGateway, -32603, "Holdfast gateway: upstream unreachable")
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		jsonError(w, http.StatusBadGateway, -32603, fmt.Sprintf("Holdfast gateway: upstream answered %d without an event stream", resp.StatusCode))
		return
	}
	var key [16]byte
	_, _ = rand.Read(key[:])
	sid := hex.EncodeToString(key[:])
	st := &legacyStream{inject: make(chan []byte, 8)}
	rp.streams.Store(sid, st)
	defer rp.streams.Delete(sid)
	defer rp.dropSession(sid)
	endpoint := func(data string) (string, bool) {
		u, err := rp.Upstream.Parse(strings.TrimSpace(data))
		// the message URL must stay on the upstream's origin: anything else would make the gateway post (with its
		// credential) wherever the server says
		if err != nil || u.Scheme != rp.Upstream.Scheme || u.Host != rp.Upstream.Host {
			return "", false
		}
		post := u.String()
		st.post.Store(&post)
		self := url.URL{Path: r.URL.Path, RawQuery: url.Values{"hf_session": {sid}}.Encode()}
		return self.String(), true
	}
	rp.pipeSSE(r.Context(), w, resp.Body, endpoint, st.inject)
}

func (rp *Remote) legacyPost(w http.ResponseWriter, r *http.Request) {
	v, ok := rp.streams.Load(r.URL.Query().Get("hf_session"))
	if !ok || v.(*legacyStream).post.Load() == nil {
		jsonError(w, http.StatusNotFound, -32600, "Holdfast gateway: unknown session: open the event stream first")
		return
	}
	st := v.(*legacyStream)
	body, ok := readBody(r, w)
	if !ok {
		return
	}
	out, refusal := rp.fromClient(body, r.URL.Query().Get("hf_session"))
	if refusal != nil {
		select {
		case st.inject <- refusal:
		default:
			jsonError(w, http.StatusServiceUnavailable, -32603, "Holdfast gateway: client stream is not reading")
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if out == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	rp.forward(w, r, http.MethodPost, *st.post.Load(), out)
}

// ErrInsecureUpstream is returned by CheckUpstream for a plain-HTTP upstream that is not on loopback.
var ErrInsecureUpstream = errors.New("upstream must use https (plain http only for localhost)")

// CheckUpstream refuses a plain-HTTP upstream off loopback: the gateway's credential would cross the network in clear.
func CheckUpstream(u *url.URL) error {
	switch {
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"):
		return nil
	case u.Scheme == "http":
		return ErrInsecureUpstream
	}
	return fmt.Errorf("upstream scheme %q: want https", u.Scheme)
}
