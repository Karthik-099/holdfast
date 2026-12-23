package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/mcpserver"
)

// The remote MCP server: Streamable HTTP (MCP 2025-06-18) at POST /mcp, stateless, JSON responses only.
//
// Every tools/call runs the shared control-plane tool table (mcpserver.RemoteTools) against this server's own
// REST handlers, in process, with the caller's bearer token: authentication, roles, token scopes, team scope and
// row-level security are the REST API's, not a second implementation. A read-only ("read" scope) token can read
// and nothing else; request_run only ever creates runs awaiting a person's approval.

const (
	mcpRatePerMinute = 240     // JSON-RPC messages per token per minute
	mcpMaxBody       = 1 << 20 // one JSON-RPC message; tool arguments are small
)

// mcpForward are the request headers an in-process REST call keeps: the credential, the proxy hops the token's
// IP allow-list is checked against, and the team the caller picked. Cookies never pass: /mcp is bearer-only.
var mcpForward = []string{"Authorization", "X-Forwarded-For", "X-Forwarded-Proto", "X-Holdfast-Team", "User-Agent"}

func (s *Server) mcpHandler(api http.Handler) http.HandlerFunc {
	lim := newLimiter(s.DB, "mcp-token", mcpRatePerMinute, time.Minute)
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.mcpOriginOK(r) { // DNS rebinding: a browser page must not reach /mcp through a rebound name
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
		if bearer(r) == "" {
			s.mcpUnauthorized(w, r, "")
			return
		}
		p, err := s.authenticate(r)
		if err == nil && p.Kind != "api" { // a console session cookie's token is not for assistants
			err = errf(http.StatusUnauthorized, "use an API token")
		}
		if ae := (*apiError)(nil); errors.As(err, &ae) && ae.Code == http.StatusUnauthorized {
			s.mcpUnauthorized(w, r, ae.Msg)
			return
		} else if err != nil {
			s.writeErr(w, r, err)
			return
		}
		if ok, err := lim.allow(r.Context(), p.TokenID); err != nil {
			s.writeErr(w, r, err)
			return
		} else if !ok {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		if v := r.Header.Get("MCP-Protocol-Version"); v != "" && !slices.Contains(mcpserver.ProtocolVersions, v) {
			http.Error(w, "unsupported MCP-Protocol-Version", http.StatusBadRequest)
			return
		}
		if a := r.Header.Get("Accept"); a != "" && !strings.Contains(a, "application/json") && !strings.Contains(a, "*/*") {
			http.Error(w, "this server answers application/json", http.StatusNotAcceptable)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(min(s.Cfg.HTTP.MaxBodyBytes, mcpMaxBody))))
		if err != nil {
			http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
			return
		}
		var msg struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		switch b := bytes.TrimSpace(body); {
		case len(b) > 0 && b[0] == '[':
			mcpReply(w, http.StatusBadRequest, nil, nil, &mcpserver.RPCError{Code: -32600, Message: "batch requests are not supported"})
			return
		case json.Unmarshal(b, &msg) != nil:
			mcpReply(w, http.StatusBadRequest, nil, nil, &mcpserver.RPCError{Code: -32700, Message: "parse error"})
			return
		}
		if msg.JSONRPC != "2.0" || string(msg.ID) == "null" {
			mcpReply(w, http.StatusBadRequest, nil, nil, &mcpserver.RPCError{Code: -32600, Message: "invalid request"})
			return
		}
		if len(msg.ID) == 0 || msg.Method == "" { // a notification, or a response to us: accepted, nothing to say
			w.WriteHeader(http.StatusAccepted)
			return
		}
		d := &mcpserver.Dispatcher{Tools: mcpserver.RemoteTools(s.mcpCaller(api, r)), OnCall: func(ctx context.Context, t *mcpserver.Tool, failed bool) {
			// the tool and who called it, never the arguments: they can carry change references or names
			if err := s.DB.InOrg(ctx, p.OrgID, func(tx pgx.Tx) error {
				return audit(ctx, tx, p.OrgID, p.Email, "mcp.tool_call", "mcp/"+t.Name,
					map[string]any{"tool": t.Name, "write": t.Write, "failed": failed, "token_id": p.TokenID})
			}); err != nil {
				s.Log.Error("audit mcp tool call", "tool", t.Name, "err", err)
			}
		}}
		res, rerr := d.Handle(r.Context(), msg.Method, msg.Params)
		mcpReply(w, http.StatusOK, msg.ID, res, rerr)
	}
}

func mcpReply(w http.ResponseWriter, code int, id json.RawMessage, res any, rerr *mcpserver.RPCError) {
	if id == nil {
		id = json.RawMessage("null")
	}
	out := map[string]any{"jsonrpc": "2.0", "id": id}
	if rerr != nil {
		out["error"] = rerr
	} else {
		out["result"] = res
	}
	w.Header().Set("Cache-Control", "no-store")
	_ = writeJSON(w, code, out)
}

// mcpCaller dispatches a tool's REST call to api in process, as the MCP request's own principal.
func (s *Server) mcpCaller(api http.Handler, orig *http.Request) mcpserver.Caller {
	return func(ctx context.Context, method, path string, body any) (int, []byte, error) {
		var rd io.Reader = http.NoBody
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				return 0, nil, err
			}
			rd = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(ctx, method, path, rd)
		if err != nil {
			return 0, nil, err
		}
		req.RemoteAddr, req.TLS, req.Host = orig.RemoteAddr, orig.TLS, orig.Host
		for _, h := range mcpForward {
			if v := orig.Header.Values(h); len(v) > 0 {
				req.Header[h] = v
			}
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rec := httptest.NewRecorder()
		api.ServeHTTP(rec, req)
		return rec.Code, rec.Body.Bytes(), nil
	}
}

// mcpOriginOK: native MCP clients send no Origin; a browser always does, and then it must be the console's own
// public URL. With no http.public_url configured, every browser origin is refused.
func (s *Server) mcpOriginOK(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	a, err1 := url.Parse(o)
	b, err2 := url.Parse(s.Cfg.HTTP.PublicURL)
	return err1 == nil && err2 == nil && s.Cfg.HTTP.PublicURL != "" && a.Host != "" &&
		strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func (s *Server) mcpBase(r *http.Request) string {
	if u := strings.TrimRight(s.Cfg.HTTP.PublicURL, "/"); u != "" {
		return u
	}
	scheme := "http"
	if s.secure(r) {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (s *Server) mcpUnauthorized(w http.ResponseWriter, r *http.Request, msg string) {
	v := `Bearer resource_metadata="` + s.mcpBase(r) + `/.well-known/oauth-protected-resource"`
	if msg != "" {
		v += `, error="invalid_token"`
	}
	w.Header().Set("WWW-Authenticate", v)
	_ = writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "a Holdfast API token is required: Authorization: Bearer <token>"})
}

// mcpResourceMetadata is OAuth 2.0 Protected Resource Metadata (RFC 9728) for /mcp. Holdfast is not an OAuth
// authorization server and its SSO issuer does not mint tokens this API accepts, so no authorization_servers
// are named: clients send a Holdfast API token as a bearer header (Settings → AI assistants).
func (s *Server) mcpResourceMetadata(w http.ResponseWriter, r *http.Request) error {
	if s.Cfg.HTTP.PublicURL != "" { // otherwise the answer names the request's Host, which no cache may keep
		w.Header().Set("Cache-Control", "public, max-age=3600")
	}
	return writeJSON(w, http.StatusOK, map[string]any{
		"resource": s.mcpBase(r) + "/mcp", "resource_name": "Holdfast",
		"bearer_methods_supported": []string{"header"}, "scopes_supported": config.TokenScopes,
		"resource_documentation": "https://holdfast.karthikkpoojar.workers.dev/docs/mcp-server/",
	})
}
