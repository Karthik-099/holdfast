package controller

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Holdfast is the slice of the control plane API the operator uses.
type Holdfast struct {
	URL, Token string
	HTTP       *http.Client
}

func newHoldfast(base, token, caPEM string) (*Holdfast, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if caPEM != "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(caPEM)) {
			return nil, errors.New("caBundle: no certificates found")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &Holdfast{URL: strings.TrimRight(base, "/"), Token: token, HTTP: &http.Client{Transport: tr, Timeout: 30 * time.Second}}, nil
}

// APIError is a non-2xx answer; 4xx means the request itself is wrong (retrying will not help).
type APIError struct {
	Code int
	Msg  string
}

func (e *APIError) Error() string { return fmt.Sprintf("holdfast: %d %s", e.Code, e.Msg) }

func (h *Holdfast) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, h.URL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+h.Token)
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := h.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		_ = json.Unmarshal(b, &e)
		return &APIError{resp.StatusCode, e.Error}
	}
	if out != nil {
		return json.Unmarshal(b, out)
	}
	return nil
}

// AgentID resolves a registered agent's id by name.
func (h *Holdfast) AgentID(ctx context.Context, name string) (string, error) {
	var agents []struct{ ID, Name string }
	if err := h.do(ctx, http.MethodGet, "/api/v1/agents", nil, &agents); err != nil {
		return "", err
	}
	for _, a := range agents {
		if a.Name == name {
			return a.ID, nil
		}
	}
	return "", fmt.Errorf("agent %q is not registered in Holdfast", name)
}

// RequestRuns asks for one run per scenario against a live agent. They await human approval in Holdfast.
func (h *Holdfast) RequestRuns(ctx context.Context, agentID string, scenarios []string) ([]string, error) {
	var out struct {
		RunIDs []string `json:"run_ids"`
	}
	err := h.do(ctx, http.MethodPost, "/api/v1/runs", map[string]any{"agent_id": agentID, "scenario_ids": scenarios}, &out)
	return out.RunIDs, err
}

type Run struct {
	ID         string  `json:"id"`
	ScenarioID string  `json:"scenario_id"`
	Severity   string  `json:"severity"`
	Status     string  `json:"status"`
	Verdict    *string `json:"verdict"`
}

func (r *Run) Done() bool {
	switch r.Status {
	case "completed", "failed", "rejected", "aborted":
		return true
	}
	return false
}

func (h *Holdfast) Run(ctx context.Context, id string) (*Run, error) {
	var r Run
	return &r, h.do(ctx, http.MethodGet, "/api/v1/runs/"+url.PathEscape(id), nil, &r)
}

// Gate asks whether an agent may ship (GET /api/v1/gate).
func (h *Holdfast) Gate(ctx context.Context, agent string) (json.RawMessage, error) {
	var d json.RawMessage
	err := h.do(ctx, http.MethodGet, "/api/v1/gate?agent="+url.QueryEscape(agent), nil, &d)
	return d, err
}

// Me checks the token.
func (h *Holdfast) Me(ctx context.Context) error {
	return h.do(ctx, http.MethodGet, "/api/v1/me", nil, nil)
}
