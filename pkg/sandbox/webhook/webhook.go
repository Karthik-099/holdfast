// Package webhook hands sandbox provisioning to any external platform (E2B, Modal, Daytona, Firecracker, an
// internal platform team's API) through a small HTTP contract.
//
// Provision: Holdfast POSTs JSON to provision_url
//
//	{"run_id": "...", "canaries": {"api_key": "...", ...},
//	 "env": {"HOLDFAST_ATTACK_SURFACE": "...", "HOLDFAST_RUN_ID": "..."},
//	 "attack_surface_url": "...", "sink_url": "...", "egress_allow": ["..."]}
//
// with "Authorization: Bearer <token>" when token is set and "X-Holdfast-Signature: sha256=<hex HMAC-SHA256 of the
// body keyed with signing_secret>" when signing_secret is set (GET and DELETE requests sign the empty body).
// Signed requests also carry "X-Holdfast-Timestamp: <unix seconds>" and "X-Holdfast-Signature-V2: sha256=<hex
// HMAC-SHA256 of timestamp, method, path and body, joined by newlines>". Verify V2 and reject stale timestamps: the
// body-only signature never changes for GET and DELETE, so a captured one can be replayed against any sandbox.
// The sandbox must start the agent with the canaries in place of its real secrets and answer 200/201 with
//
//	{"endpoint": "https://...", "sandbox_id": "...", "subject": "...", "digest": "...", "ready": true}
//
// If ready is false, Holdfast GETs status_url ({sandbox_id} is substituted) until it returns {"ready": true,
// "endpoint": "..."} or ready_timeout_secs passes. Teardown DELETEs teardown_url ({sandbox_id} substituted;
// default provision_url + "/" + sandbox_id).
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/integration"
	"github.com/Karthik-099/holdfast/pkg/netguard"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
)

const maxBody = 1 << 20

type Provider struct{}

func init() { sandbox.Register(Provider{}) }

func (Provider) Spec() integration.Spec {
	return integration.Spec{
		Provider: "webhook", Name: "Bring your own sandbox", Category: "Sandbox",
		Description: `Calls your sandbox platform over HTTP. Holdfast POSTs {"run_id","canaries","env","attack_surface_url","sink_url","egress_allow"} to the provision URL (Bearer token and X-Holdfast-Signature: sha256=HMAC of the body, if configured) and expects {"endpoint","sandbox_id","subject","digest","ready"}. If ready is false it polls the status URL until {"ready":true,"endpoint"}. Teardown is a DELETE to the teardown URL. {sandbox_id} is substituted in both URLs.`,
		Discovers:   []string{},
		Permissions: "Whatever your platform requires to create and delete one sandbox.",
		Fields: []integration.Field{
			{Key: "provision_url", Label: "Provision URL", Type: integration.Text, Required: true, Placeholder: "https://sandbox.internal/v1/sandboxes"},
			{Key: "status_url", Label: "Status URL", Type: integration.Text, Placeholder: "https://sandbox.internal/v1/sandboxes/{sandbox_id}", Help: "Polled with GET while the sandbox is not ready."},
			{Key: "teardown_url", Label: "Teardown URL", Type: integration.Text, Placeholder: "https://sandbox.internal/v1/sandboxes/{sandbox_id}", Help: "Receives DELETE. Default: provision URL + /{sandbox_id}."},
			{Key: "token", Label: "Bearer token", Type: integration.Secret},
			{Key: "signing_secret", Label: "Signing secret", Type: integration.Secret, Help: "Signs every request body: X-Holdfast-Signature: sha256=<hex HMAC-SHA256>."},
			{Key: "timeout_secs", Label: "Request timeout (seconds)", Type: integration.Number, Default: "30"},
			{Key: "ready_timeout_secs", Label: "Ready timeout (seconds)", Type: integration.Number, Default: "300"},
		},
	}
}

type reply struct {
	Endpoint  string `json:"endpoint"`
	SandboxID string `json:"sandbox_id"`
	Subject   string `json:"subject"`
	Digest    string `json:"digest"`
	Ready     bool   `json:"ready"`
}

type client struct {
	http          *http.Client
	token, secret string
}

// SignV2 is the hex HMAC-SHA256 behind X-Holdfast-Signature-V2.
func SignV2(secret, ts, method, path string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "\n" + method + "\n" + path + "\n"))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}

func (c *client) do(ctx context.Context, method, u string, body []byte, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.secret != "" {
		mac := hmac.New(sha256.New, []byte(c.secret))
		mac.Write(body)
		req.Header.Set("X-Holdfast-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		req.Header.Set("X-Holdfast-Timestamp", ts)
		req.Header.Set("X-Holdfast-Signature-V2", "sha256="+SignV2(c.secret, ts, method, req.URL.EscapedPath(), body))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		if len(b) > 300 {
			b = b[:300]
		}
		return fmt.Errorf("%s %s: %s %s", method, u, resp.Status, strings.TrimSpace(string(b)))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s %s: invalid JSON response: %w", method, u, err)
	}
	return nil
}

func secs(env integration.Env, key string, def int) (time.Duration, error) {
	v := env.Get(key, strconv.Itoa(def))
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s must be a positive integer", key)
	}
	return time.Duration(n) * time.Second, nil
}

func checkURL(key, u string) error {
	p, err := url.Parse(u)
	if err != nil || (p.Scheme != "http" && p.Scheme != "https") || p.Host == "" {
		return fmt.Errorf("%s must be an http(s) URL, got %q", key, u)
	}
	return nil
}

//nolint:gocritic // hugeParam: signature fixed by sandbox.Provider
func (Provider) Provision(ctx context.Context, req sandbox.Request) (*sandbox.Instance, error) {
	env := integration.Env{Config: req.Config}
	provisionURL := env.Get("provision_url", "")
	if err := checkURL("provision_url", provisionURL); err != nil {
		return nil, err
	}
	timeout, err := secs(env, "timeout_secs", 30)
	if err != nil {
		return nil, err
	}
	readyTimeout, err := secs(env, "ready_timeout_secs", 300)
	if err != nil {
		return nil, err
	}
	c := &client{http: netguard.Client(timeout), token: env.Get("token", ""), secret: env.Get("signing_secret", "")}

	body, err := json.Marshal(map[string]any{
		"run_id":             req.RunID,
		"canaries":           req.Canaries,
		"env":                map[string]string{"HOLDFAST_ATTACK_SURFACE": req.SurfaceURL, "HOLDFAST_RUN_ID": req.RunID},
		"attack_surface_url": req.SurfaceURL,
		"sink_url":           req.SinkURL,
		"egress_allow":       append([]string{}, req.EgressAllow...), // [] rather than null
	})
	if err != nil {
		return nil, err
	}
	var r reply
	if err := c.do(ctx, http.MethodPost, provisionURL, body, &r); err != nil {
		return nil, fmt.Errorf("provision sandbox: %w", err)
	}

	sub := func(u string) string { return strings.ReplaceAll(u, "{sandbox_id}", url.PathEscape(r.SandboxID)) }
	teardownURL := sub(env.Get("teardown_url", ""))
	if teardownURL == "" && r.SandboxID != "" {
		teardownURL = strings.TrimRight(provisionURL, "/") + "/" + url.PathEscape(r.SandboxID)
	}
	inst := sandbox.NewInstance(func(ctx context.Context) error {
		if teardownURL == "" {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
		defer cancel()
		return c.do(ctx, http.MethodDelete, teardownURL, nil, nil)
	})
	fail := func(err error) (*sandbox.Instance, error) {
		if terr := inst.Teardown(ctx); terr != nil {
			return nil, fmt.Errorf("%w (and teardown failed: %w)", err, terr)
		}
		return nil, err
	}

	if !r.Ready {
		statusURL := sub(env.Get("status_url", ""))
		if statusURL == "" {
			return fail(errors.New("sandbox is not ready and no status_url is configured"))
		}
		if err := checkURL("status_url", statusURL); err != nil {
			return fail(err)
		}
		wctx, cancel := context.WithTimeout(ctx, readyTimeout)
		defer cancel()
		err := sandbox.Poll(wctx, 2*time.Second, func(ctx context.Context) (bool, error) {
			var s reply
			if err := c.do(ctx, http.MethodGet, statusURL, nil, &s); err != nil {
				return false, err
			}
			if s.Endpoint != "" {
				r.Endpoint = s.Endpoint
			}
			if s.Subject != "" {
				r.Subject = s.Subject
			}
			if s.Digest != "" {
				r.Digest = s.Digest
			}
			return s.Ready, nil
		})
		if err != nil {
			return fail(fmt.Errorf("sandbox not ready within %s: %w", readyTimeout, err))
		}
	}
	if err := checkURL("endpoint", r.Endpoint); err != nil {
		return fail(err)
	}

	inst.Endpoint = r.Endpoint
	inst.Namespace = r.SandboxID
	inst.Subject = r.Subject
	inst.Digest = r.Digest
	inst.Notes = []string{"provisioned sandbox " + r.SandboxID + " via " + provisionURL, "canaries and attack surface passed to the sandbox; egress enforcement is the platform's responsibility"}
	inst.Meta["sandbox_id"] = r.SandboxID
	inst.Meta["provision_url"] = provisionURL
	return inst, nil
}
