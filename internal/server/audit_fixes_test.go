package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Regression tests for the adversarial review: each case is an attack that used to work.
func TestReviewFixes(t *testing.T) {
	e := identityServer(t, nil)
	ctx := context.Background()

	// a team-bound token of an admin stays inside its team: no new org admins, no org-wide tokens
	team := e.team(t, "payments")
	var bound struct{ Token string }
	e.admin.must("POST", "/api/v1/tokens", map[string]any{"name": "team", "days": 1, "team_id": team}, &bound)
	bc := e.bearer(t, bound.Token)
	if code := bc.do("POST", "/api/v1/users", map[string]any{"email": "evil@acme.test", "name": "x", "password": adminPW, "role": "admin"}, nil); code != 403 {
		t.Fatalf("team-bound token created an admin: %d", code)
	}
	if code := bc.do("PUT", "/api/v1/identity/settings", map[string]any{}, nil); code != 403 {
		t.Fatalf("team-bound token reached identity settings: %d", code)
	}
	if code := bc.do("GET", "/api/v1/agents", nil, nil); code != 200 {
		t.Fatalf("team-bound token read: %d", code)
	}

	// a token minted with an API token never outlives it and keeps its address pin
	var short struct{ Token string }
	e.admin.must("POST", "/api/v1/tokens", map[string]any{"name": "short", "days": 1, "ip_allow": []string{"127.0.0.1"}}, &short)
	var long struct{ Token string }
	e.bearer(t, short.Token).must("POST", "/api/v1/tokens", map[string]any{"name": "long", "days": 365}, &long)
	var exp time.Time
	var ip []string
	e.sys(t, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT expires_at, ip_allow::text[] FROM tokens WHERE token_hash=$1`, HashToken(long.Token)).Scan(&exp, &ip)
	})
	if time.Until(exp) > 25*time.Hour || len(ip) != 1 || !strings.HasPrefix(ip[0], "127.0.0.1") {
		t.Fatalf("token from token: expires in %s, ip_allow %v", time.Until(exp), ip)
	}

	// re-pointing an agent at a new host needs its secrets again, so a hijacked session cannot exfiltrate them
	var ag struct{ ID string }
	e.admin.must("POST", "/api/v1/agents", map[string]any{"cluster_id": e.clus, "name": "bot", "adapter": "openai-compatible",
		"config": map[string]string{"base_url": "https://api.example.test/v1", "model": "m", "api_key": "sk-stored"}, "egress_allow": []string{}}, &ag)
	if code := e.admin.do("PATCH", "/api/v1/agents/"+ag.ID, map[string]any{"config": map[string]string{"base_url": "https://evil.example.test/v1"}}, nil); code != 400 {
		t.Fatalf("base_url change kept the stored key: %d", code)
	}
	e.admin.must("PATCH", "/api/v1/agents/"+ag.ID, map[string]any{"config": map[string]string{"base_url": "https://evil.example.test/v1", "api_key": "sk-new"}}, nil)

	// a session cookie write from a sibling subdomain (same site, not same origin) is refused
	req, _ := http.NewRequest("POST", e.ts.URL+"/api/v1/abort", nil)
	req.Header.Set("Sec-Fetch-Site", "same-site")
	resp, err := e.admin.http.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("cross-origin cookie POST: %d", resp.StatusCode)
	}

	// notifier hook URLs are credentials: listed by host only
	e.admin.must("POST", "/api/v1/notifiers", map[string]any{"name": "ops", "url": "https://hooks.example.com/services/T0/B0/secret"}, nil)
	var ns []Notifier
	e.admin.must("GET", "/api/v1/notifiers", nil, &ns)
	if len(ns) != 1 || strings.Contains(ns[0].URL, "secret") {
		t.Fatalf("notifier url returned: %+v", ns)
	}
}
