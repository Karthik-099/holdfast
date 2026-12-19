package server

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// Removing a security key, switching four-eyes off and minting a long-lived API token from a browser session all
// need a fresh proof once the sign-in is older than the step-up window.
func TestStepUpSensitiveSettings(t *testing.T) {
	e := killswitchServer(t)
	admin, ctx := e.admin, context.Background()
	e.sql(t, `UPDATE tokens SET created_at = now() - interval '1 hour' WHERE kind='session'`) // an old sign-in
	pw := map[string]string{"password": adminPW}

	// API tokens: up to 30 days needs nothing, longer needs step-up
	admin.must("POST", "/api/v1/tokens", map[string]any{"name": "short", "days": 30}, nil)
	if code := admin.do("POST", "/api/v1/tokens", map[string]any{"name": "long", "days": 90}, nil); code != 403 {
		t.Fatalf("90-day token without step-up: %d", code)
	}
	if code := admin.do("POST", "/api/v1/tokens", map[string]any{"name": "long", "days": 90, "step_up": map[string]string{"password": "wrong-password-123"}}, nil); code != 403 {
		t.Fatalf("90-day token with a wrong password: %d", code)
	}
	admin.must("POST", "/api/v1/tokens", map[string]any{"name": "long", "days": 90, "step_up": pw}, nil)

	// four-eyes: on needs nothing, off needs step-up, and the password never reaches the audit log
	admin.must("PATCH", "/api/v1/org", map[string]any{"four_eyes": true}, nil)
	if code := admin.do("PATCH", "/api/v1/org", map[string]any{"four_eyes": false}, nil); code != 403 {
		t.Fatalf("four-eyes off without step-up: %d", code)
	}
	admin.must("PATCH", "/api/v1/org", map[string]any{"four_eyes": false, "step_up": pw}, nil)
	if n := e.count(t, `SELECT count(*) FROM audit_log WHERE action='org.update' AND detail::text LIKE '%'||$1||'%'`, adminPW); n != 0 {
		t.Fatal("step-up password written to the audit log")
	}

	// security keys
	var key string
	if err := e.s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO webauthn_credentials (org_id, user_id, name, credential_id, public_key, alg)
			SELECT org_id, id, 'yubikey', 'cred-1', 'spki', -7 FROM users WHERE email='admin@acme.test' RETURNING id::text`).Scan(&key)
	}); err != nil {
		t.Fatal(err)
	}
	if code := admin.do("DELETE", "/api/v1/webauthn/credentials/"+key, nil, nil); code != 403 {
		t.Fatalf("key removed without step-up: %d", code)
	}
	admin.must("DELETE", "/api/v1/webauthn/credentials/"+key, map[string]any{"step_up": pw}, nil)
	if n := e.count(t, `SELECT count(*) FROM webauthn_credentials`); n != 0 {
		t.Fatalf("key not removed: %d", n)
	}

	// an API token is never a fresh sign-in, so a fresh browser session is the only implicit proof
	fresh := newClient(t, e.ts.URL)
	fresh.login("admin2@acme.test", adminPW)
	fresh.must("PATCH", "/api/v1/org", map[string]any{"four_eyes": true}, nil)
	fresh.must("PATCH", "/api/v1/org", map[string]any{"four_eyes": false}, nil)
	if !strings.HasPrefix(errStepUp.Error(), "step-up required") {
		t.Fatal("the console keys its prompt on this prefix")
	}
}
