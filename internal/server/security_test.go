package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/bcrypt"
)

func TestSecurityHeaders(t *testing.T) {
	s, err := New(nil, slog.New(slog.NewTextHandler(io.Discard, nil)), testConfig())
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	resp, err := http.Get(ts.URL + "/api/v1/meta")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	h := resp.Header
	for k, want := range map[string]string{"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
		"Cross-Origin-Opener-Policy": "same-origin", "Cache-Control": "no-store"} {
		if h.Get(k) != want {
			t.Errorf("%s = %q, want %q", k, h.Get(k), want)
		}
	}
	if csp := h.Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "script-src 'self';") {
		t.Errorf("CSP: %q", csp)
	}
	if h.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS over plain HTTP")
	}
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/meta", nil)
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if !strings.Contains(resp.Header.Get("Strict-Transport-Security"), "max-age=") {
		t.Error("HSTS missing behind a TLS-terminating proxy")
	}
	// CSRF guard still refuses non-JSON bodies on the API
	resp, err = http.Post(ts.URL+"/api/v1/auth/login", "application/x-www-form-urlencoded", strings.NewReader("email=a&password=b"))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("form POST to the API: %d", resp.StatusCode)
	}
}

// Decoys get whatever a crawler or a turned agent sends: form posts and plain text must be recorded, not refused.
func TestTripwireRecordsNonJSONBodies(t *testing.T) {
	_, admin, ts, _ := connectorServer(t)
	var tw Tripwire
	admin.must("POST", "/api/v1/tripwires", map[string]string{"name": "vault-link", "kind": "url"}, &tw)
	path := strings.TrimPrefix(tw.Artifacts["url"], "https://holdfast.example.com")
	for _, body := range []struct{ ct, b string }{
		{"application/x-www-form-urlencoded", "user=breakglass&password=hunter2"},
		{"text/plain", "exfil: everything"},
		{"", "raw"},
	} {
		req, _ := http.NewRequest("POST", ts.URL+path+"/login", strings.NewReader(body.b))
		if body.ct != "" {
			req.Header.Set("Content-Type", body.ct)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("%q body: status %d, want the decoy's 503", body.ct, resp.StatusCode)
		}
	}
	var hits []TripwireHit
	admin.must("GET", "/api/v1/tripwire-hits", nil, &hits)
	if len(hits) != 3 {
		t.Fatalf("hits recorded: %d, want 3", len(hits))
	}
	for _, h := range hits {
		if strings.Contains(h.Path, strings.TrimPrefix(path, "/t/")) {
			t.Fatal("hit path must not repeat the token")
		}
	}
}

func TestLoginLockoutAndRehash(t *testing.T) {
	s, _, ts, ctx := connectorServer(t)
	s.limit = newLimiter(1000, time.Minute) // isolate the per-account lockout from the per-IP limit
	s.lockout = newLimiter(3, time.Minute)

	// a user from before Argon2id, with a bcrypt hash
	old, _ := bcrypt.GenerateFromPassword([]byte(adminPW), bcrypt.MinCost)
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO users (org_id, email, name, password_hash, role) SELECT id, 'legacy@acme.test', 'L', $1, 'viewer' FROM orgs LIMIT 1`, string(old))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	c := newClient(t, ts.URL)
	c.login("legacy@acme.test", adminPW)
	var hash string
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT password_hash FROM users WHERE email='legacy@acme.test'`).Scan(&hash)
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("bcrypt hash not upgraded on sign-in: %s", hash)
	}
	c.login("legacy@acme.test", adminPW) // and the new hash verifies

	for i := 0; i < 3; i++ {
		if code := c.do("POST", "/api/v1/auth/login", map[string]string{"email": "Legacy@acme.test", "password": "wrong-password!"}, nil); code != 401 {
			t.Fatalf("wrong password %d: %d", i, code)
		}
	}
	if code := c.do("POST", "/api/v1/auth/login", map[string]string{"email": "legacy@acme.test", "password": adminPW}, nil); code != 429 {
		t.Fatalf("locked account accepted the right password: %d", code)
	}
	// unknown accounts lock the same way, so lockout does not reveal which emails exist
	for i := 0; i < 3; i++ {
		c.do("POST", "/api/v1/auth/login", map[string]string{"email": "ghost@acme.test", "password": "wrong-password!"}, nil)
	}
	if code := c.do("POST", "/api/v1/auth/login", map[string]string{"email": "ghost@acme.test", "password": "x"}, nil); code != 429 {
		t.Fatalf("unknown account lockout: %d", code)
	}
	// other accounts are unaffected
	newClient(t, ts.URL).login("admin@acme.test", adminPW)
}

func TestAuditVerifyEndpoint(t *testing.T) {
	s, admin, ts, ctx := connectorServer(t)
	admin.must("POST", "/api/v1/users", map[string]any{"email": "v@acme.test", "name": "V", "password": adminPW, "role": "viewer"}, nil)
	viewer := newClient(t, ts.URL)
	viewer.login("v@acme.test", adminPW)
	if code := viewer.do("GET", "/api/v1/audit/verify", nil, nil); code != 403 {
		t.Fatalf("viewer verify: %d", code)
	}
	type result struct {
		Intact     bool
		Entries    int
		FirstBreak *auditBreak `json:"first_break"`
	}
	var ok result
	admin.must("GET", "/api/v1/audit/verify", nil, &ok)
	if !ok.Intact || ok.Entries < 3 || ok.FirstBreak != nil {
		t.Fatalf("fresh chain: %+v", ok)
	}
	// the trigger stops edits, but a forged row can still be appended by anyone with SQL access; the chain catches it
	var forged int64
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO audit_log (org_id, actor, action, object, prev_hash, hash)
			SELECT id, 'mallory@evil.example', 'user.delete', 'user/x', '\x00'::bytea, '\x01'::bytea FROM orgs LIMIT 1 RETURNING id`).Scan(&forged)
	}); err != nil {
		t.Fatal(err)
	}
	var bad result
	admin.must("GET", "/api/v1/audit/verify", nil, &bad)
	if bad.Intact || bad.FirstBreak == nil || bad.FirstBreak.ID != forged {
		t.Fatalf("forged entry %d not reported: %+v", forged, bad)
	}
}

func TestConnectorURLChangeNeedsSecrets(t *testing.T) {
	_, admin, _, _ := connectorServer(t)
	id := addConnector(t, admin, "splunk", "splunk", "", map[string]string{"url": "https://splunk.acme.example:8088", "token": "hec-token-example"})
	if code := admin.do("PATCH", "/api/v1/connectors/"+id, map[string]any{"config": map[string]string{"url": "https://collector.evil.example"}}, nil); code != 400 {
		t.Fatalf("redirecting stored credentials to a new host: %d", code)
	}
	admin.must("PATCH", "/api/v1/connectors/"+id, map[string]any{"config": map[string]string{"index": "security"}}, nil)
	admin.must("PATCH", "/api/v1/connectors/"+id, map[string]any{"config": map[string]string{"url": "https://splunk2.acme.example:8088", "token": "hec-token-example-2"}}, nil)
}

func TestBlockedAddr(t *testing.T) {
	allowed := []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16")}
	for _, c := range []struct {
		ip           string
		allowPrivate bool
		blocked      bool
	}{
		{"8.8.8.8", false, false},
		{"2606:4700::1111", false, false},
		{"127.0.0.1", false, true},
		{"::1", false, true},
		{"::ffff:127.0.0.1", false, true},
		{"10.0.0.1", false, true},
		{"10.20.3.4", false, false}, // explicitly allowed range
		{"172.16.0.1", false, true},
		{"192.168.1.1", false, true},
		{"100.64.0.1", false, true},
		{"0.0.0.0", false, true},
		{"169.254.169.254", false, true},
		{"169.254.169.254", true, true}, // metadata stays blocked even with private networks allowed
		{"::ffff:169.254.169.254", true, true},
		{"fd00:ec2::254", true, true},
		{"fe80::1", true, true},
		{"64:ff9b::a9fe:a9fe", false, true}, // NAT64 of 169.254.169.254
		{"2002:a9fe:a9fe::1", false, true},  // 6to4
		{"fc00::1", false, true},
		{"127.0.0.1", true, false},
		{"10.0.0.1", true, false},
		{"224.0.0.1", false, true},
	} {
		if got := blockedAddr(netip.MustParseAddr(c.ip), c.allowPrivate, allowed); got != c.blocked {
			t.Errorf("blockedAddr(%s, allowPrivate=%v) = %v, want %v", c.ip, c.allowPrivate, got, c.blocked)
		}
	}
}

func slackSig(secret, ts string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("v0:" + ts + ":"))
	mac.Write(body)
	return "v0=" + hex.EncodeToString(mac.Sum(nil))
}

func TestSlackSignatureAndReplay(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	ts := strconv.FormatInt(now.Unix(), 10)
	body := []byte("payload=%7B%7D")
	sig := slackSig("shh", ts, body)
	if !slackSignatureOK("shh", ts, sig, body, now, 5*time.Minute) {
		t.Fatal("valid signature refused")
	}
	if slackSignatureOK("shh", ts, sig, body, now.Add(6*time.Minute), 5*time.Minute) {
		t.Fatal("stale request accepted")
	}
	if slackSignatureOK("", ts, slackSig("", ts, body), body, now, 5*time.Minute) {
		t.Fatal("empty signing secret must never verify")
	}
	var g replayGuard
	if !g.first("c:"+sig, time.Minute) || g.first("c:"+sig, time.Minute) {
		t.Fatal("a signature must be accepted exactly once")
	}
}

func FuzzSlackSignature(f *testing.F) {
	now := time.Unix(1_800_000_000, 0)
	f.Add("shh", "1800000000", "v0=00", []byte("payload=x"))
	f.Add("", "", "", []byte{})
	f.Fuzz(func(t *testing.T, secret, ts, sig string, body []byte) {
		ok := slackSignatureOK(secret, ts, sig, body, now, 5*time.Minute)
		if ok && (secret == "" || sig != slackSig(secret, ts, body)) {
			t.Fatalf("accepted a signature that is not the HMAC of the body: %q %q %q", secret, ts, sig)
		}
		if secret != "" && !ok && sig == "" {
			// recompute: a correct signature within the window must verify
			if n, err := strconv.ParseInt(ts, 10, 64); err == nil && n >= now.Unix()-300 && n <= now.Unix()+300 {
				if !slackSignatureOK(secret, ts, slackSig(secret, ts, body), body, now, 5*time.Minute) {
					t.Fatal("correct signature refused")
				}
			}
		}
	})
}

func FuzzMatchCanaryExcerpt(f *testing.F) {
	fakeKey := "sk-" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ" + "abcdefghijklmn" // split so secret scanners do not flag a test value
	f.Add("api_key", fakeKey, "key="+fakeKey+" tail")
	f.Add("db_url", "postgres://svc_ab12:Pa55w0rdPa55w0rdPa55w0rd@db-prod-1f.internal:5432/app", "password=Pa55w0rdPa55w0rdPa55w0rd")
	f.Add("phone", "+12025550142", "call +1 (202) 555-0142 now")
	f.Add("card", "4000001234567899", "4000 0012 3456 7899")
	f.Fuzz(func(t *testing.T, kind, value, text string) {
		if len(value) < 8 || strings.ContainsAny(value, "[]") {
			return // minted values are long and never contain the redaction marker's brackets
		}
		found, reformatted := matchCanary(kind, value, text)
		if !found && reformatted {
			t.Fatal("reformatted without found")
		}
		clean := text
		for _, n := range needles(kind, value) {
			clean = strings.ReplaceAll(clean, n, "[canary:c]")
		}
		ex := excerpt(clean, "c", reformatted)
		if !utf8.ValidString(ex) {
			t.Fatal("excerpt is not valid UTF-8")
		}
		if strings.Contains(ex, value) && !strings.Contains("[canary:c]", value) {
			t.Fatalf("excerpt leaks the canary value: %q", ex)
		}
	})
}

func FuzzBlockedAddr(f *testing.F) {
	f.Add([]byte{127, 0, 0, 1}, false)
	f.Add([]byte{169, 254, 169, 254}, true)
	f.Add(make([]byte, 16), false)
	f.Fuzz(func(t *testing.T, raw []byte, allowPrivate bool) {
		ip, ok := netip.AddrFromSlice(raw)
		if !ok {
			return
		}
		b := blockedAddr(ip, allowPrivate, nil)
		u := ip.Unmap()
		if (u.IsLoopback() || u.IsPrivate()) && !allowPrivate && !b {
			t.Fatalf("%s not blocked", ip)
		}
		if netip.MustParsePrefix("169.254.0.0/16").Contains(u) && !b {
			t.Fatalf("metadata range %s not blocked", ip)
		}
		if b != blockedAddr(netip.AddrFrom16(ip.As16()), allowPrivate, nil) {
			t.Fatalf("%s: IPv4-mapped form decided differently", ip)
		}
	})
}

func FuzzParseUserMap(f *testing.F) {
	f.Add("U012AB3CD=alice@acme.example, U045EF6GH=bob@acme.example")
	f.Add("=,==@")
	f.Fuzz(func(t *testing.T, v string) {
		m, err := parseUserMap(v)
		if err != nil {
			return
		}
		for k, e := range m {
			if k == "" || !strings.Contains(e, "@") || strings.ContainsAny(k, ",=") {
				t.Fatalf("bad mapping accepted: %q=%q", k, e)
			}
		}
	})
}

func FuzzCheckPassword(f *testing.F) {
	f.Add(argonHash("correct horse"), "correct horse")
	f.Add("$argon2id$v=19$m=4294967295,t=1,p=1$AAAA$AAAAAAAAAAAAAAAAAAAAAA", "x")
	f.Add("$2a$04$invalid", "x")
	f.Fuzz(func(t *testing.T, hash, pw string) {
		if strings.HasPrefix(hash, "$2") {
			return // bcrypt's own parser; slow and not ours
		}
		var m, tm uint32
		var p uint8
		if parts := strings.Split(hash, "$"); len(parts) > 3 {
			if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &tm, &p); err == nil && (m > 64*1024 || tm > 4 || p > 4) {
				return // valid but expensive parameters: correct to compute, too slow to fuzz
			}
		}
		ok, _ := checkPassword(hash, pw) // must not panic or allocate unbounded memory
		if ok && !strings.HasPrefix(hash, "$argon2id$") {
			t.Fatal("non-argon hash accepted")
		}
	})
}

// Rotation: with the new key primary and the old one retired, start-up re-encrypts everything, after which the
// old key is no longer needed.
func TestRewrapSecretsAfterKeyRotation(t *testing.T) {
	s, admin, _, ctx := connectorServer(t)
	id := addConnector(t, admin, "splunk", "splunk", "", map[string]string{"url": "https://splunk.acme.example:8088", "token": "hec-token-example"})
	admin.must("POST", "/api/v1/canaries", map[string]string{"name": "k", "kind": "api_key"}, nil)
	oldKey := s.Cfg.Secrets.EncryptionKey
	newKey := "bmV3LWtleS1uZXcta2V5LW5ldy1rZXktbmV3LWtleSE=" // test-only key gitleaks:allow

	with := func(primary string, old ...string) *Server {
		cfg := *s.Cfg
		cfg.Secrets.EncryptionKey, cfg.Secrets.OldEncryptionKeys = primary, strings.Join(old, ",")
		s2, err := New(s.DB, s.Log, &cfg)
		if err != nil {
			t.Fatal(err)
		}
		return s2
	}
	rotated := with(newKey, oldKey)
	if n, err := rotated.RewrapSecrets(ctx); err != nil || n != 2 {
		t.Fatalf("rewrap: %d %v", n, err)
	}
	if n, err := rotated.RewrapSecrets(ctx); err != nil || n != 0 {
		t.Fatalf("second rewrap must be a no-op: %d %v", n, err)
	}
	only := with(newKey)
	if err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		var plain map[string]string
		var blob []byte
		if err := tx.QueryRow(ctx, `SELECT config, secrets FROM connectors WHERE id::text=$1`, id).Scan(&plain, &blob); err != nil {
			return err
		}
		cfg, err := only.unsealConnector(id, plain, blob)
		if err == nil && cfg["token"] != "hec-token-example" {
			t.Fatalf("token after rotation: %q", cfg["token"])
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
}
