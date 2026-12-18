package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/internal/config"
)

const (
	accessIssuer = "https://acme.cloudflareaccess.com"
	accessAUD    = "4714c1358e65fe4b408ad6d432a5f878f08194bdb4752441fd56faefa9b2b6f2"
)

// accessIdP serves a JWKS shaped like https://<team>.cloudflareaccess.com/cdn-cgi/access/certs and signs tokens.
type accessIdP struct {
	key *rsa.PrivateKey
	kid string
	url string
}

func newAccessIdP(t *testing.T) *accessIdP {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &accessIdP{key: k, kid: "6c3bffef71bb0a90"}
	b64 := base64.RawURLEncoding.EncodeToString
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys":        []any{map[string]string{"kid": idp.kid, "kty": "RSA", "alg": "RS256", "use": "sig", "e": b64(big.NewInt(int64(k.E)).Bytes()), "n": b64(k.N.Bytes())}},
			"public_cert": map[string]string{"kid": idp.kid, "cert": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----"},
		})
	}))
	t.Cleanup(ts.Close)
	idp.url = ts.URL
	return idp
}

func (i *accessIdP) sign(t *testing.T, alg string, claims map[string]any) string {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	h, _ := json.Marshal(map[string]string{"alg": alg, "kid": i.kid, "typ": "JWT"})
	c, _ := json.Marshal(claims)
	in := b64(h) + "." + b64(c)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, i.key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64(sig)
}

func accessClaims(email string) map[string]any {
	now := time.Now().Unix()
	return map[string]any{"aud": []string{accessAUD}, "email": email, "iss": accessIssuer, "sub": "7335d417-61da-459d-899c-0a01c76a2f94",
		"type": "app", "iat": now, "nbf": now, "exp": now + 3600, "identity_nonce": "6ei69kawdKzMIAPF", "country": "US"}
}

func TestAccessVerifier(t *testing.T) {
	idp := newAccessIdP(t)
	v := newAccessVerifier(accessIssuer, idp.url, accessAUD)
	other := newAccessIdP(t) // same kid, different key: a forged token
	with := func(k string, val any) map[string]any { c := accessClaims("ana@acme.example"); c[k] = val; return c }
	for name, tc := range map[string]struct {
		tok string
		ok  bool
	}{
		"valid":          {idp.sign(t, "RS256", accessClaims("ana@acme.example")), true},
		"other audience": {idp.sign(t, "RS256", with("aud", []string{"another-app"})), false},
		"other issuer":   {idp.sign(t, "RS256", with("iss", "https://evil.cloudflareaccess.com")), false},
		"expired":        {idp.sign(t, "RS256", with("exp", time.Now().Add(-time.Minute).Unix())), false},
		"not yet valid":  {idp.sign(t, "RS256", with("nbf", time.Now().Add(time.Hour).Unix())), false},
		"forged":         {other.sign(t, "RS256", accessClaims("ana@acme.example")), false},
		"alg none":       {strings.Join(strings.Split(idp.sign(t, "none", accessClaims("ana@acme.example")), ".")[:2], ".") + ".", false},
		"garbage":        {"not-a-jwt", false},
	} {
		_, err := v.Verify(context.Background(), tc.tok)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v", name, err)
		}
	}
}

// Behind Access the console signs people in from the header; without the setting the header means nothing.
func TestAccessSignIn(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	idp := newAccessIdP(t)
	cfg := testConfig()
	cfg.Bootstrap = config.Bootstrap{OrgName: "Acme", AdminEmail: "admin@acme.example", AdminPassword: adminPW}
	cfg.Auth.CloudflareAccess = config.CloudflareAccess{Enabled: true, TeamDomain: "acme.cloudflareaccess.com", Audience: accessAUD, DefaultRole: "viewer", DefaultOrg: "Acme"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	s, err := New(d, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RunBootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	s.access = newAccessVerifier(accessIssuer, idp.url, accessAUD) // the test JWKS stands in for Cloudflare's
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	me := func(jwt string) (int, Principal) {
		req, _ := http.NewRequest("GET", ts.URL+"/api/v1/me", nil)
		req.Header.Set(accessHeader, jwt)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		var p Principal
		_ = json.NewDecoder(resp.Body).Decode(&p)
		return resp.StatusCode, p
	}
	if code, p := me(idp.sign(t, "RS256", accessClaims("Admin@Acme.example"))); code != 200 || p.Email != "admin@acme.example" || p.Role != Admin || p.Kind != "access" {
		t.Fatalf("existing user: %d %+v", code, p)
	}
	forged := newAccessIdP(t)
	if code, _ := me(forged.sign(t, "RS256", accessClaims("admin@acme.example"))); code != 401 {
		t.Fatalf("forged token: %d", code)
	}
	if code, _ := me(idp.sign(t, "RS256", accessClaims(""))); code != 401 {
		t.Fatalf("service token without email: %d", code)
	}

	// a page on another site cannot make the browser act with the person's Access token
	for site, want := range map[string]int{"cross-site": 403, "same-site": 403, "same-origin": 200, "": 200} {
		req, _ := http.NewRequest("POST", ts.URL+"/api/v1/auth/logout", nil)
		req.Header.Set(accessHeader, idp.sign(t, "RS256", accessClaims("admin@acme.example")))
		if site != "" {
			req.Header.Set("Sec-Fetch-Site", site)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode/100 != want/100 {
			t.Errorf("Sec-Fetch-Site %q: %d, want %d", site, resp.StatusCode, want)
		}
	}

	// auto-provision off: unknown people are refused
	s.Cfg.Auth.CloudflareAccess.AutoProvision = false
	if code, _ := me(idp.sign(t, "RS256", accessClaims("new@acme.example"))); code != 403 {
		t.Fatalf("unknown user: %d", code)
	}
	s.Cfg.Auth.CloudflareAccess.AutoProvision = true
	for range 2 { // the second request finds the account the first created
		if code, p := me(idp.sign(t, "RS256", accessClaims("new@acme.example"))); code != 200 || p.Role != Viewer {
			t.Fatalf("provisioned: %d %+v", code, p)
		}
	}
	admin := newClient(t, ts.URL)
	admin.login("admin@acme.example", adminPW)
	if a := get(t, admin, "/api/v1/audit"); strings.Count(a, "cloudflare-access") != 1 {
		t.Fatalf("provisioning audit: %s", a)
	}

	// disabled: the same valid header is ignored
	s.access = nil
	if code, _ := me(idp.sign(t, "RS256", accessClaims("admin@acme.example"))); code != 401 {
		t.Fatalf("header trusted while disabled: %d", code)
	}
}

func TestAccessConfigValidation(t *testing.T) {
	for domain, ok := range map[string]bool{
		"acme.cloudflareaccess.com":                    true,
		"https://acme.cloudflareaccess.com/":           true,
		"evil.example":                                 false,
		"evil.example/x.cloudflareaccess.com":          false,
		"acme.cloudflareaccess.com.evil.example":       false,
		"https://acme.cloudflareaccess.com/cdn-cgi/xx": false,
	} {
		cfg := testConfig()
		cfg.Auth.CloudflareAccess = config.CloudflareAccess{Enabled: true, TeamDomain: domain, Audience: accessAUD, DefaultRole: "viewer"}
		if err := cfg.Validate(); (err == nil) != ok {
			t.Errorf("%s: %v", domain, err)
		}
	}
}
