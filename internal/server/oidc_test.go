package server

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/internal/config"
)

// fakeIdP is a minimal OpenID provider: discovery, JWKS, and a token endpoint that enforces PKCE.
type fakeIdP struct {
	*httptest.Server
	key    *rsa.PrivateKey
	mu     sync.Mutex
	claims map[string]any
	nonce  string
	chal   string
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newIdP(t *testing.T) *fakeIdP {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	idp := &fakeIdP{key: key}
	idp.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":"%[1]s/authorize","token_endpoint":"%[1]s/token","jwks_uri":"%[1]s/jwks","id_token_signing_alg_values_supported":["RS256"]}`, idp.URL)
		case "/jwks":
			fmt.Fprintf(w, `{"keys":[{"kty":"RSA","kid":"k1","alg":"RS256","use":"sig","n":%q,"e":%q}]}`, b64(key.N.Bytes()), b64(big.NewInt(int64(key.E)).Bytes()))
		case "/token":
			r.ParseForm()
			sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			idp.mu.Lock()
			defer idp.mu.Unlock()
			if r.Form.Get("code") != "good-code" || b64(sum[:]) != idp.chal {
				http.Error(w, `{"error":"invalid_grant"}`, 400)
				return
			}
			c := map[string]any{"iss": idp.URL, "aud": "holdfast", "sub": "u1", "nonce": idp.nonce, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()}
			for k, v := range idp.claims {
				c[k] = v
			}
			fmt.Fprintf(w, `{"access_token":"at","token_type":"Bearer","id_token":%q}`, idp.sign(c))
		}
	}))
	t.Cleanup(idp.Close)
	return idp
}

func (idp *fakeIdP) sign(claims map[string]any) string {
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1", "typ": "JWT"})
	p, _ := json.Marshal(claims)
	in := b64(h) + "." + b64(p)
	sum := sha256.Sum256([]byte(in))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, idp.key, crypto.SHA256, sum[:])
	return in + "." + b64(sig)
}

func TestOIDC(t *testing.T) {
	d := testDB(t)
	ctx := context.Background()
	idp := newIdP(t)
	cfg := testConfig()
	cfg.Bootstrap = config.Bootstrap{OrgName: "Acme", AdminEmail: "admin@acme.test", AdminPassword: adminPW}
	cfg.Auth.OIDC = config.OIDC{Enabled: true, DisplayName: "Okta", Issuer: idp.URL, ClientID: "holdfast", ClientSecret: "cs", DefaultRole: "viewer", DefaultOrg: "Acme", AllowedDomains: []string{"acme.test"}, RequireVerifiedEmail: true}
	s, err := New(d, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RunBootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	cfg.HTTP.PublicURL = ts.URL

	var meta struct {
		OIDC struct {
			Enabled     bool
			DisplayName string `json:"display_name"`
		}
	}
	newClient(t, ts.URL).must("GET", "/api/v1/meta", nil, &meta)
	if !meta.OIDC.Enabled || meta.OIDC.DisplayName != "Okta" {
		t.Fatalf("meta: %+v", meta)
	}

	// signIn walks the browser flow; it returns where the callback sent the browser and whether a session works.
	signIn := func(claims map[string]any, tamperState bool) (string, bool) {
		c := newClient(t, ts.URL)
		c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp, err := c.http.Get(ts.URL + "/api/v1/auth/oidc/start")
		if err != nil || resp.StatusCode != 302 {
			t.Fatalf("start: %v %v", err, resp.Status)
		}
		auth, _ := url.Parse(resp.Header.Get("Location"))
		q := auth.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("redirect_uri") != ts.URL+"/api/v1/auth/oidc/callback" {
			t.Fatalf("authorize url: %s", auth)
		}
		idp.mu.Lock()
		idp.claims, idp.nonce, idp.chal = claims, q.Get("nonce"), q.Get("code_challenge")
		idp.mu.Unlock()
		state := q.Get("state")
		if tamperState {
			state = "forged"
		}
		resp, err = c.http.Get(ts.URL + "/api/v1/auth/oidc/callback?code=good-code&state=" + url.QueryEscape(state))
		if err != nil {
			t.Fatal(err)
		}
		return resp.Header.Get("Location"), c.do("GET", "/api/v1/me", nil, nil) == 200
	}

	ok := map[string]any{"email": "Admin@acme.test", "email_verified": true}
	if loc, in := signIn(ok, false); loc != "/" || !in {
		t.Fatalf("existing user: %s %v", loc, in)
	}
	if loc, in := signIn(ok, true); in || loc != "/login?sso_error=failed" {
		t.Fatalf("forged state accepted: %s", loc)
	}
	if loc, in := signIn(map[string]any{"email": "admin@acme.test", "email_verified": false}, false); in || loc != "/login?sso_error=unverified_email" {
		t.Fatal("unverified email accepted")
	}
	if loc, in := signIn(map[string]any{"email": "eve@evil.test", "email_verified": true}, false); in || loc != "/login?sso_error=domain" { // a fixed code: no text from the request reaches the sign-in page
		t.Fatalf("foreign domain: %s", loc)
	}
	// Entra ID style: no email_verified claim at all
	entra := map[string]any{"email": "admin@acme.test"}
	if _, in := signIn(entra, false); in {
		t.Fatal("missing email_verified accepted while require_verified_email is on")
	}
	cfg.Auth.OIDC.RequireVerifiedEmail = false
	if _, in := signIn(entra, false); !in {
		t.Fatal("single-tenant Entra sign-in refused with require_verified_email off")
	}
	if _, in := signIn(map[string]any{"email": "eve@evil.test"}, false); in {
		t.Fatal("domain allow-list must still apply when email verification is relaxed")
	}
	cfg.Auth.OIDC.RequireVerifiedEmail = true

	newUser := map[string]any{"email": "new@acme.test", "email_verified": true, "name": "New"}
	if _, in := signIn(newUser, false); in {
		t.Fatal("unknown user signed in without auto_provision")
	}
	cfg.Auth.OIDC.AutoProvision = true
	if _, in := signIn(newUser, false); !in {
		t.Fatal("auto-provisioned user could not sign in")
	}

	cfg.Auth.PasswordLogin = false
	if code := newClient(t, ts.URL).do("POST", "/api/v1/auth/login", map[string]string{"email": "admin@acme.test", "password": adminPW}, nil); code != 403 {
		t.Fatalf("password login while disabled: %d", code)
	}
}
