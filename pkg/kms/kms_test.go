package kms

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"golang.org/x/oauth2"

	"github.com/Karthik-099/holdfast/internal/secretbox"
	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// fakeKeys is the key material a fake KMS holds; the fakes do real crypto with it.
type fakeKeys struct {
	aead cipher.AEAD
	ec   *ecdsa.PrivateKey
	rsa  *rsa.PrivateKey
}

func newFakeKeys(t *testing.T) *fakeKeys {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	block, _ := aes.NewCipher(k)
	aead, _ := cipher.NewGCM(block)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeKeys{aead, ec, rk}
}

func (f *fakeKeys) seal(p []byte) []byte {
	n := make([]byte, 12)
	_, _ = rand.Read(n)
	return f.aead.Seal(n, n, p, nil)
}

func (f *fakeKeys) open(c []byte) ([]byte, bool) {
	if len(c) < 12 {
		return nil, false
	}
	p, err := f.aead.Open(nil, c[:12], c[12:], nil)
	return p, err == nil
}

func (f *fakeKeys) pemPub() string {
	der, _ := x509.MarshalPKIXPublicKey(&f.ec.PublicKey)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func decode(t *testing.T, r *http.Request, v any) {
	t.Helper()
	b, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(b, v); err != nil {
		t.Errorf("%s %s: bad JSON body %q", r.Method, r.URL.Path, b)
	}
}

func reply(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }

func fakeAWS(t *testing.T, f *fakeKeys) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/" || r.Header.Get("Content-Type") != "application/x-amz-json-1.1" ||
			!strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIDFAKE/") ||
			!strings.Contains(r.Header.Get("Authorization"), "/eu-west-1/kms/aws4_request") || r.Header.Get("X-Amz-Date") == "" {
			t.Errorf("aws request shape: %s %s %v", r.Method, r.URL.Path, r.Header)
		}
		var in struct {
			KeyId, KeySpec, MessageType, SigningAlgorithm string
			CiphertextBlob, Message                       []byte
		}
		decode(t, r, &in)
		if in.KeyId != "alias/holdfast-test" {
			t.Errorf("KeyId %q", in.KeyId)
		}
		switch r.Header.Get("X-Amz-Target") {
		case "TrentService.GenerateDataKey":
			if in.KeySpec != "AES_256" {
				t.Errorf("KeySpec %q", in.KeySpec)
			}
			p := make([]byte, 32)
			_, _ = rand.Read(p)
			reply(w, map[string]any{"KeyId": "arn:aws:kms:eu-west-1:111122223333:key/fake", "Plaintext": p, "CiphertextBlob": f.seal(p)})
		case "TrentService.Decrypt":
			p, ok := f.open(in.CiphertextBlob)
			if !ok {
				w.WriteHeader(400)
				reply(w, map[string]string{"__type": "InvalidCiphertextException", "message": "bad"})
				return
			}
			reply(w, map[string]any{"Plaintext": p})
		case "TrentService.GetPublicKey":
			der, _ := x509.MarshalPKIXPublicKey(&f.ec.PublicKey)
			reply(w, map[string]any{"PublicKey": der, "KeySpec": "ECC_NIST_P256"})
		case "TrentService.Sign":
			if in.MessageType != "DIGEST" || in.SigningAlgorithm != "ECDSA_SHA_256" || len(in.Message) != 32 {
				t.Errorf("Sign body %+v", in)
			}
			sig, _ := ecdsa.SignASN1(rand.Reader, f.ec, in.Message)
			reply(w, map[string]any{"Signature": sig})
		default:
			t.Errorf("target %q", r.Header.Get("X-Amz-Target"))
		}
	}
}

const fakeGCPKey = "projects/demo/locations/global/keyRings/hf/cryptoKeys/secrets"

func fakeGCP(t *testing.T, f *fakeKeys) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gcp-token" {
			t.Errorf("gcp auth %q", r.Header.Get("Authorization"))
		}
		var in struct {
			Plaintext, Ciphertext []byte
			Digest                struct{ Sha256 []byte }
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/" + fakeGCPKey + ":encrypt":
			decode(t, r, &in)
			reply(w, map[string]any{"name": fakeGCPKey + "/cryptoKeyVersions/1", "ciphertext": f.seal(in.Plaintext)})
		case "POST /v1/" + fakeGCPKey + ":decrypt":
			decode(t, r, &in)
			p, ok := f.open(in.Ciphertext)
			if !ok {
				w.WriteHeader(400)
				return
			}
			reply(w, map[string]any{"plaintext": p})
		case "GET /v1/" + fakeGCPKey + "/cryptoKeyVersions/1/publicKey":
			reply(w, map[string]any{"pem": f.pemPub(), "algorithm": "EC_SIGN_P256_SHA256"})
		case "POST /v1/" + fakeGCPKey + "/cryptoKeyVersions/1:asymmetricSign":
			decode(t, r, &in)
			sig, _ := ecdsa.SignASN1(rand.Reader, f.ec, in.Digest.Sha256)
			reply(w, map[string]any{"signature": sig})
		default:
			t.Errorf("gcp unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}
}

type fakeCred struct{}

func (fakeCred) GetToken(_ context.Context, o policy.TokenRequestOptions) (azcore.AccessToken, error) {
	if len(o.Scopes) != 1 || o.Scopes[0] != "https://vault.azure.net/.default" {
		return azcore.AccessToken{}, io.EOF
	}
	return azcore.AccessToken{Token: "azure-token"}, nil
}

func fakeAzure(t *testing.T, f *fakeKeys, base *string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer azure-token" || r.URL.Query().Get("api-version") != "7.4" {
			t.Errorf("azure request shape: %s %v", r.URL, r.Header)
		}
		var in struct{ Alg, Value string }
		kid := *base + "/keys/hf/0123abcd"
		switch r.Method + " " + r.URL.Path {
		case "POST /keys/hf/0123abcd/wrapkey":
			decode(t, r, &in)
			p, _ := base64.RawURLEncoding.DecodeString(in.Value)
			c, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &f.rsa.PublicKey, p, nil)
			reply(w, map[string]any{"kid": kid, "value": base64.RawURLEncoding.EncodeToString(c)})
		case "POST /keys/hf/0123abcd/unwrapkey":
			decode(t, r, &in)
			c, _ := base64.RawURLEncoding.DecodeString(in.Value)
			p, err := rsa.DecryptOAEP(sha256.New(), nil, f.rsa, c, nil)
			if err != nil || in.Alg != "RSA-OAEP-256" {
				w.WriteHeader(400)
				return
			}
			reply(w, map[string]any{"kid": kid, "value": base64.RawURLEncoding.EncodeToString(p)})
		case "GET /keys/hf":
			x, y := make([]byte, 32), make([]byte, 32)
			f.ec.X.FillBytes(x)
			f.ec.Y.FillBytes(y)
			reply(w, map[string]any{"key": map[string]string{"kid": kid, "kty": "EC", "crv": "P-256",
				"x": base64.RawURLEncoding.EncodeToString(x), "y": base64.RawURLEncoding.EncodeToString(y)}})
		case "POST /keys/hf/0123abcd/sign":
			decode(t, r, &in)
			d, _ := base64.RawURLEncoding.DecodeString(in.Value)
			if in.Alg != "ES256" || len(d) != 32 {
				t.Errorf("azure sign body %+v", in)
			}
			rr, ss, _ := ecdsa.Sign(rand.Reader, f.ec, d)
			raw := make([]byte, 64)
			rr.FillBytes(raw[:32])
			ss.FillBytes(raw[32:])
			reply(w, map[string]any{"kid": kid, "value": base64.RawURLEncoding.EncodeToString(raw)})
		default:
			t.Errorf("azure unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}
}

func fakeVault(t *testing.T, f *fakeKeys) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "hvs.fake" {
			t.Errorf("vault token %q", r.Header.Get("X-Vault-Token"))
		}
		var in struct {
			Plaintext, Input                      []byte
			Ciphertext, HashAlgorithm, Marshaling string
			Prehashed                             bool
			KeyVersion                            int `json:"key_version"`
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /v1/transit/encrypt/hf":
			decode(t, r, &in)
			reply(w, map[string]any{"data": map[string]string{"ciphertext": "vault:v1:" + base64.StdEncoding.EncodeToString(f.seal(in.Plaintext))}})
		case "POST /v1/transit/decrypt/hf":
			decode(t, r, &in)
			c, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(in.Ciphertext, "vault:v1:"))
			p, ok := f.open(c)
			if !ok {
				w.WriteHeader(400)
				reply(w, map[string]any{"errors": []string{"cipher: message authentication failed"}})
				return
			}
			reply(w, map[string]any{"data": map[string]any{"plaintext": p}})
		case "GET /v1/transit/keys/hf":
			reply(w, map[string]any{"data": map[string]any{"latest_version": 1, "type": "ecdsa-p256",
				"keys": map[string]any{"1": map[string]string{"public_key": f.pemPub()}}}})
		case "POST /v1/transit/sign/hf":
			b, _ := io.ReadAll(r.Body)
			var m map[string]any
			_ = json.Unmarshal(b, &m)
			_ = json.Unmarshal(b, &in)
			if m["prehashed"] != true || m["hash_algorithm"] != "sha2-256" || m["marshaling_algorithm"] != "asn1" || in.KeyVersion != 1 || len(in.Input) != 32 {
				t.Errorf("vault sign body %s", b)
			}
			sig, _ := ecdsa.SignASN1(rand.Reader, f.ec, in.Input)
			reply(w, map[string]any{"data": map[string]string{"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(sig)}})
		default:
			t.Errorf("vault unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(404)
		}
	}
}

// providers starts one fake per provider and returns its config and HTTP client.
func providers(t *testing.T) map[string]func() (Config, *http.Client, *fakeKeys) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDFAKE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "fake-secret")
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "none"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))
	gcpTokenSource = oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "gcp-token"})
	azureCredential = fakeCred{}
	t.Cleanup(func() { gcpTokenSource, azureCredential = nil, nil })
	start := func(h http.HandlerFunc) *httptest.Server {
		s := httptest.NewServer(h)
		t.Cleanup(s.Close)
		return s
	}
	return map[string]func() (Config, *http.Client, *fakeKeys){
		"aws": func() (Config, *http.Client, *fakeKeys) {
			f := newFakeKeys(t)
			s := start(fakeAWS(t, f))
			return Config{Provider: "aws", KeyID: "alias/holdfast-test", Region: "eu-west-1", Endpoint: s.URL}, s.Client(), f
		},
		"gcp": func() (Config, *http.Client, *fakeKeys) {
			f := newFakeKeys(t)
			s := start(fakeGCP(t, f))
			return Config{Provider: "gcp", KeyID: fakeGCPKey, Endpoint: s.URL}, s.Client(), f
		},
		"azure": func() (Config, *http.Client, *fakeKeys) {
			f := newFakeKeys(t)
			var base string
			s := httptest.NewTLSServer(fakeAzure(t, f, &base))
			t.Cleanup(s.Close)
			base = s.URL
			return Config{Provider: "azure", KeyID: s.URL + "/keys/hf"}, s.Client(), f
		},
		"vault": func() (Config, *http.Client, *fakeKeys) {
			f := newFakeKeys(t)
			s := start(fakeVault(t, f))
			return Config{Provider: "vault", KeyID: "hf", VaultAddr: s.URL, VaultToken: "hvs.fake"}, s.Client(), f
		},
	}
}

func TestEnvelopeRoundTrip(t *testing.T) {
	ctx := context.Background()
	for name, mk := range providers(t) {
		t.Run(name, func(t *testing.T) {
			cfg, hc, _ := mk()
			w, err := NewWrapper(ctx, cfg, hc)
			if err != nil {
				t.Fatal(err)
			}
			p, wrapped, err := w.DataKey(ctx)
			if err != nil {
				t.Fatal(err)
			}
			got, err := w.Unwrap(ctx, wrapped)
			if err != nil || string(got) != string(p) {
				t.Fatalf("unwrap: %v", err)
			}
			if _, err := w.Unwrap(ctx, append([]byte{}, wrapped[:len(wrapped)-2]...)); err == nil {
				t.Fatal("a corrupted wrapped key must not unwrap")
			}

			// through secretbox: a fresh process (new data key) opens what another sealed, via the KMS
			static := base64.StdEncoding.EncodeToString(make([]byte, 32))
			legacyBox, _ := secretbox.New(static)
			legacy, _ := legacyBox.Seal([]byte("old"), []byte("row-1"))
			a, err := secretbox.NewKMS(ctx, w, static)
			if err != nil {
				t.Fatal(err)
			}
			ct, err := a.Seal([]byte(`{"token":"fake"}`), []byte("row-1"))
			if err != nil {
				t.Fatal(err)
			}
			w2, _ := NewWrapper(ctx, cfg, hc)
			b, err := secretbox.NewKMS(ctx, w2, static)
			if err != nil {
				t.Fatal(err)
			}
			if pt, err := b.Open(ct, []byte("row-1")); err != nil || string(pt) != `{"token":"fake"}` {
				t.Fatalf("open across processes: %v", err)
			}
			if !b.Current(ct) || b.Current(legacy) {
				t.Fatal("KMS ciphertexts are current, static-key ones need a rewrap")
			}
			if pt, err := b.Open(legacy, []byte("row-1")); err != nil || string(pt) != "old" {
				t.Fatalf("static-key ciphertext must still open: %v", err)
			}
		})
	}
}

func TestSignerRoundTrip(t *testing.T) {
	ctx := context.Background()
	for name, mk := range providers(t) {
		t.Run(name, func(t *testing.T) {
			cfg, hc, f := mk()
			if name == "gcp" {
				cfg.KeyID += "/cryptoKeyVersions/1"
			}
			s, err := NewSigner(ctx, cfg, hc)
			if err != nil {
				t.Fatal(err)
			}
			if !s.Public().(*ecdsa.PublicKey).Equal(&f.ec.PublicKey) {
				t.Fatal("public key mismatch")
			}
			h := sha256.Sum256([]byte("statement"))
			sig, err := s.Sign(rand.Reader, h[:], crypto.SHA256)
			if err != nil {
				t.Fatal(err)
			}
			if !ecdsa.VerifyASN1(&f.ec.PublicKey, h[:], sig) {
				t.Fatal("signature does not verify")
			}
			if _, err := s.Sign(rand.Reader, h[:], crypto.SHA512); err == nil {
				t.Fatal("non-SHA-256 must be refused")
			}
			env, err := evidence.SignPayload("application/vnd.holdfast.test+json", []byte(`{"ok":true}`), s)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := evidence.VerifyPayload(env, "application/vnd.holdfast.test+json", &f.ec.PublicKey); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestErrorsCarryNoKeyMaterial(t *testing.T) {
	cfg, hc, _ := providers(t)["vault"]()
	w, _ := NewWrapper(context.Background(), cfg, hc)
	_, err := w.Unwrap(context.Background(), []byte("vault:v1:"+base64.StdEncoding.EncodeToString(make([]byte, 40))))
	if err == nil || strings.Contains(err.Error(), "hvs.fake") || !strings.Contains(err.Error(), "message authentication failed") {
		t.Fatalf("err %v", err)
	}
}

func TestValidate(t *testing.T) {
	bad := []Config{
		{Provider: "oracle", KeyID: "x"},
		{Provider: "aws"},
		{Provider: "gcp", KeyID: "keyRings/x"},
		{Provider: "azure", KeyID: "http://v.vault.azure.net/keys/k"},
		{Provider: "vault", KeyID: "../sys"},
		{Provider: "vault", KeyID: "k", VaultAddr: "https://user:pw@vault"},
	}
	for _, c := range bad {
		if c.Validate() == nil {
			t.Errorf("%+v should be invalid", c)
		}
	}
	good := []Config{{}, {Provider: "aws", KeyID: "alias/x"}, {Provider: "gcp", KeyID: fakeGCPKey}, {Provider: "azure", KeyID: "https://v.vault.azure.net/keys/k/abc123"}, {Provider: "vault", KeyID: "k", VaultAddr: "https://vault:8200"}}
	for _, c := range good {
		if err := c.Validate(); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
}

func TestRawToDER(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	h := sha256.Sum256([]byte("x"))
	r, s, _ := ecdsa.Sign(rand.Reader, k, h[:])
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	der, err := rawToDER(raw)
	if err != nil || !ecdsa.VerifyASN1(&k.PublicKey, h[:], der) {
		t.Fatal(err)
	}
}
