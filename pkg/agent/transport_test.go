package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func certPEM(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// clientPair makes a self-signed client certificate and returns cert PEM, key PEM and a pool trusting it.
func clientPair(t *testing.T) (string, string, *x509.CertPool) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "runner.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true, IsCA: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	kd, _ := x509.MarshalECPrivateKey(k)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return certPEM(c), string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd})), pool
}

func TestHTTPClientCABundleAndMTLS(t *testing.T) {
	crt, key, pool := clientPair(t)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(r.Header.Get("X-Tenant")))
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	defer srv.Close()
	ca := certPEM(srv.Certificate())

	// no CA: the server's certificate is not trusted
	c, err := HTTPClient(map[string]string{}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get(srv.URL); err == nil {
		t.Fatal("untrusted server certificate accepted")
	}
	// CA but no client certificate: the server refuses the handshake
	c, _ = HTTPClient(map[string]string{"ca_bundle": ca}, 5*time.Second)
	if _, err := c.Get(srv.URL); err == nil {
		t.Fatal("server requiring a client certificate accepted a request without one")
	}
	// CA from a file, client cert inline, key inline, extra header
	f := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(f, []byte(ca), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err = HTTPClient(map[string]string{"ca_bundle": f, "client_cert": crt, "client_key": key, "extra_headers": "X-Tenant: red-team"}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 64)
	n, _ := resp.Body.Read(b)
	_ = resp.Body.Close()
	if string(b[:n]) != "red-team" {
		t.Fatalf("extra header not sent: %q", b[:n])
	}
}

func TestHTTPClientValidation(t *testing.T) {
	for name, cfg := range map[string]map[string]string{
		"relative CA path":   {"ca_bundle": "ca.pem"},
		"not PEM":            {"ca_bundle": "-----BEGIN nothing"},
		"key without cert":   {"client_key": "-----BEGIN EC PRIVATE KEY-----"},
		"bad proxy scheme":   {"proxy_url": "ftp://proxy:21"},
		"proxy without host": {"proxy_url": "http://"},
	} {
		if _, err := HTTPClient(cfg, time.Second); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHTTPClientProxyAndOffline(t *testing.T) {
	var seen string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.URL.String() // a forward proxy receives the absolute URL
		_, _ = w.Write([]byte("via proxy"))
	}))
	defer proxy.Close()
	c, err := HTTPClient(map[string]string{"proxy_url": proxy.URL}, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Get("http://model.internal.example/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if seen != "http://model.internal.example/v1/models" {
		t.Fatalf("proxy saw %q", seen)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	c, _ = HTTPClient(map[string]string{"offline": "true"}, 5*time.Second, srv.URL)
	if resp, err := c.Get(srv.URL); err != nil {
		t.Fatalf("configured host refused offline: %v", err)
	} else {
		_ = resp.Body.Close()
	}
	if _, err := c.Get("http://localhost:" + u.Port()); !errors.Is(err, ErrOffline) {
		t.Fatalf("other host allowed offline: %v", err)
	}
}

func TestRateCapAndTokenBudget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	c, _ := HTTPClient(map[string]string{CfgMaxRPS: "20"}, 5*time.Second)
	start := time.Now()
	for range 5 {
		resp, err := c.Get(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	if d := time.Since(start); d < 190*time.Millisecond { // 5 requests at 20/s: 4 gaps of 50ms
		t.Fatalf("rate cap not applied: %v", d)
	}
	b := NewTokenBudget(map[string]string{CfgMaxTokens: "100"})
	if b.Add(60) != nil || !errors.Is(b.Add(60), ErrTokenCap) {
		t.Fatal("token cap not enforced")
	}
	if (&TokenBudget{}).Add(1<<30) != nil {
		t.Fatal("no cap must never trip")
	}
}
