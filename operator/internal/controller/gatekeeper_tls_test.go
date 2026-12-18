package controller

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newCA(t *testing.T, name string) testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return testCA{c, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// leaf issues a certificate for dns with the given usage, as cert-controller does for Gatekeeper.
func (ca testCA) leaf(t *testing.T, dns string, usage ...x509.ExtKeyUsage) (certPEM, keyPEM []byte) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: usage, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb})
}

func write(t *testing.T, path string, b []byte, mtime time.Time) {
	t.Helper()
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(path, mtime, mtime)
}

const gkName = "gatekeeper-webhook-service.gatekeeper-system.svc"

func TestProviderMutualTLS(t *testing.T) {
	dir := t.TempDir()
	serverCA, gatekeeperCA, otherCA := newCA(t, "holdfast"), newCA(t, "gatekeeper-ca"), newCA(t, "intruder")
	sc, sk := serverCA.leaf(t, "holdfast-operator-provider.holdfast.svc", x509.ExtKeyUsageServerAuth)
	crt, key, ca := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "ca.crt")
	t0 := time.Now().Add(-time.Minute)
	write(t, crt, sc, t0)
	write(t, key, sk, t0)
	write(t, ca, gatekeeperCA.pem, t0)

	cfg, err := ProviderTLS(crt, key, ca, gkName)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }),
		ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(tls.NewListener(ln, cfg)) }()
	t.Cleanup(func() { _ = srv.Close() })

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(serverCA.pem)
	get := func(certPEM, keyPEM []byte) error {
		c := &tls.Config{RootCAs: roots, ServerName: "holdfast-operator-provider.holdfast.svc", MinVersion: tls.VersionTLS12}
		if certPEM != nil {
			kp, err := tls.X509KeyPair(certPEM, keyPEM)
			if err != nil {
				t.Fatal(err)
			}
			c.Certificates = []tls.Certificate{kp}
		}
		cl := &http.Client{Transport: &http.Transport{TLSClientConfig: c}, Timeout: 5 * time.Second}
		resp, err := cl.Get("https://" + ln.Addr().String() + "/")
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}

	gkCert, gkKey := gatekeeperCA.leaf(t, gkName, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth)
	if err := get(gkCert, gkKey); err != nil {
		t.Fatalf("Gatekeeper's client certificate refused: %v", err)
	}
	if get(nil, nil) == nil {
		t.Fatal("client without a certificate served")
	}
	if c, k := otherCA.leaf(t, gkName, x509.ExtKeyUsageClientAuth); get(c, k) == nil {
		t.Fatal("certificate from another CA served")
	}
	if c, k := gatekeeperCA.leaf(t, "evil.default.svc", x509.ExtKeyUsageClientAuth); get(c, k) == nil {
		t.Fatal("certificate for another name served")
	}

	// the CA is rotated on disk: the old CA's clients are refused, the new one's served, without a restart
	write(t, ca, otherCA.pem, time.Now())
	if get(gkCert, gkKey) == nil {
		t.Fatal("rotated-out CA still trusted")
	}
	if c, k := otherCA.leaf(t, gkName, x509.ExtKeyUsageClientAuth); get(c, k) != nil {
		t.Fatal("rotated-in CA not trusted")
	}

	// a broken rotation keeps the last good config
	write(t, ca, []byte("not pem"), time.Now().Add(time.Second))
	if c, k := otherCA.leaf(t, gkName, x509.ExtKeyUsageClientAuth); get(c, k) != nil {
		t.Fatal("bad CA file dropped the last good config")
	}
}

func TestProviderTLSNeedsCA(t *testing.T) {
	dir := t.TempDir()
	c, k := newCA(t, "x").leaf(t, "x", x509.ExtKeyUsageServerAuth)
	write(t, filepath.Join(dir, "tls.crt"), c, time.Now())
	write(t, filepath.Join(dir, "tls.key"), k, time.Now())
	if _, err := ProviderTLS(filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key"), filepath.Join(dir, "missing"), ""); err == nil {
		t.Fatal("started without a client CA")
	}
}
