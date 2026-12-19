package runner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/kms"
)

// A runner with signing.kms enrolls with the KMS public key, keeps no local signing.key and signs through the KMS.
func TestRunnerSignsWithKMS(t *testing.T) {
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	var enrolled string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/transit/keys/runner-evidence":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"latest_version": 1, "keys": map[string]any{"1": map[string]string{"public_key": pubPEM}}}})
		case "/v1/transit/sign/runner-evidence":
			var in struct{ Input []byte }
			_ = json.NewDecoder(r.Body).Decode(&in)
			sig, _ := ecdsa.SignASN1(rand.Reader, ec, in.Input)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"signature": "vault:v1:" + base64.StdEncoding.EncodeToString(sig)}})
		case runnerapi.Path + "/enroll":
			var in runnerapi.EnrollRequest
			b, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(b, &in)
			enrolled = in.PublicKey
			_ = json.NewEncoder(w).Encode(runnerapi.EnrollResponse{ClusterID: "c-1", ClusterName: "demo", RunnerToken: "rt-fake"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := config.DefaultRunner()
	cfg.Server, cfg.EnrollToken, cfg.StateDir = srv.URL, "et-fake", t.TempDir()
	cfg.Signing.KMS = kms.Config{Provider: "vault", KeyID: "runner-evidence", VaultAddr: srv.URL, VaultToken: "hvs.fake"}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	r, err := New(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if enrolled != evidence.PublicKeyPEM(&ec.PublicKey) {
		t.Fatalf("enrolled with %q", enrolled)
	}
	if _, err := os.Stat(filepath.Join(cfg.StateDir, "signing.key")); !os.IsNotExist(err) {
		t.Fatal("no local signing key may be created with signing.kms")
	}
	sig, err := sign(r.key, []byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(sig)
	h := sha256.Sum256([]byte("payload"))
	if !ecdsa.VerifyASN1(&ec.PublicKey, h[:], raw) {
		t.Fatal("KMS signature does not verify")
	}
}
