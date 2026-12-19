package server

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/internal/config"
)

// The write-once exports send the retention headers each store needs.
func TestCheckpointExportShapes(t *testing.T) {
	var got *http.Request
	var body string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		b, _ := io.ReadAll(r.Body)
		body = string(b)
		w.WriteHeader(http.StatusCreated)
	}))
	defer fake.Close()
	for _, k := range []string{"s3", "gs", "azure"} {
		checkpointBase[k] = fake.URL
	}
	t.Cleanup(func() { clear(checkpointBase); checkpointGCPToken, checkpointAzureToken = nil, nil })
	checkpointGCPToken = func(context.Context) (string, error) { return "gcp-tok", nil }
	checkpointAzureToken = func(context.Context) (string, error) { return "az-tok", nil }
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLEEXAMPLE00")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "example-secret-key-not-real")
	t.Setenv("AWS_REGION", "eu-west-1")
	t.Setenv("AWS_CONFIG_FILE", "/nonexistent")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent")

	s := &Server{Cfg: &config.Server{}}
	payload := []byte(`{"payloadType":"x"}`)
	check := func(dest, method, path string, hdr map[string]string) {
		t.Helper()
		s.Cfg.Evidence.Checkpoints = config.Checkpoints{Export: dest, RetainDays: 30}
		where, err := s.exportCheckpoint(context.Background(), "org-1/00000000000000000042-7.json", payload)
		if err != nil {
			t.Fatalf("%s: %v", dest, err)
		}
		if got.Method != method || !strings.HasPrefix(got.URL.RequestURI(), path) || body != string(payload) || where == "" {
			t.Fatalf("%s: %s %s body %q where %q", dest, got.Method, got.URL.RequestURI(), body, where)
		}
		for k, v := range hdr {
			if h := got.Header.Get(k); !strings.HasPrefix(h, v) {
				t.Errorf("%s: header %s = %q, want prefix %q", dest, k, h, v)
			}
		}
	}
	until := time.Now().Add(30 * 24 * time.Hour).UTC().Format("2006-01-02")
	check("s3://audit-bucket/holdfast", http.MethodPut, "/audit-bucket/holdfast/org-1/00000000000000000042-7.json", map[string]string{
		"X-Amz-Object-Lock-Mode": "COMPLIANCE", "X-Amz-Object-Lock-Retain-Until-Date": until, "Content-Md5": "", "Authorization": "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLEEXAMPLE00/",
		"X-Amz-Content-Sha256": "",
	})
	check("gs://audit-bucket/holdfast", http.MethodPost, "/upload/storage/v1/b/audit-bucket/o?uploadType=media&ifGenerationMatch=0&name=holdfast%2Forg-1", map[string]string{
		"Authorization": "Bearer gcp-tok"})
	check("https://acct.blob.core.windows.net/audit/holdfast", http.MethodPut, "/audit/holdfast/org-1/", map[string]string{
		"Authorization": "Bearer az-tok", "X-Ms-Blob-Type": "BlockBlob", "X-Ms-Immutability-Policy-Mode": "Locked", "If-None-Match": "*",
		"X-Ms-Immutability-Policy-Until-Date": "",
	})
	if got.Header.Get("X-Ms-Immutability-Policy-Until-Date") == "" {
		t.Error("azure: no immutability date")
	}
}
