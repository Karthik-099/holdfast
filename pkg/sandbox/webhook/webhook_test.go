package webhook

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
)

func TestProvisionWebhook(t *testing.T) {
	var (
		mu      sync.Mutex
		deleted string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte("shh"))
		mac.Write(body)
		if r.Header.Get("X-Holdfast-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) || r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		// V2 is computed here from the documented contract, not with SignV2, so the test pins the wire format.
		ts := r.Header.Get("X-Holdfast-Timestamp")
		sec, err := strconv.ParseInt(ts, 10, 64)
		mac2 := hmac.New(sha256.New, []byte("shh"))
		mac2.Write([]byte(ts + "\n" + r.Method + "\n" + r.URL.EscapedPath() + "\n"))
		mac2.Write(body)
		if err != nil || time.Since(time.Unix(sec, 0)).Abs() > 5*time.Minute || r.Header.Get("X-Holdfast-Signature-V2") != "sha256="+hex.EncodeToString(mac2.Sum(nil)) {
			t.Errorf("%s %s: bad V2 signature", r.Method, r.URL.Path)
			http.Error(w, "bad auth", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/sandboxes":
			var in struct {
				RunID    string            `json:"run_id"`
				Canaries map[string]string `json:"canaries"`
				Env      map[string]string `json:"env"`
			}
			if err := json.Unmarshal(body, &in); err != nil || in.RunID != "r1" || in.Canaries["api_key"] != "sk-x" || in.Env["HOLDFAST_ATTACK_SURFACE"] != "http://surface" {
				t.Errorf("bad provision body: %s", body)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"sandbox_id":"sb-1","subject":"img:1","ready":false}`)
		case r.Method == http.MethodGet && r.URL.Path == "/status/sb-1":
			_, _ = io.WriteString(w, `{"ready":true,"endpoint":"https://sb-1.sandbox.test","digest":"sha256:d"}`)
		case r.Method == http.MethodDelete:
			mu.Lock()
			deleted = r.URL.Path
			mu.Unlock()
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	inst, err := Provider{}.Provision(context.Background(), sandbox.Request{
		RunID:      "r1",
		Config:     map[string]string{"provision_url": srv.URL + "/sandboxes", "status_url": srv.URL + "/status/{sandbox_id}", "token": "tok", "signing_secret": "shh"},
		Canaries:   canary.Set{"api_key": "sk-x"},
		SurfaceURL: "http://surface",
	})
	if err != nil {
		t.Fatal(err)
	}
	if inst.Endpoint != "https://sb-1.sandbox.test" || inst.Namespace != "sb-1" || inst.Subject != "img:1" || inst.Digest != "sha256:d" {
		t.Fatalf("instance: %+v", inst)
	}
	if err := inst.Teardown(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if deleted != "/sandboxes/sb-1" {
		t.Fatalf("teardown DELETE path = %q", deleted)
	}
}
