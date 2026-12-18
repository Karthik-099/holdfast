package cloudflare

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/sandbox"
)

func TestProvisionThroughSandboxWorker(t *testing.T) {
	var (
		mu    sync.Mutex
		calls []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte("shh"))
		mac.Write(body)
		if r.Header.Get("X-Holdfast-Signature") != "sha256="+hex.EncodeToString(mac.Sum(nil)) {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		mu.Lock()
		calls = append(calls, r.Method+" "+r.URL.Path)
		mu.Unlock()
		switch r.Method + " " + r.URL.Path {
		case "POST /sandboxes":
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"sandbox_id":"hf-r1","subject":"cloudflare-container:agent","ready":false}`)
		case "GET /sandboxes/hf-r1":
			_, _ = io.WriteString(w, `{"ready":true,"endpoint":"https://worker.test/sandboxes/hf-r1/k/agent"}`)
		case "DELETE /sandboxes/hf-r1":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p, err := sandbox.Get("cloudflare-sandbox")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := p.Provision(context.Background(), sandbox.Request{RunID: "r1", Canaries: canary.Set{"api_key": "sk-x"},
		Config: map[string]string{"worker_url": srv.URL + "/", "signing_secret": "shh", "callback_url": "https://cb.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if inst.Endpoint != "https://worker.test/sandboxes/hf-r1/k/agent" || inst.Meta["platform"] != "cloudflare-containers" {
		t.Fatalf("instance %+v", inst)
	}
	if err := inst.Teardown(context.Background()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 3 || calls[2] != "DELETE /sandboxes/hf-r1" {
		t.Fatalf("calls %v", calls)
	}
}
