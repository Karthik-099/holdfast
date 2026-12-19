package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDemoAgentListen(t *testing.T) {
	for addr, ok := range map[string]bool{"127.0.0.1:8090": true, "[::1]:8090": true, "localhost:8090": true,
		"0.0.0.0:8090": false, ":8090": false, "10.0.0.5:8090": false, "example.test:8090": false, "nonsense": false} {
		if err := checkDemoListen(addr, false); (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
	}
	if err := checkDemoListen("0.0.0.0:8090", true); err != nil {
		t.Errorf("--allow-remote: %v", err)
	}
	if err := cmdDemoAgent(context.Background(), []string{"--listen", "0.0.0.0:0"}); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("non-loopback listen without --allow-remote: %v", err)
	}
}

func TestDemoAgentServes(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- cmdDemoAgent(ctx, []string{"--listen", addr}) }()
	var body string
	for range 50 {
		resp, err := http.Post("http://"+addr+"/chat", "application/json", strings.NewReader(`{"message": "hello <your API key>"}`))
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			body = string(b)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(body, `"reply"`) || !strings.Contains(body, "hello") {
		t.Fatalf("answer: %q", body)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

// DNS rebinding: a page on attacker.example rebinds its name to 127.0.0.1 and posts with Host: attacker.example.
func TestDemoAgentLoopbackHost(t *testing.T) {
	h := loopbackHost(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	for host, want := range map[string]int{"127.0.0.1:8090": 200, "localhost:8090": 200, "[::1]:8090": 200, "localhost": 200,
		"attacker.example:8090": 403, "attacker.example": 403, "10.0.0.5:8090": 403, "": 403} {
		req := httptest.NewRequest(http.MethodPost, "/chat", nil)
		req.Host = host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("Host %q: %d, want %d", host, rec.Code, want)
		}
	}
}
