package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCanaryCreateWithStore(t *testing.T) {
	var gotPlacement map[string]string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer hft_test" {
			t.Errorf("auth header %q", r.Header.Get("Authorization"))
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /api/v1/canaries":
			var in map[string]any
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in["kind"] != "aws_key" || in["rotate_every"] != "30d" || in["expires_at"] == nil {
				t.Errorf("create body %v", in)
			}
			_, _ = w.Write([]byte(`{"id":"c1","name":"payments","kind":"aws_key","value":"AKIAFAKE","plant":"x"}`))
		case "POST /api/v1/canaries/c1/placements":
			_ = json.NewDecoder(r.Body).Decode(&gotPlacement)
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte(`{"id":"p1","state":"pending"}`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	defer ts.Close()
	t.Setenv("HOLDFAST_URL", ts.URL)
	t.Setenv("HOLDFAST_TOKEN", "hft_test")
	code, err := cmdCanary(context.Background(), []string{"create", "--name", "payments", "--kind", "aws_key", "--store", "vault:kv/prod/payments", "--rotate", "30d", "--expires", "90d"})
	if err != nil || code != 0 {
		t.Fatalf("create: %d %v", code, err)
	}
	if gotPlacement["store"] != "vault" || gotPlacement["path"] != "kv/prod/payments" {
		t.Fatalf("placement body %v", gotPlacement)
	}
	if code, _ := cmdCanary(context.Background(), []string{"create", "--name", "x", "--kind", "api_key", "--store", "vault"}); code != 2 {
		t.Fatalf("bad --store accepted: %d", code)
	}
}
