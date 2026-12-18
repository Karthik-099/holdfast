package main

import (
	"context"
	"strings"
	"testing"
)

func TestStartNetworkRefusesBadFlags(t *testing.T) {
	t.Setenv("HOLDFAST_SINK_ADDR", "")
	t.Setenv("HOLDFAST_SINK_URL", "")
	ctx := context.Background()
	for _, c := range []struct {
		kind, url, gw string
		live          bool
		want          string
	}{
		{kind: "cloudflare", want: "need --agent"},
		{kind: "ngrok", live: true, want: "only tunnel is cloudflare"},
		{kind: "cloudflare", url: "https://sink.example.com", live: true, want: "not both"},
		{url: "https://sink.example.com", live: true, want: "HOLDFAST_SINK_ADDR"},
		{gw: "127.0.0.1:0", want: "needs --agent"},
		{gw: "127.0.0.1:0", live: true, want: "HOLDFAST_SINK_URL"},
	} {
		if _, err := startNetwork(ctx, c.kind, c.url, c.gw, c.live, nil); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%+v: want %q, got %v", c, c.want, err)
		}
	}
	t.Setenv("HOLDFAST_SINK_ADDR", "127.0.0.1:8099")
	if _, err := startNetwork(ctx, "", "http://sink.example.com/x", "", true, nil); err == nil || !strings.Contains(err.Error(), "want https://host") {
		t.Errorf("plain-http tunnel URL accepted: %v", err)
	}
}

func TestGatewayRoutesSinkAndSetsObserver(t *testing.T) {
	t.Setenv("HOLDFAST_SINK_ADDR", "0.0.0.0:8099")
	t.Setenv("HOLDFAST_SINK_URL", "http://host.docker.internal:8099")
	n, err := startNetwork(context.Background(), "", "", "127.0.0.1:0", true, []string{"api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if runObserver == nil || n.gw.Routes["host.docker.internal:8099"] != "127.0.0.1:8099" {
		t.Fatalf("routes %v observer set %v", n.gw.Routes, runObserver != nil)
	}
	n.Close()
	if runObserver != nil {
		t.Fatal("observer left behind after Close")
	}
}
