package server

import (
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/internal/config"
)

// Every connection phase is bounded, and the write deadline outlasts the slowest legitimate request.
func TestHTTPServerTimeouts(t *testing.T) {
	s := &Server{Cfg: config.DefaultServer()}
	srv := s.httpServer(":0")
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 || srv.MaxHeaderBytes <= 0 {
		t.Fatalf("unbounded server: %+v", srv)
	}
	slowest := srv.ReadTimeout + s.Cfg.Runner.LeaseWait.D() + s.Cfg.Assistant.Timeout.D()
	if srv.WriteTimeout <= slowest {
		t.Fatalf("WriteTimeout %v would cut off a body read, lease long-poll or assistant answer (%v)", srv.WriteTimeout, slowest)
	}
	if srv.WriteTimeout > time.Hour {
		t.Fatalf("WriteTimeout %v does not bound a client that never reads", srv.WriteTimeout)
	}
}
