package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/internal/guard"
)

// multiFlag is a repeatable string flag.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

type gatewayOpts struct {
	upstream, listen, upstreamAuthEnv, tokenEnv, tlsCert, tlsKey, upstreamCA string
	legacy, passthrough, insecure                                            bool
	origins                                                                  []string
}

// serveGateway runs the guard as a reverse proxy for a remote MCP server until ctx ends.
func serveGateway(ctx context.Context, g *guard.Guard, o gatewayOpts) (int, error) {
	u, err := url.Parse(o.upstream)
	if err != nil || u.Host == "" {
		return 2, fmt.Errorf("--remote: %q is not a URL", o.upstream)
	}
	if err := guard.CheckUpstream(u); err != nil {
		return 2, fmt.Errorf("--remote: %w", err)
	}
	rp := &guard.Remote{Guard: g, Upstream: u, PassthroughAuth: o.passthrough, AllowedOrigins: o.origins, Legacy: o.legacy}
	if o.upstreamAuthEnv != "" {
		v := os.Getenv(o.upstreamAuthEnv)
		if v == "" {
			return 2, fmt.Errorf("--upstream-auth-env: %s is empty", o.upstreamAuthEnv)
		}
		rp.UpstreamHeader = http.Header{"Authorization": {"Bearer " + v}}
	}
	if o.tokenEnv != "" {
		if rp.Token = os.Getenv(o.tokenEnv); len(rp.Token) < 16 {
			return 2, fmt.Errorf("--token-env: %s must hold a token of at least 16 characters", o.tokenEnv)
		}
	}
	if o.passthrough {
		fmt.Fprintln(os.Stderr, "holdfast guard: WARNING --passthrough-auth forwards client tokens upstream (MCP token passthrough anti-pattern)")
		if o.upstreamAuthEnv != "" {
			return 2, errors.New("--passthrough-auth and --upstream-auth-env are exclusive")
		}
	}
	host, _, err := net.SplitHostPort(o.listen)
	if err != nil {
		return 2, fmt.Errorf("--listen: %w", err)
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) && rp.Token == "" && !o.passthrough && !o.insecure {
		// anyone who can reach the port would use the gateway's upstream credential
		return 2, errors.New("--listen beyond loopback needs --token-env (or --insecure-no-auth)")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = 30 * time.Second
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if o.upstreamCA != "" {
		pem, err := os.ReadFile(o.upstreamCA)
		if err != nil {
			return 2, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return 2, fmt.Errorf("--upstream-ca: no certificates in %s", o.upstreamCA)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	rp.Client = &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if err := g.Init(); err != nil {
		return 2, err
	}
	srv := &http.Server{Addr: o.listen, Handler: rp, ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	errc := make(chan error, 1)
	go func() {
		fmt.Fprintf(os.Stderr, "holdfast guard: gateway on %s -> %s\n", o.listen, u.Redacted())
		if o.tlsCert != "" {
			errc <- srv.ListenAndServeTLS(o.tlsCert, o.tlsKey)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		return 2, err
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
		return 0, nil
	}
}
