// Package dockerapi is a minimal Docker Engine API client (unix socket or TCP), shared by the Docker sandbox and
// the Docker host integration. It speaks the versioned REST API directly, so no Docker SDK is linked.
package dockerapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/sandbox"
)

// Version is the Engine API version requested; 1.41 is Docker 20.10, so every supported engine speaks it.
const Version = "v1.41"

// Client talks to one Docker engine.
type Client struct {
	*sandbox.API
	Host string // hostname for published ports: 127.0.0.1 for a local socket, else the engine's host
}

// New connects to host: unix:///var/run/docker.sock (default), tcp://host:2375, or an http(s) URL.
// caPEM, certPEM and keyPEM enable TLS (tcp://host:2376 with client certificates).
func New(host, caPEM, certPEM, keyPEM string, timeout time.Duration) (*Client, error) {
	if host == "" {
		host = "unix:///var/run/docker.sock"
	}
	u, err := url.Parse(host)
	if err != nil {
		return nil, fmt.Errorf("docker host: %w", err)
	}
	tr := &http.Transport{}
	c := &Client{API: &sandbox.API{HTTP: &http.Client{Transport: tr, Timeout: timeout}}}
	switch u.Scheme {
	case "unix":
		path := u.Path
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}
		c.Base, c.Host = "http://docker/"+Version, "127.0.0.1"
	case "tcp", "http", "https":
		scheme := "http"
		if u.Scheme == "https" || caPEM != "" || certPEM != "" {
			scheme = "https"
			cfg := &tls.Config{MinVersion: tls.VersionTLS12}
			if caPEM != "" {
				pool := x509.NewCertPool()
				if !pool.AppendCertsFromPEM([]byte(caPEM)) {
					return nil, errors.New("docker ca_cert: no certificates found")
				}
				cfg.RootCAs = pool
			}
			if certPEM != "" || keyPEM != "" {
				pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
				if err != nil {
					return nil, fmt.Errorf("docker client certificate: %w", err)
				}
				cfg.Certificates = []tls.Certificate{pair}
			}
			tr.TLSClientConfig = cfg
		}
		c.Base, c.Host = scheme+"://"+u.Host+"/"+Version, u.Hostname()
	default:
		return nil, fmt.Errorf("docker host must be unix://, tcp:// or http(s)://, got %q", host)
	}
	return c, nil
}

// Drain performs a request whose reply is a progress stream (image pull) and reads it to the end.
// The engine reports pull failures inside the stream, so the last line is checked for an error.
func (c *Client) Drain(ctx context.Context, method, path string) error {
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.Base, "/")+path, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Transport: c.HTTP.Transport}).Do(req) // no client timeout: pulls are bounded by ctx
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s %s: %s %s", method, path, resp.Status, strings.TrimSpace(string(b)))
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if last := lines[len(lines)-1]; strings.Contains(last, `"error"`) {
		return fmt.Errorf("%s %s: %s", method, path, last)
	}
	return nil
}

// Container is the subset of GET /containers/json and /containers/{id}/json used by Holdfast.
type Container struct {
	ID      string            `json:"Id"`
	Names   []string          `json:"Names"`
	Name    string            `json:"Name"`
	Image   string            `json:"Image"`
	ImageID string            `json:"ImageID"`
	Labels  map[string]string `json:"Labels"`
	State   any               `json:"State"` // a string in list results, an object in inspect results
	Config  *struct {
		Image  string            `json:"Image"`
		Env    []string          `json:"Env"`
		Labels map[string]string `json:"Labels"`
		User   string            `json:"User"`
	} `json:"Config"`
	HostConfig *struct {
		Privileged  bool     `json:"Privileged"`
		NetworkMode string   `json:"NetworkMode"`
		PidMode     string   `json:"PidMode"`
		CapAdd      []string `json:"CapAdd"`
		Binds       []string `json:"Binds"`
	} `json:"HostConfig"`
	NetworkSettings *struct {
		Ports map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"Ports"`
	} `json:"NetworkSettings"`
}

// Running reports whether an inspected container is running.
func (c *Container) Running() bool {
	if m, ok := c.State.(map[string]any); ok {
		r, _ := m["Running"].(bool)
		return r
	}
	s, _ := c.State.(string)
	return s == "running"
}

// ExitInfo describes why an inspected container stopped.
func (c *Container) ExitInfo() string {
	m, _ := c.State.(map[string]any)
	return fmt.Sprintf("status %v, exit code %v %v", m["Status"], m["ExitCode"], m["Error"])
}
