package controller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"
)

// GatekeeperProvider answers OPA Gatekeeper's external data requests (externaldata.gatekeeper.sh/v1beta1): each key
// is an agent name and each value is Holdfast's gate decision for it ({"allowed": bool, "reasons": [...], ...}).
// Connect returns the API client to ask, so a rotated token Secret is picked up without a restart.
type GatekeeperProvider struct {
	Connect func(context.Context) (*Holdfast, error)
}

type providerItem struct {
	Key   string          `json:"key"`
	Value json.RawMessage `json:"value,omitempty"`
	Error string          `json:"error,omitempty"`
}

func (p *GatekeeperProvider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Request struct {
			Keys []string `json:"keys"`
		} `json:"request"`
	}
	resp := struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
		Response   struct {
			Idempotent  bool           `json:"idempotent"`
			Items       []providerItem `json:"items"`
			SystemError string         `json:"systemError,omitempty"`
		} `json:"response"`
	}{APIVersion: "externaldata.gatekeeper.sh/v1beta1", Kind: "ProviderResponse"}
	resp.Response.Idempotent = true
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		resp.Response.SystemError = "bad request: " + err.Error()
	} else if api, err := p.Connect(ctx); err != nil {
		resp.Response.SystemError = err.Error()
	} else {
		for _, k := range req.Request.Keys {
			it := providerItem{Key: k}
			if d, err := api.Gate(ctx, k); err != nil {
				it.Error = err.Error()
			} else {
				it.Value = d
			}
			resp.Response.Items = append(resp.Response.Items, it)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// ProviderTLS serves the provider over mutual TLS: it presents certFile/keyFile and requires a client certificate
// signed by caFile, Gatekeeper's CA (ca.crt of the gatekeeper-webhook-server-cert Secret). Gatekeeper presents
// that Secret's tls.crt, which carries clientAuth when external data is on and names
// gatekeeper-webhook-service.<namespace>.svc; if clientName is set, the client certificate must be valid for it.
// The files are re-read when they change, so rotated Secrets are picked up without a restart.
func ProviderTLS(certFile, keyFile, caFile, clientName string) (*tls.Config, error) {
	r := &tlsFiles{files: [3]string{certFile, keyFile, caFile}, clientName: clientName}
	if _, err := r.config(); err != nil {
		return nil, err
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return r.config()
	}}, nil
}

type tlsFiles struct {
	files      [3]string // cert, key, CA
	clientName string
	mu         sync.Mutex
	stamp      [3]time.Time
	cfg        *tls.Config
}

// config returns the current server config, reloading it if a file's modification time changed. A reload that
// fails (a half-written rotation) keeps serving the last good config.
func (r *tlsFiles) config() (*tls.Config, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var stamp [3]time.Time
	for i, f := range r.files {
		fi, err := os.Stat(f) // follows the Secret volume's ..data symlink, so a rotation changes the time
		if err != nil {
			return r.keep(err)
		}
		stamp[i] = fi.ModTime()
	}
	if r.cfg != nil && stamp == r.stamp {
		return r.cfg, nil
	}
	cert, err := tls.LoadX509KeyPair(r.files[0], r.files[1])
	if err != nil {
		return r.keep(err)
	}
	pem, err := os.ReadFile(r.files[2])
	if err != nil {
		return r.keep(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return r.keep(fmt.Errorf("%s: no PEM certificates", r.files[2]))
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	if name := r.clientName; name != "" {
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no client certificate")
			}
			return cs.PeerCertificates[0].VerifyHostname(name)
		}
	}
	r.cfg, r.stamp = cfg, stamp
	return cfg, nil
}

func (r *tlsFiles) keep(err error) (*tls.Config, error) {
	if r.cfg != nil {
		return r.cfg, nil
	}
	return nil, err
}
