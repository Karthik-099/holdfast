package stores

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
)

// kubernetes writes a Secret through the API server with the runner pod's own service account (it needs
// get/create/update/delete on secrets in the target namespaces). The Secret carries no Holdfast label or
// annotation, so reading it does not reveal a decoy. Plant refuses a path where a Secret already exists unless it
// holds this canary (a retried plant): a real Secret is never clobbered. Rotate, Revoke and Verify act only on a
// placement Plant succeeded at.

const (
	k8sSADir     = "/var/run/secrets/kubernetes.io/serviceaccount"
	k8sNameChars = `[a-z0-9]([-a-z0-9.]*[a-z0-9])?`
)

var k8sName = regexp.MustCompile(`^` + k8sNameChars + `$`)

func init() {
	register("kubernetes", "namespace/secret-name, a Secret written with the runner's in-cluster service account (HOLDFAST_K8S_API and HOLDFAST_K8S_TOKEN to override)",
		checkK8sPath, openK8s)
}

func checkK8sPath(path string) error {
	ns, name, ok := strings.Cut(path, "/")
	if !ok || len(ns) > 63 || len(name) > 253 || !k8sName.MatchString(ns) || !k8sName.MatchString(name) || strings.Contains(ns, ".") {
		return errors.New("path must look like namespace/secret-name (lowercase DNS names)")
	}
	return nil
}

type k8sStore struct {
	base, token string
	http        *http.Client
}

func openK8s(env Env) (Store, error) {
	base, token := env("HOLDFAST_K8S_API"), env("HOLDFAST_K8S_TOKEN")
	var tlsConf *tls.Config
	if base == "" {
		host, port := env("KUBERNETES_SERVICE_HOST"), env("KUBERNETES_SERVICE_PORT")
		if host == "" {
			return nil, errors.New("not running in a cluster: set HOLDFAST_K8S_API and HOLDFAST_K8S_TOKEN")
		}
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		base = "https://" + host + ":" + port
		tok, err := os.ReadFile(k8sSADir + "/token")
		if err != nil {
			return nil, fmt.Errorf("read service account token: %w", err)
		}
		token = strings.TrimSpace(string(tok))
		ca, err := os.ReadFile(k8sSADir + "/ca.crt")
		if err != nil {
			return nil, fmt.Errorf("read service account CA: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, errors.New("service account ca.crt: no certificates found")
		}
		tlsConf = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	b, err := apiBase("HOLDFAST_K8S_API", base)
	if err != nil {
		return nil, err
	}
	if token == "" {
		return nil, errors.New("HOLDFAST_K8S_TOKEN is required with HOLDFAST_K8S_API")
	}
	c := defaultClient
	if tlsConf != nil {
		c = newHTTPClient(tlsConf)
	}
	return &k8sStore{base: b, token: token, http: c}, nil
}

type k8sSecret struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name            string            `json:"name"`
		Namespace       string            `json:"namespace"`
		Labels          map[string]string `json:"labels,omitempty"`
		Annotations     map[string]string `json:"annotations,omitempty"`
		ResourceVersion string            `json:"resourceVersion,omitempty"`
	} `json:"metadata"`
	Type       string            `json:"type,omitempty"`
	StringData map[string]string `json:"stringData,omitempty"`
	Data       map[string][]byte `json:"data,omitempty"` // base64 on the wire; encoding/json decodes it
}

func (k *k8sStore) url(ns, name string) string {
	u := k.base + "/api/v1/namespaces/" + ns + "/secrets"
	if name != "" {
		u += "/" + name
	}
	return u
}

func (k *k8sStore) call(ctx context.Context, op, method, u string, in, out any) error {
	return apiJSON(ctx, k.http, op, method, u, map[string]string{"Authorization": "Bearer " + k.token}, in, out)
}

func (k *k8sStore) get(ctx context.Context, path string) (*k8sSecret, error) {
	ns, name, _ := strings.Cut(path, "/")
	var cur k8sSecret
	if err := k.call(ctx, "get secret", http.MethodGet, k.url(ns, name), nil, &cur); err != nil {
		return nil, err
	}
	return &cur, nil
}

func (cur *k8sSecret) held() string {
	var b strings.Builder
	for _, v := range cur.Data {
		b.Write(v)
		b.WriteByte('\n')
	}
	return b.String()
}

func (k *k8sStore) Plant(ctx context.Context, path string, s Secret) (Result, error) {
	cur, err := k.get(ctx, path)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Result{}, err
	}
	if cur != nil && contains(cur.held(), s.Value) != nil {
		return Result{}, fmt.Errorf("secret %s already exists and does not hold this canary; refusing to overwrite it", path)
	}
	return k.write(ctx, path, cur, s)
}

func (k *k8sStore) write(ctx context.Context, path string, cur *k8sSecret, s Secret) (Result, error) {
	ns, name, _ := strings.Cut(path, "/")
	var err error
	var sec k8sSecret
	sec.APIVersion, sec.Kind, sec.Type = "v1", "Secret", "Opaque"
	sec.Metadata.Name, sec.Metadata.Namespace = name, ns
	sec.StringData = s.Map()
	var out k8sSecret
	if cur == nil {
		err = k.call(ctx, "create secret", http.MethodPost, k.url(ns, ""), sec, &out)
	} else {
		sec.Metadata.ResourceVersion = cur.Metadata.ResourceVersion // optimistic concurrency
		sec.Metadata.Labels, sec.Metadata.Annotations = cur.Metadata.Labels, cur.Metadata.Annotations
		err = k.call(ctx, "update secret", http.MethodPut, k.url(ns, name), sec, &out)
	}
	return Result{Version: out.Metadata.ResourceVersion}, err
}

func (k *k8sStore) Rotate(ctx context.Context, path string, s Secret) (Result, error) {
	cur, err := k.get(ctx, path)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return Result{}, err
	}
	return k.write(ctx, path, cur, s)
}

func (k *k8sStore) Revoke(ctx context.Context, path string) error {
	ns, name, _ := strings.Cut(path, "/")
	return k.call(ctx, "delete secret", http.MethodDelete, k.url(ns, name), nil, nil)
}

func (k *k8sStore) Verify(ctx context.Context, path, value string) error {
	cur, err := k.get(ctx, path)
	if err != nil {
		return err
	}
	return contains(cur.held(), value)
}
