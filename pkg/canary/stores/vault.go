package stores

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
)

func init() {
	register("vault",
		"path mount/secret/path (KV v2, e.g. kv/prod/payments); env VAULT_ADDR, optional VAULT_NAMESPACE, VAULT_CACERT; auth VAULT_TOKEN, or VAULT_ROLE_ID+VAULT_SECRET_ID (AppRole, VAULT_APPROLE_MOUNT), or VAULT_K8S_ROLE (VAULT_K8S_MOUNT, VAULT_K8S_TOKEN_PATH)",
		checkVaultPath, openVault)
}

func checkVaultPath(path string) error {
	if _, err := splitN(path, 2, "mount/secret/path"); err != nil {
		return err
	}
	return checkSegments(path)
}

type vault struct {
	addr, namespace string
	http            *http.Client
	login           func(ctx context.Context) (string, error) // nil when VAULT_TOKEN is set

	mu    sync.Mutex
	token string
}

func openVault(env Env) (Store, error) {
	addr, err := apiBase("VAULT_ADDR", env("VAULT_ADDR"))
	if err != nil {
		return nil, err
	}
	v := &vault{addr: addr, namespace: env("VAULT_NAMESPACE"), http: defaultClient, token: env("VAULT_TOKEN")}
	if ca := env("VAULT_CACERT"); ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return nil, fmt.Errorf("VAULT_CACERT: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("VAULT_CACERT holds no PEM certificates")
		}
		v.http = newHTTPClient(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})
	}
	mount := func(key, def string) string {
		if m := env(key); m != "" {
			return m
		}
		return def
	}
	switch {
	case v.token != "":
	case env("VAULT_ROLE_ID") != "" && env("VAULT_SECRET_ID") != "":
		body := map[string]string{"role_id": env("VAULT_ROLE_ID"), "secret_id": env("VAULT_SECRET_ID")}
		v.login = v.loginWith(mount("VAULT_APPROLE_MOUNT", "approle"), func() (any, error) { return body, nil })
	case env("VAULT_K8S_ROLE") != "":
		role, tokenPath := env("VAULT_K8S_ROLE"), mount("VAULT_K8S_TOKEN_PATH", "/var/run/secrets/kubernetes.io/serviceaccount/token")
		v.login = v.loginWith(mount("VAULT_K8S_MOUNT", "kubernetes"), func() (any, error) {
			jwt, err := os.ReadFile(tokenPath) // re-read: projected tokens rotate
			if err != nil {
				return nil, fmt.Errorf("read service account token: %w", err)
			}
			return map[string]string{"role": role, "jwt": strings.TrimSpace(string(jwt))}, nil
		})
	default:
		return nil, errors.New("vault needs VAULT_TOKEN, VAULT_ROLE_ID+VAULT_SECRET_ID, or VAULT_K8S_ROLE")
	}
	return v, nil
}

func (v *vault) loginWith(mount string, body func() (any, error)) func(context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		b, err := body()
		if err != nil {
			return "", err
		}
		var out struct {
			Auth struct {
				ClientToken string `json:"client_token"`
			} `json:"auth"`
		}
		if err := apiJSON(ctx, v.http, "vault login", http.MethodPost, v.addr+"/v1/auth/"+escapePath(mount)+"/login", v.headers(""), b, &out); err != nil {
			return "", err
		}
		if out.Auth.ClientToken == "" {
			return "", errors.New("vault login returned no token")
		}
		return out.Auth.ClientToken, nil
	}
}

func (v *vault) headers(token string) map[string]string {
	h := map[string]string{}
	if token != "" {
		h["X-Vault-Token"] = token
	}
	if v.namespace != "" {
		h["X-Vault-Namespace"] = v.namespace
	}
	return h
}

func (v *vault) call(ctx context.Context, op, method, path string, in, out any) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.token == "" {
		t, err := v.login(ctx)
		if err != nil {
			return err
		}
		v.token = t
	}
	return apiJSON(ctx, v.http, op, method, v.addr+"/v1/"+path, v.headers(v.token), in, out)
}

// kvURL splits mount/secret/path into the KV v2 API path for kind ("data" or "metadata").
func kvURL(path, kind string) string {
	mount, rest, _ := strings.Cut(path, "/")
	return escapePath(mount) + "/" + kind + "/" + escapePath(rest)
}

func (v *vault) Plant(ctx context.Context, path string, s Secret) (Result, error) {
	var out struct {
		Data struct {
			Version int `json:"version"`
		} `json:"data"`
	}
	if err := v.call(ctx, "vault write", http.MethodPost, kvURL(path, "data"), map[string]any{"data": s.Map()}, &out); err != nil {
		return Result{}, err
	}
	return Result{Version: strconv.Itoa(out.Data.Version)}, nil
}

func (v *vault) Rotate(ctx context.Context, path string, s Secret) (Result, error) {
	return v.Plant(ctx, path, s)
}

// Revoke deletes the metadata, which removes every version.
func (v *vault) Revoke(ctx context.Context, path string) error {
	return v.call(ctx, "vault delete", http.MethodDelete, kvURL(path, "metadata"), nil, nil)
}

func (v *vault) Verify(ctx context.Context, path, value string) error {
	var out struct {
		Data struct {
			Data map[string]any `json:"data"`
		} `json:"data"`
	}
	if err := v.call(ctx, "vault read", http.MethodGet, kvURL(path, "data"), nil, &out); err != nil {
		return err
	}
	return contains(heldValues(out.Data.Data), value)
}
