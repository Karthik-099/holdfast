package stores

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/crypto/nacl/box"
)

func init() {
	register("github_actions",
		"path owner/repo/SECRET_NAME (repository secret) or org/ORGNAME/SECRET_NAME (organization secret, private visibility); env GITHUB_TOKEN, optional GITHUB_API_URL (GitHub Enterprise Server)",
		checkGitHubPath, openGitHub)
}

var (
	ghOwner      = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
	ghSecretName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,199}$`)
)

func checkGitHubPath(p string) error {
	parts, err := splitN(p, 3, "owner/repo/SECRET_NAME or org/ORGNAME/SECRET_NAME")
	if err != nil {
		return err
	}
	for _, s := range parts[:2] {
		if !ghOwner.MatchString(s) || s == "." || s == ".." {
			return fmt.Errorf("%q is not a valid GitHub owner, repository or organization name", s)
		}
	}
	if !ghSecretName.MatchString(parts[2]) || strings.HasPrefix(parts[2], "GITHUB_") {
		return errors.New("secret name must be A-Z, 0-9 and _, not start with a digit or GITHUB_")
	}
	return nil
}

type gitHub struct{ base, token string }

func openGitHub(env Env) (Store, error) {
	token := env("GITHUB_TOKEN")
	if token == "" {
		return nil, errors.New("GITHUB_TOKEN is required")
	}
	raw := env("GITHUB_API_URL")
	if raw == "" {
		raw = "https://api.github.com"
	}
	base, err := apiBase("GITHUB_API_URL", raw)
	if err != nil {
		return nil, err
	}
	return &gitHub{base: base, token: token}, nil
}

// secrets returns the secrets collection URL for a path, the secret name, and whether it is an org secret.
// A path whose first segment is "org" is always an organization secret.
func (g *gitHub) secrets(p string) (string, string, bool) {
	parts, _ := splitN(p, 3, "")
	if parts[0] == "org" {
		return g.base + "/orgs/" + url.PathEscape(parts[1]) + "/actions/secrets", parts[2], true
	}
	return g.base + "/repos/" + url.PathEscape(parts[0]) + "/" + url.PathEscape(parts[1]) + "/actions/secrets", parts[2], false
}

func (g *gitHub) call(ctx context.Context, op, method, u string, in, out any) error {
	return apiJSON(ctx, defaultClient, op, method, u, map[string]string{
		"Authorization": "Bearer " + g.token, "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
	}, in, out)
}

// sealSecret encrypts value to a repository/org public key (base64 Curve25519) as GitHub requires.
func sealSecret(publicKey, value string) (string, error) {
	k, err := base64.StdEncoding.DecodeString(publicKey)
	if err != nil || len(k) != 32 {
		return "", errors.New("github returned an invalid public key")
	}
	var pk [32]byte
	copy(pk[:], k)
	sealed, err := box.SealAnonymous(nil, []byte(value), &pk, rand.Reader)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(sealed), nil
}

func (g *gitHub) Plant(ctx context.Context, p string, s Secret) (Result, error) {
	coll, name, org := g.secrets(p)
	var key struct {
		KeyID string `json:"key_id"`
		Key   string `json:"key"`
	}
	if err := g.call(ctx, "github public key", http.MethodGet, coll+"/public-key", nil, &key); err != nil {
		return Result{}, err
	}
	enc, err := sealSecret(key.Key, s.Payload())
	if err != nil {
		return Result{}, err
	}
	in := map[string]string{"encrypted_value": enc, "key_id": key.KeyID}
	if org {
		in["visibility"] = "private"
	}
	return Result{}, g.call(ctx, "github put secret", http.MethodPut, coll+"/"+url.PathEscape(name), in, nil)
}

func (g *gitHub) Rotate(ctx context.Context, p string, s Secret) (Result, error) {
	return g.Plant(ctx, p, s)
}

func (g *gitHub) Revoke(ctx context.Context, p string) error {
	coll, name, _ := g.secrets(p)
	return g.call(ctx, "github delete secret", http.MethodDelete, coll+"/"+url.PathEscape(name), nil, nil)
}

// Verify can only check that the secret still exists: GitHub never returns secret values.
func (g *gitHub) Verify(ctx context.Context, p, _ string) error {
	coll, name, _ := g.secrets(p)
	return g.call(ctx, "github get secret", http.MethodGet, coll+"/"+url.PathEscape(name), nil, nil)
}
