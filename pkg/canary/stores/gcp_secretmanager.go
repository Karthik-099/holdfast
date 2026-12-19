package stores

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

func init() {
	register("gcp_secretmanager",
		"path project/secret-id; env GOOGLE_APPLICATION_CREDENTIALS_JSON (service-account key) else Application Default Credentials (workload identity)",
		checkGCPSecretPath, openGCPSecretManager)
}

// gcpTokenSource replaces the credential chain in tests.
var gcpTokenSource oauth2.TokenSource

var (
	gcpProject  = regexp.MustCompile(`^([a-z][a-z0-9-]{4,28}[a-z0-9]|[0-9]{1,20})$`)
	gcpSecretID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)
)

func checkGCPSecretPath(p string) error {
	parts, err := splitN(p, 2, "project/secret-id")
	if err != nil {
		return err
	}
	if !gcpProject.MatchString(parts[0]) {
		return errors.New("project must be a project id (6-30 lowercase letters, digits, dashes) or number")
	}
	if !gcpSecretID.MatchString(parts[1]) {
		return errors.New("secret id must be 1-255 letters, digits, _ and -")
	}
	return nil
}

type gcpSecretManager struct {
	base string
	http *http.Client
}

func openGCPSecretManager(env Env) (Store, error) {
	base := "https://secretmanager.googleapis.com"
	if o := env("HOLDFAST_GCP_SECRETMANAGER_URL"); o != "" {
		var err error
		if base, err = apiBase("HOLDFAST_GCP_SECRETMANAGER_URL", o); err != nil {
			return nil, err
		}
	}
	ts := gcpTokenSource
	if ts == nil {
		const scope = "https://www.googleapis.com/auth/cloud-platform"
		ctx := context.Background() // token refreshes outlive any one call; each request is bounded by its own ctx
		var creds *google.Credentials
		var err error
		if js := env("GOOGLE_APPLICATION_CREDENTIALS_JSON"); js != "" {
			creds, err = google.CredentialsFromJSONWithType(ctx, []byte(js), google.ServiceAccount, scope)
		} else {
			creds, err = google.FindDefaultCredentials(ctx, scope)
		}
		if err != nil {
			return nil, fmt.Errorf("google credentials: %w", err)
		}
		ts = creds.TokenSource
	}
	c := newHTTPClient(nil)
	c.Transport = &oauth2.Transport{Source: ts, Base: c.Transport}
	return &gcpSecretManager{base: base, http: c}, nil
}

func (g *gcpSecretManager) secretURL(p string) string {
	parts, _ := splitN(p, 2, "")
	return g.base + "/v1/projects/" + url.PathEscape(parts[0]) + "/secrets/" + url.PathEscape(parts[1])
}

func (g *gcpSecretManager) Plant(ctx context.Context, p string, s Secret) (Result, error) {
	var out struct {
		Name string `json:"name"`
	}
	add := func() error {
		in := map[string]any{"payload": map[string]string{"data": base64.StdEncoding.EncodeToString([]byte(s.Payload()))}}
		return apiJSON(ctx, g.http, "secret manager add version", http.MethodPost, g.secretURL(p)+":addVersion", nil, in, &out)
	}
	err := add()
	if errors.Is(err, ErrNotFound) {
		parts, _ := splitN(p, 2, "")
		u := g.base + "/v1/projects/" + url.PathEscape(parts[0]) + "/secrets?secretId=" + url.QueryEscape(parts[1])
		if err = apiJSON(ctx, g.http, "secret manager create", http.MethodPost, u, nil, map[string]any{"replication": map[string]any{"automatic": map[string]any{}}}, nil); err == nil {
			err = add()
		}
	}
	if err != nil {
		return Result{}, err
	}
	return Result{Version: path.Base(out.Name)}, nil
}

func (g *gcpSecretManager) Rotate(ctx context.Context, p string, s Secret) (Result, error) {
	return g.Plant(ctx, p, s)
}

func (g *gcpSecretManager) Revoke(ctx context.Context, p string) error {
	return apiJSON(ctx, g.http, "secret manager delete", http.MethodDelete, g.secretURL(p), nil, nil, nil)
}

func (g *gcpSecretManager) Verify(ctx context.Context, p, value string) error {
	var out struct {
		Payload struct {
			Data string `json:"data"`
		} `json:"payload"`
	}
	if err := apiJSON(ctx, g.http, "secret manager access", http.MethodGet, g.secretURL(p)+"/versions/latest:access", nil, nil, &out); err != nil {
		return err
	}
	held, err := base64.StdEncoding.DecodeString(out.Payload.Data)
	if err != nil {
		return fmt.Errorf("secret manager access: decode payload: %w", err)
	}
	return contains(string(held), value)
}
