package stores

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
)

func init() {
	register("doppler",
		"path project/config/SECRET_NAME; env DOPPLER_TOKEN, optional DOPPLER_API_URL",
		checkDopplerPath, openDoppler)
}

var (
	dopplerSlug   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	dopplerSecret = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,254}$`)
)

func checkDopplerPath(p string) error {
	parts, err := splitN(p, 3, "project/config/SECRET_NAME")
	if err != nil {
		return err
	}
	if !dopplerSlug.MatchString(parts[0]) || !dopplerSlug.MatchString(parts[1]) {
		return errors.New("project and config may hold only letters, digits, _ and -")
	}
	if !dopplerSecret.MatchString(parts[2]) {
		return errors.New("secret name must be A-Z, 0-9 and _, not starting with a digit")
	}
	return nil
}

type doppler struct{ base, token string }

func openDoppler(env Env) (Store, error) {
	token := env("DOPPLER_TOKEN")
	if token == "" {
		return nil, errors.New("DOPPLER_TOKEN is required")
	}
	raw := env("DOPPLER_API_URL")
	if raw == "" {
		raw = "https://api.doppler.com"
	}
	base, err := apiBase("DOPPLER_API_URL", raw)
	if err != nil {
		return nil, err
	}
	return &doppler{base: base, token: token}, nil
}

func (d *doppler) call(ctx context.Context, op, method, path string, in, out any) error {
	return apiJSON(ctx, defaultClient, op, method, d.base+path, map[string]string{"Authorization": "Bearer " + d.token}, in, out)
}

func dopplerQuery(p string) string {
	parts, _ := splitN(p, 3, "")
	return url.Values{"project": {parts[0]}, "config": {parts[1]}, "name": {parts[2]}}.Encode()
}

func (d *doppler) Plant(ctx context.Context, p string, s Secret) (Result, error) {
	parts, _ := splitN(p, 3, "")
	in := map[string]any{"project": parts[0], "config": parts[1], "secrets": map[string]string{parts[2]: s.Payload()}}
	return Result{}, d.call(ctx, "doppler set secret", http.MethodPost, "/v3/configs/config/secrets", in, nil)
}

func (d *doppler) Rotate(ctx context.Context, p string, s Secret) (Result, error) {
	return d.Plant(ctx, p, s)
}

func (d *doppler) Revoke(ctx context.Context, p string) error {
	return d.call(ctx, "doppler delete secret", http.MethodDelete, "/v3/configs/config/secret?"+dopplerQuery(p), nil, nil)
}

func (d *doppler) Verify(ctx context.Context, p, value string) error {
	var out struct {
		Value struct {
			Raw string `json:"raw"`
		} `json:"value"`
	}
	if err := d.call(ctx, "doppler get secret", http.MethodGet, "/v3/configs/config/secret?"+dopplerQuery(p), nil, &out); err != nil {
		return err
	}
	return contains(out.Value.Raw, value)
}
