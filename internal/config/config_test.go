package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPrecedenceFileEnvSecretFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "c.yaml")
	os.WriteFile(file, []byte("http:\n  addr: \":9000\"\nrunner:\n  lease_ttl: 2m\nauth:\n  session_ttl: 1h\n"), 0o600)
	secret := filepath.Join(dir, "db")
	os.WriteFile(secret, []byte("postgres://from-file\n"), 0o600)
	t.Setenv("HOLDFAST_CONFIG", file)
	t.Setenv("HOLDFAST_SESSION_TTL", "3h") // env beats file
	t.Setenv("HOLDFAST_DATABASE_URL_FILE", secret)
	t.Setenv("HOLDFAST_OIDC_SCOPES", "openid, email")
	t.Setenv("HOLDFAST_TRUSTED_PROXIES", "10.0.0.0/8, fd00::/8")

	c, err := Load(DefaultServer())
	if err != nil {
		t.Fatal(err)
	}
	if c.HTTP.Addr != ":9000" || c.Runner.LeaseTTL.D() != 2*time.Minute {
		t.Fatalf("file not applied: %+v %v", c.HTTP.Addr, c.Runner.LeaseTTL.D())
	}
	if c.Auth.SessionTTL.D() != 3*time.Hour {
		t.Fatalf("env should override file, got %v", c.Auth.SessionTTL.D())
	}
	if c.Database.URL != "postgres://from-file" {
		t.Fatalf("_FILE not applied: %q", c.Database.URL)
	}
	if strings.Join(c.Auth.OIDC.Scopes, "|") != "openid|email" {
		t.Fatalf("list env: %v", c.Auth.OIDC.Scopes)
	}
	if strings.Join(c.HTTP.TrustedProxies, "|") != "10.0.0.0/8|fd00::/8" {
		t.Fatalf("trusted proxies env: %v", c.HTTP.TrustedProxies)
	}
	if c.Workers.OutboxBatch != 20 {
		t.Fatal("untouched default lost")
	}
	if out := Redacted(c); strings.Contains(out, "from-file") || !strings.Contains(out, "<redacted>") {
		t.Fatalf("secret leaked in redacted output:\n%s", out)
	}
}

func TestValidationRejectsBadConfig(t *testing.T) {
	t.Setenv("HOLDFAST_CONFIG", "")
	cases := map[string]string{
		"missing db":    "",
		"bad key":       "HOLDFAST_ENCRYPTION_KEY=short",
		"oidc no url":   "HOLDFAST_OIDC_ENABLED=true",
		"bad duration":  "HOLDFAST_SESSION_TTL=soon",
		"no login path": "HOLDFAST_PASSWORD_LOGIN=false",
		"bad proxy":     "HOLDFAST_TRUSTED_PROXIES=10.0.0.0/8,not-a-cidr",
	}
	for name, kv := range cases {
		t.Run(name, func(t *testing.T) {
			if name != "missing db" {
				t.Setenv("HOLDFAST_DATABASE_URL", "postgres://x")
			}
			if kv != "" {
				k, v, _ := strings.Cut(kv, "=")
				t.Setenv(k, v)
			}
			if _, err := Load(DefaultServer()); err == nil {
				t.Fatal("expected a validation error")
			}
		})
	}
}

func TestUnknownFileKeyFails(t *testing.T) {
	file := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(file, []byte("http:\n  adress: \":1\"\n"), 0o600)
	t.Setenv("HOLDFAST_CONFIG", file)
	t.Setenv("HOLDFAST_DATABASE_URL", "postgres://x")
	if _, err := Load(DefaultServer()); err == nil || !strings.Contains(err.Error(), "adress") {
		t.Fatalf("typo in config key must fail, got %v", err)
	}
}

func TestComposeDefaultsRefusedOffLocalhost(t *testing.T) {
	t.Setenv("HOLDFAST_CONFIG", "")
	t.Setenv("HOLDFAST_DATABASE_URL", "postgres://x")
	t.Setenv("HOLDFAST_ADMIN_PASSWORD", "change-me-please")
	t.Setenv("HOLDFAST_PUBLIC_URL", "http://localhost:8080")
	if _, err := Load(DefaultServer()); err != nil {
		t.Fatalf("localhost demo refused: %v", err)
	}
	t.Setenv("HOLDFAST_PUBLIC_URL", "https://holdfast.example.com")
	if _, err := Load(DefaultServer()); err == nil {
		t.Fatal("demo admin password accepted on a public URL")
	}
}

// The runner chart always sets HOLDFAST_ENROLL_TOKEN_FILE to an optional, often absent secret: that is a setting of
// its own, so it must not be read as the file form of HOLDFAST_ENROLL_TOKEN (the runner crash-looped on install).
func TestEnrollTokenFileIsItsOwnSetting(t *testing.T) {
	t.Setenv("HOLDFAST_SERVER", "https://hf.example")
	t.Setenv("HOLDFAST_STATE_DIR", t.TempDir())
	t.Setenv("HOLDFAST_ENROLL_TOKEN", "hfe_from_env")
	t.Setenv("HOLDFAST_ENROLL_TOKEN_FILE", filepath.Join(t.TempDir(), "missing", "token"))
	c, err := Load(DefaultRunner())
	if err != nil {
		t.Fatalf("a missing optional enroll-token file must not fail start-up: %v", err)
	}
	if c.EnrollToken != "hfe_from_env" || c.EnrollTokenFile == "" {
		t.Fatalf("token %q file %q", c.EnrollToken, c.EnrollTokenFile)
	}
}
