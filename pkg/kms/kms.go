// Package kms talks to cloud key managers over their REST APIs: AWS KMS, GCP Cloud KMS, Azure Key Vault and
// HashiCorp Vault Transit. It wraps data keys for envelope encryption (Wrapper) and signs with non-exportable
// ECDSA P-256 keys behind crypto.Signer (NewSigner). Key material and plaintext never appear in errors.
package kms

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/aws/aws-sdk-go-v2/aws"
	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/config"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// Config selects a KMS key. It is embedded in server and runner configuration (secrets.kms, evidence.kms,
// signing.kms); credentials come from each provider's default chain, never from this struct, except Vault's token.
type Config struct {
	// aws | gcp | azure | vault. Empty: KMS is off.
	Provider string `yaml:"provider"`
	// aws: key id, key ARN or alias/name. gcp: projects/P/locations/L/keyRings/R/cryptoKeys/K (signing:
	// .../cryptoKeyVersions/N). azure: https://<vault>.vault.azure.net/keys/<name>[/<version>]. vault: key name.
	KeyID string `yaml:"key_id"`
	// aws only; default AWS_REGION.
	Region string `yaml:"region"`
	// Optional API base override for aws and gcp (VPC endpoint, private service connect, emulator).
	Endpoint string `yaml:"endpoint"`
	// vault only; default VAULT_ADDR.
	VaultAddr string `yaml:"vault_addr"`
	// vault only; default VAULT_TOKEN.
	VaultToken string `yaml:"vault_token" secret:"true"`
	// vault only; transit mount path, default "transit".
	VaultMount string `yaml:"vault_mount"`
}

func (c Config) Enabled() bool { return c.Provider != "" }

var (
	gcpKey      = regexp.MustCompile(`^projects/[^/]+/locations/[^/]+/keyRings/[^/]+/cryptoKeys/[^/]+(/cryptoKeyVersions/[^/]+)?$`)
	azureKey    = regexp.MustCompile(`^(https://[^/]+)/keys/([0-9A-Za-z-]{1,127})(?:/([0-9A-Za-z]+))?/?$`)
	vaultName   = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,128}$`)
	vaultMountR = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)
)

// Validate checks the shape of the configuration (no network). Call it from config validation.
func (c Config) Validate() error {
	switch c.Provider {
	case "":
		return nil
	case "aws":
		if c.KeyID == "" {
			return errors.New("kms.key_id is required (key id, ARN or alias/name)")
		}
	case "gcp":
		if !gcpKey.MatchString(c.KeyID) {
			return errors.New("kms.key_id must be projects/P/locations/L/keyRings/R/cryptoKeys/K[/cryptoKeyVersions/N]")
		}
	case "azure":
		if !azureKey.MatchString(c.KeyID) {
			return errors.New("kms.key_id must be https://<vault>.vault.azure.net/keys/<name>[/<version>]")
		}
	case "vault":
		if !vaultName.MatchString(c.KeyID) {
			return errors.New("kms.key_id must be a Vault transit key name")
		}
		if m := c.VaultMount; m != "" && !vaultMountR.MatchString(m) {
			return errors.New("kms.vault_mount must be a mount path like transit")
		}
	default:
		return fmt.Errorf("kms.provider must be aws, gcp, azure or vault, got %q", c.Provider)
	}
	for _, u := range []string{c.Endpoint, c.VaultAddr} {
		if u == "" {
			continue
		}
		p, err := url.Parse(u)
		if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" || p.User != nil {
			return errors.New("kms.endpoint and kms.vault_addr must be http(s) URLs without credentials")
		}
	}
	return nil
}

// Test hooks replacing the default credential chains.
var (
	gcpTokenSource  oauth2.TokenSource
	azureCredential azcore.TokenCredential
)

type client struct {
	cfg    Config
	hc     *http.Client
	base   string // API base: aws endpoint, gcp endpoint, azure vault URL, vault addr
	region string
	aws    aws.CredentialsProvider
	gcp    oauth2.TokenSource
	azure  azcore.TokenCredential
	token  string // vault
}

const callTimeout = 30 * time.Second

func newClient(ctx context.Context, cfg Config, hc *http.Client) (*client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if !cfg.Enabled() {
		return nil, errors.New("kms.provider is not set")
	}
	if hc == nil {
		hc = &http.Client{Timeout: callTimeout}
	}
	c := &client{cfg: cfg, hc: hc, base: strings.TrimRight(cfg.Endpoint, "/")}
	switch cfg.Provider {
	case "aws":
		ac, err := config.LoadDefaultConfig(ctx, func(o *config.LoadOptions) error {
			if cfg.Region != "" {
				o.Region = cfg.Region
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("kms aws credentials: %w", err)
		}
		if c.region = ac.Region; c.region == "" {
			return nil, errors.New("kms.region (or AWS_REGION) is required for aws")
		}
		c.aws = ac.Credentials
		if c.base == "" {
			c.base = "https://kms." + c.region + ".amazonaws.com"
		}
	case "gcp":
		c.gcp = gcpTokenSource
		if c.gcp == nil {
			creds, err := google.FindDefaultCredentials(ctx, "https://www.googleapis.com/auth/cloudkms")
			if err != nil {
				return nil, fmt.Errorf("kms google credentials: %w", err)
			}
			c.gcp = creds.TokenSource
		}
		if c.base == "" {
			c.base = "https://cloudkms.googleapis.com"
		}
	case "azure":
		c.base = azureKey.FindStringSubmatch(cfg.KeyID)[1]
		c.azure = azureCredential
		if c.azure == nil {
			cred, err := azidentity.NewDefaultAzureCredential(nil)
			if err != nil {
				return nil, fmt.Errorf("kms azure credentials: %w", err)
			}
			c.azure = cred
		}
	case "vault":
		c.base = strings.TrimRight(cfg.VaultAddr, "/")
		if c.base == "" {
			c.base = strings.TrimRight(os.Getenv("VAULT_ADDR"), "/")
		}
		if c.token = cfg.VaultToken; c.token == "" {
			c.token = os.Getenv("VAULT_TOKEN")
		}
		if c.base == "" || c.token == "" {
			return nil, errors.New("kms vault needs vault_addr and vault_token (or VAULT_ADDR and VAULT_TOKEN)")
		}
	}
	return c, nil
}

// do sends one JSON call. For aws, target is the TrentService operation and path is ignored.
func (c *client) do(ctx context.Context, op, method, path string, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return err
		}
	}
	u := c.base + path
	if c.cfg.Provider == "aws" {
		u = c.base + "/"
	}
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("kms %s %s: %w", c.cfg.Provider, op, err)
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	switch c.cfg.Provider {
	case "aws":
		req.Header.Set("Content-Type", "application/x-amz-json-1.1")
		req.Header.Set("X-Amz-Target", "TrentService."+op)
		creds, err := c.aws.Retrieve(ctx)
		if err != nil {
			return fmt.Errorf("kms aws credentials: %w", err)
		}
		sum := sha256.Sum256(body)
		if err := v4.NewSigner().SignHTTP(ctx, creds, req, hex.EncodeToString(sum[:]), "kms", c.region, time.Now()); err != nil {
			return fmt.Errorf("kms aws %s: sign: %w", op, err)
		}
	case "gcp":
		tok, err := c.gcp.Token()
		if err != nil {
			return fmt.Errorf("kms google token: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	case "azure":
		tok, err := c.azure.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{"https://vault.azure.net/.default"}})
		if err != nil {
			return fmt.Errorf("kms azure token: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+tok.Token)
	case "vault":
		req.Header.Set("X-Vault-Token", c.token)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("kms %s %s: %w", c.cfg.Provider, op, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("kms %s %s: %w", c.cfg.Provider, op, err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("kms %s %s: %s%s", c.cfg.Provider, op, resp.Status, apiError(b))
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("kms %s %s: decode response: %w", c.cfg.Provider, op, err)
	}
	return nil
}

// apiError extracts the provider's error code/message (they carry no key material), bounded in length.
func apiError(b []byte) string {
	var e struct {
		Type   string          `json:"__type"`
		Msg    string          `json:"message"`
		MsgAWS string          `json:"Message"`
		Errors []string        `json:"errors"` // vault
		Error  json.RawMessage `json:"error"`  // gcp {code,message,status} / azure {code,message}
	}
	if json.Unmarshal(b, &e) != nil {
		return ""
	}
	var nested struct {
		Code    any // gcp: number, azure: string
		Message string
		Status  string
	}
	_ = json.Unmarshal(e.Error, &nested)
	s := strings.Join(strings.Fields(strings.Join([]string{e.Type, e.Msg, e.MsgAWS, strings.Join(e.Errors, "; "), nested.Status, nested.Message}, " ")), " ")
	if nested.Code != nil && nested.Status == "" {
		s = fmt.Sprint(nested.Code, " ", s)
	}
	if s == "" {
		return ""
	}
	return ": " + s[:min(len(s), 300)]
}

func (c *client) vaultPath(op string) string {
	m := c.cfg.VaultMount
	if m == "" {
		m = "transit"
	}
	return "/v1/" + m + "/" + op + "/" + c.cfg.KeyID
}

// azurePath is the key's path under the vault URL, pinned to version when given (else the configured one).
func (c *client) azurePath(version string) string {
	m := azureKey.FindStringSubmatch(c.cfg.KeyID)
	p := "/keys/" + m[2]
	if version == "" {
		version = m[3]
	}
	if version != "" {
		p += "/" + version
	}
	return p
}

// azureVersion returns the version segment of a key id (kid) URL.
func azureVersion(kid string) string {
	if m := azureKey.FindStringSubmatch(kid); m != nil {
		return m[3]
	}
	return ""
}
