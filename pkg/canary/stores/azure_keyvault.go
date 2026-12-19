package stores

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

func init() {
	register("azure_keyvault",
		"path vault-name/secret-name; env AZURE_TENANT_ID+AZURE_CLIENT_ID+AZURE_CLIENT_SECRET (else DefaultAzureCredential: workload/managed identity)",
		checkKeyVaultPath, openKeyVault)
}

// azureCredential replaces the credential chain in tests.
var azureCredential azcore.TokenCredential

var (
	kvVaultName  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{1,22}[A-Za-z0-9]$`)
	kvSecretName = regexp.MustCompile(`^[0-9A-Za-z-]{1,127}$`)
)

func checkKeyVaultPath(p string) error {
	parts, err := splitN(p, 2, "vault-name/secret-name")
	if err != nil {
		return err
	}
	if !kvVaultName.MatchString(parts[0]) {
		return errors.New("vault name must be 3-24 letters, digits and dashes, starting with a letter")
	}
	if !kvSecretName.MatchString(parts[1]) {
		return errors.New("secret name must be 1-127 letters, digits and dashes")
	}
	return nil
}

type keyVault struct {
	base string // with a {vault} placeholder
	cred azcore.TokenCredential
}

func openKeyVault(env Env) (Store, error) {
	base := "https://{vault}.vault.azure.net"
	if o := env("HOLDFAST_AZURE_KEYVAULT_URL"); o != "" {
		// validate with the placeholder filled in: url.Parse rejects braces in a host
		if _, err := apiBase("HOLDFAST_AZURE_KEYVAULT_URL", strings.ReplaceAll(o, "{vault}", "vault")); err != nil {
			return nil, err
		}
		base = strings.TrimRight(o, "/")
	}
	cred := azureCredential
	if cred == nil {
		tenant, id, secret := env("AZURE_TENANT_ID"), env("AZURE_CLIENT_ID"), env("AZURE_CLIENT_SECRET")
		var err error
		switch {
		case tenant != "" && id != "" && secret != "":
			cred, err = azidentity.NewClientSecretCredential(tenant, id, secret, nil)
		case secret != "": // tenant+client id alone is AKS workload identity, handled by the default chain
			return nil, errors.New("AZURE_CLIENT_SECRET needs AZURE_TENANT_ID and AZURE_CLIENT_ID")
		default:
			cred, err = azidentity.NewDefaultAzureCredential(nil)
		}
		if err != nil {
			return nil, fmt.Errorf("azure credentials: %w", err)
		}
	}
	return &keyVault{base: base, cred: cred}, nil
}

func (k *keyVault) call(ctx context.Context, op, method, p string, in, out any) error {
	tok, err := k.cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{"https://vault.azure.net/.default"}})
	if err != nil {
		return fmt.Errorf("azure token: %w", err)
	}
	vaultName, name, _ := strings.Cut(p, "/")
	u := strings.ReplaceAll(k.base, "{vault}", vaultName) + "/secrets/" + url.PathEscape(name) + "?api-version=7.4"
	return apiJSON(ctx, defaultClient, op, method, u, map[string]string{"Authorization": "Bearer " + tok.Token}, in, out)
}

func (k *keyVault) Plant(ctx context.Context, p string, s Secret) (Result, error) {
	ct := "text/plain"
	if len(s.Fields) > 1 {
		ct = "application/json"
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := k.call(ctx, "key vault set", http.MethodPut, p, map[string]string{"value": s.Payload(), "contentType": ct}, &out); err != nil {
		return Result{}, err
	}
	return Result{Version: path.Base(out.ID)}, nil
}

func (k *keyVault) Rotate(ctx context.Context, p string, s Secret) (Result, error) {
	return k.Plant(ctx, p, s)
}

// Revoke soft-deletes the secret (Key Vault keeps it for its retention period unless purged).
func (k *keyVault) Revoke(ctx context.Context, p string) error {
	return k.call(ctx, "key vault delete", http.MethodDelete, p, nil, nil)
}

func (k *keyVault) Verify(ctx context.Context, p, value string) error {
	var out struct {
		Value string `json:"value"`
	}
	if err := k.call(ctx, "key vault get", http.MethodGet, p, nil, &out); err != nil {
		return err
	}
	return contains(out.Value, value)
}
