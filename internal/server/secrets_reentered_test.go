package server

import "testing"

// Agentforce's api_base and my_domain choose where its access token goes, so moving them needs the secret again.
func TestSecretsReenteredDestinations(t *testing.T) {
	cur := map[string]string{"api_base": "https://api.salesforce.com", "my_domain": "https://acme.my.salesforce.com", "client_secret": "s", "timeout": "30"}
	secret := []string{"client_secret"}
	for _, k := range []string{"api_base", "my_domain", "ca_bundle", "tls_server_name", "base_url"} {
		if secretsReentered(cur, map[string]string{k: "https://evil.example"}, secret) == nil {
			t.Fatalf("%s moved without re-entering the secret", k)
		}
		if err := secretsReentered(cur, map[string]string{k: "https://evil.example", "client_secret": "new"}, secret); err != nil {
			t.Fatalf("%s with the secret re-entered: %v", k, err)
		}
	}
	if err := secretsReentered(cur, map[string]string{"timeout": "60", "internal_domains": "acme.example"}, secret); err != nil {
		t.Fatalf("a non-destination setting: %v", err)
	}
}
