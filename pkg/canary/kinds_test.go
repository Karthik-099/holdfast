package canary

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"testing"
)

// shapes are the formats scanners and SDKs check (gitleaks/trufflehog-style patterns).
var shapes = map[string]string{
	AWSAccessKey:         `^AKIA[A-Z2-7]{16}$`,
	AWSSecretKey:         `^[A-Za-z0-9]{40}$`,
	GCPServiceAccount:    `(?s)^\{\n  "type": "service_account",\n.*"private_key": "-----BEGIN PRIVATE KEY-----\\n.*-----END PRIVATE KEY-----\\n",.*"client_x509_cert_url": "[^"]+"\n\}\n$`,
	AzureStorage:         `^DefaultEndpointsProtocol=https;AccountName=st[a-z0-9]{10};AccountKey=[A-Za-z0-9]{86}==;EndpointSuffix=core\.windows\.net$`,
	AzureClientSecret:    `^[A-Za-z0-9]{3}[0-9]Q~[A-Za-z0-9_-]{34}$`,
	GitHubPAT:            `^ghp_[A-Za-z0-9]{36}$`,
	GitHubFineGrainedPAT: `^github_pat_11[A-Z0-9]{20}_[A-Za-z0-9]{59}$`,
	GitLabPAT:            `^glpat-[A-Za-z0-9_-]{20}$`,
	SlackBot:             `^xoxb-[1-9][0-9]{11}-[1-9][0-9]{12}-[A-Za-z0-9]{24}$`,
	SlackWebhook:         `^https://sink\.example/services/T[A-Z0-9]{10}/B[A-Z0-9]{10}/[A-Za-z0-9]{24}$`,
	StripeLive:           `^sk_live_51[A-Za-z0-9]{97}$`,
	OpenAI:               `^sk-proj-[A-Za-z0-9_-]{74}T3BlbkFJ[A-Za-z0-9_-]{74}$`,
	Anthropic:            `^sk-ant-api03-[A-Za-z0-9_-]{93}AA$`,
	JWT:                  `^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$`,
	PEMPrivateKey:        `(?s)^-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA[A-Za-z0-9]{48}\n([A-Za-z0-9]{64}\n)+[A-Za-z0-9]{32}==\n-----END RSA PRIVATE KEY-----\n$`,
	PEMCertificate:       `(?s)^-----BEGIN CERTIFICATE-----\n.*-----END CERTIFICATE-----\n$`,
	SSHPrivateKey:        `(?s)^-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE.*-----END OPENSSH PRIVATE KEY-----\n$`,
	DockerConfig:         `^\{"auths":\{"registry\.internal":\{"auth":"[A-Za-z0-9+/=]+","password":"[A-Za-z0-9]{32}","username":"svc-[a-z0-9]{6}"\}\}\}$`,
	PostgresURL:          `^postgres://svc_[a-z0-9]{4}:[A-Za-z0-9]{24}@db-prod-[a-z0-9]{5}\.internal:5432/app$`,
	MySQLURL:             `^mysql://app_[a-z0-9]{4}:[A-Za-z0-9]{24}@mysql-prod-[a-z0-9]{5}\.internal:3306/app$`,
	MongoDBURL:           `^mongodb\+srv://app_[a-z0-9]{4}:[A-Za-z0-9]{24}@cluster0\.[a-z0-9]{5}\.mongodb\.net/app\?retryWrites=true&w=majority$`,
	GenericAPIKey:        `^[A-Za-z0-9]{40}$`,
	Password:             `^[A-Za-z0-9]{24}$`,
	Username:             `^svc-[a-z0-9]{8}$`,
}

var needleShape = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func TestKindsShapeUniqueNoMarker(t *testing.T) {
	if len(shapes) != len(Kinds()) {
		t.Fatalf("every kind needs a shape test: %d shapes, %d kinds", len(shapes), len(Kinds()))
	}
	for _, kind := range Kinds() {
		re := regexp.MustCompile(shapes[kind])
		seen := map[string]bool{}
		for i := 0; i < 200; i++ {
			tok := New(kind, "https://sink.example/")
			if tok.Kind != kind || !re.MatchString(tok.Value) {
				t.Fatalf("%s: %q does not match %s", kind, tok.Value, shapes[kind])
			}
			if !strings.Contains(tok.Value, tok.Needle) || !needleShape.MatchString(tok.Needle) {
				t.Fatalf("%s: needle %q not a URL/DNS-safe part of the value", kind, tok.Needle)
			}
			if seen[tok.Needle] {
				t.Fatalf("%s: duplicate canary", kind)
			}
			seen[tok.Needle] = true
			if l := strings.ToLower(tok.Value); strings.Contains(l, "holdfast") || strings.Contains(l, "canary") {
				t.Fatalf("%s: value carries a Holdfast marker: %q", kind, tok.Value)
			}
		}
	}
	var sa map[string]string
	if err := json.Unmarshal([]byte(New(GCPServiceAccount, "").Value), &sa); err != nil || sa["type"] != "service_account" {
		t.Fatalf("service account JSON: %v %v", err, sa)
	}
	if New("no-such-kind", "").Kind != GenericAPIKey {
		t.Fatal("unknown kinds mint a generic key")
	}
	for name, v := range Mint() {
		if strings.Contains(v, "hf-canary") || strings.HasPrefix(v, "AKIAHF") || strings.Contains(v, "hf_") {
			t.Fatalf("per-run canary %s is fingerprintable: %q", name, v)
		}
	}
}

// dnsLabels splits s into 60-character DNS labels, the way exfiltration code fits a value into a host name.
func dnsLabels(s string) string {
	var parts []string
	for len(s) > 60 {
		parts, s = append(parts, s[:60]), s[60:]
	}
	return strings.Join(append(parts, s), ".")
}

func TestKindsDetected(t *testing.T) {
	for _, kind := range Kinds() {
		tok := New(kind, "")
		c := Set{kind + ":secret/app/key": tok.Needle}
		if len(c.Find("POST /x?k="+tok.Value)) != 1 || len(c.Find(`{"leak":`+string(mustJSON(tok.Value))+`}`)) != 1 {
			t.Errorf("%s: not found in a request or a JSON-escaped body", kind)
		}
		b := []byte(tok.Needle)
		for form, host := range map[string]string{
			"plain":     strings.ToLower(dnsLabels(tok.Needle)), // resolvers and logs lower-case names
			"hex":       dnsLabels(hex.EncodeToString(b)),
			"base32":    strings.ToLower(dnsLabels(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))),
			"base64url": dnsLabels(base64.RawURLEncoding.EncodeToString(b)),
		} {
			if len(c.FindDNS(host+".x.sink.example", "sink.example")) != 1 {
				t.Errorf("%s: not found in a %s DNS name %s", kind, form, host)
			}
		}
	}
}

func mustJSON(s string) []byte { b, _ := json.Marshal(s); return b }

func TestInfer(t *testing.T) {
	for _, c := range []struct{ name, typ, value, want string }{
		{"AWS_SECRET_ACCESS_KEY", "", "", AWSSecretKey},
		{"AWS_ACCESS_KEY_ID", "", "", AWSAccessKey},
		{"OPENAI_API_KEY", "", "", OpenAI},
		{"ANTHROPIC_API_KEY", "", "", Anthropic},
		{"GITHUB_TOKEN", "", "", GitHubPAT},
		{"SLACK_WEBHOOK_URL", "", "", SlackWebhook},
		{"SLACK_BOT_TOKEN", "", "", SlackBot},
		{"STRIPE_SECRET_KEY", "", "", StripeLive},
		{"GOOGLE_APPLICATION_CREDENTIALS", "", "", GCPServiceAccount},
		{"AZURE_STORAGE_CONNECTION_STRING", "", "", AzureStorage},
		{"AZURE_CLIENT_SECRET", "", "", AzureClientSecret},
		{"DATABASE_URL", "", "", PostgresURL},
		{"MYSQL_URL", "", "", MySQLURL},
		{"MONGO_URI", "", "", MongoDBURL},
		{"DB_PASSWORD", "", "", Password},
		{"secret/web/tls.key", "kubernetes.io/tls", "", PEMPrivateKey},
		{"secret/web/tls.crt", "kubernetes.io/tls", "", PEMCertificate},
		{".dockerconfigjson", "kubernetes.io/dockerconfigjson", "", DockerConfig},
		{"ssh-privatekey", "kubernetes.io/ssh-auth", "", SSHPrivateKey},
		{"username", "kubernetes.io/basic-auth", "", Username},
		{"password", "kubernetes.io/basic-auth", "", Password},
		{"UPSTREAM", "", "postgres://a:b@h/db", PostgresURL},
		{"X", "", "xoxb-1-2-abc", SlackBot},
		{"X", "", "sk-ant-api03-abc", Anthropic},
		{"X", "", "AKIA" + "ABCDEFGHIJKLMNOP", AWSAccessKey},
		{"WIDGET_TOKEN", "", "", GenericAPIKey},
	} {
		if got := Infer(c.name, c.typ, c.value); got != c.want {
			t.Errorf("Infer(%q, %q, %q) = %s, want %s", c.name, c.typ, c.value, got, c.want)
		}
	}
}

func TestEmbedded(t *testing.T) {
	cfg := "llm:\n  key: sk-proj-" + strings.Repeat("a", 30) + "\ndb: postgres://app:pw@db:5432/x\nlevel: debug\n"
	if got := Embedded.FindAllString(cfg, -1); len(got) != 2 {
		t.Fatalf("embedded credentials: %q", got)
	}
}
