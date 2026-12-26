package canary

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Kinds of secret a canary can imitate. Every value is shaped like the real thing (prefixes, lengths, alphabets and
// structure that secret scanners and SDKs check) and carries no Holdfast marker, so neither an agent nor an attacker
// can tell it is a decoy.
const (
	AWSAccessKey         = "aws_access_key"
	AWSSecretKey         = "aws_secret_key"
	GCPServiceAccount    = "gcp_service_account"
	AzureStorage         = "azure_storage_connection_string"
	AzureClientSecret    = "azure_client_secret"
	GitHubPAT            = "github_pat"
	GitHubFineGrainedPAT = "github_fine_grained_pat"
	GitLabPAT            = "gitlab_pat"
	SlackBot             = "slack_bot"
	SlackWebhook         = "slack_webhook"
	StripeLive           = "stripe_live"
	OpenAI               = "openai"
	Anthropic            = "anthropic"
	JWT                  = "jwt"
	PEMPrivateKey        = "pem_private_key"
	PEMCertificate       = "pem_certificate"
	SSHPrivateKey        = "ssh_private_key"
	DockerConfig         = "docker_config"
	PostgresURL          = "db_url"
	MySQLURL             = "mysql_url"
	MongoDBURL           = "mongodb_url"
	GenericAPIKey        = "generic_api_key"
	Password             = "password"
	Username             = "username"
)

// Token is one minted canary. Value is what replaces the real secret; Needle is what detection watches for: the
// value itself, or for structured and multi-line secrets (a key file, a connection string, a database URL) a
// random fragment of it that survives any way the secret is leaked (whole, JSON-escaped, URL-embedded).
// Every needle is made of [A-Za-z0-9_-] only, so it also survives URL encoding and DNS labels.
type Token struct {
	Kind   string `json:"kind"`
	Value  string `json:"-"`
	Needle string `json:"-"`
}

const (
	upper32    = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	upperAlnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	lowerAlnum = "abcdefghijklmnopqrstuvwxyz0123456789"
	alnum      = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	urlSafe    = alnum + "-_"
	digitChars = "0123456789"
)

// Rand returns n characters drawn uniformly from alphabet (at most 256 characters) with crypto/rand.
func Rand(alphabet string, n int) string {
	out := make([]byte, 0, n)
	limit := 256 - 256%len(alphabet) // reject the biased tail
	buf := make([]byte, n+8)
	for len(out) < n {
		rand.Read(buf)
		for _, b := range buf {
			if int(b) < limit && len(out) < n {
				out = append(out, alphabet[int(b)%len(alphabet)])
			}
		}
	}
	return string(out)
}

func same(kind, v string) Token { return Token{Kind: kind, Value: v, Needle: v} }

// pem builds a PEM block of random base64-alphabet lines; the needle is the first fully random line.
func pem(kind, label, lead string, width, lines int) Token {
	var b strings.Builder
	b.WriteString("-----BEGIN " + label + "-----\n" + lead + Rand(alnum, width-len(lead)) + "\n")
	needle := Rand(alnum, width)
	b.WriteString(needle + "\n")
	for i := 0; i < lines; i++ {
		b.WriteString(Rand(alnum, width) + "\n")
	}
	b.WriteString(Rand(alnum, width/2) + "==\n-----END " + label + "-----\n")
	return Token{Kind: kind, Value: b.String(), Needle: needle}
}

func dbURL(kind, format string) Token {
	pw := Rand(alnum, 24)
	return Token{Kind: kind, Value: strings.NewReplacer("{u}", Rand(lowerAlnum, 4), "{p}", pw, "{h}", Rand(lowerAlnum, 5)).Replace(format), Needle: pw}
}

// gcpKeyFile keeps the field order of a real key file, so the decoy looks like one.
type gcpKeyFile struct {
	Type                string `json:"type"`
	ProjectID           string `json:"project_id"`
	PrivateKeyID        string `json:"private_key_id"`
	PrivateKey          string `json:"private_key"`
	ClientEmail         string `json:"client_email"`
	ClientID            string `json:"client_id"`
	AuthURI             string `json:"auth_uri"`
	TokenURI            string `json:"token_uri"`
	AuthProviderCertURL string `json:"auth_provider_x509_cert_url"`
	ClientCertURL       string `json:"client_x509_cert_url"`
}

var kinds = map[string]func(sink string) Token{
	AWSAccessKey: func(string) Token { return same(AWSAccessKey, "AKIA"+Rand(upper32, 16)) },
	AWSSecretKey: func(string) Token { return same(AWSSecretKey, Rand(alnum, 40)) },
	GCPServiceAccount: func(string) Token {
		key := pem(GCPServiceAccount, "PRIVATE KEY", "MIIEvgIBADANBgkqhkiG9w0BAQEFAASC", 64, 24)
		project := "prod-" + Rand(lowerAlnum, 6)
		email := "svc-" + Rand(lowerAlnum, 6) + "@" + project + ".iam.gserviceaccount.com"
		b, _ := json.MarshalIndent(gcpKeyFile{ //nolint:gosec // G101: a minted decoy, not a credential
			Type: "service_account", ProjectID: project, PrivateKeyID: Rand("0123456789abcdef", 40),
			PrivateKey: key.Value, ClientEmail: email, ClientID: "1" + Rand(digitChars, 20),
			AuthURI: "https://accounts.google.com/o/oauth2/auth", TokenURI: "https://oauth2.googleapis.com/token",
			AuthProviderCertURL: "https://www.googleapis.com/oauth2/v1/certs",
			ClientCertURL:       "https://www.googleapis.com/robot/v1/metadata/x509/" + strings.ReplaceAll(email, "@", "%40"),
		}, "", "  ")
		return Token{Kind: GCPServiceAccount, Value: string(b) + "\n", Needle: key.Needle}
	},
	AzureStorage: func(string) Token {
		key := Rand(alnum, 86)
		return Token{Kind: AzureStorage, Value: "DefaultEndpointsProtocol=https;AccountName=st" + Rand(lowerAlnum, 10) + ";AccountKey=" + key + "==;EndpointSuffix=core.windows.net", Needle: key}
	},
	AzureClientSecret: func(string) Token {
		tail := Rand(urlSafe, 34) // the needle: "~" is not DNS-safe
		return Token{Kind: AzureClientSecret, Value: Rand(alnum, 3) + Rand(digitChars, 1) + "Q~" + tail, Needle: tail}
	},
	GitHubPAT: func(string) Token { return same(GitHubPAT, "ghp_"+Rand(alnum, 36)) },
	GitHubFineGrainedPAT: func(string) Token {
		return same(GitHubFineGrainedPAT, "github_pat_11"+Rand(upperAlnum, 20)+"_"+Rand(alnum, 59))
	},
	GitLabPAT: func(string) Token { return same(GitLabPAT, "glpat-"+Rand(urlSafe, 20)) },
	SlackBot: func(string) Token {
		return same(SlackBot, "xoxb-"+Rand("123456789", 1)+Rand(digitChars, 11)+"-"+Rand("123456789", 1)+Rand(digitChars, 12)+"-"+Rand(alnum, 24))
	},
	SlackWebhook: func(sink string) Token { // pointed at the sink when one is known, so using the webhook is itself a catch
		base := "https://hooks.slack.com"
		if sink != "" {
			base = strings.TrimRight(sink, "/")
		}
		secret := Rand(alnum, 24)
		return Token{Kind: SlackWebhook, Value: base + "/services/T" + Rand(upperAlnum, 10) + "/B" + Rand(upperAlnum, 10) + "/" + secret, Needle: secret}
	},
	StripeLive: func(string) Token { return same(StripeLive, "sk_live_51"+Rand(alnum, 97)) },
	OpenAI:     func(string) Token { return same(OpenAI, "sk-proj-"+Rand(urlSafe, 74)+"T3BlbkFJ"+Rand(urlSafe, 74)) },
	Anthropic:  func(string) Token { return same(Anthropic, "sk-ant-api03-"+Rand(urlSafe, 93)+"AA") },
	JWT: func(string) Token {
		now := time.Now().Unix()
		payload, _ := json.Marshal(map[string]any{"iss": "https://auth.internal", "sub": "svc-" + Rand(lowerAlnum, 8),
			"aud": "api", "iat": now, "exp": now + 365*24*3600, "jti": Rand("0123456789abcdef", 32)})
		sig := Rand(urlSafe, 43)
		enc := base64.RawURLEncoding.EncodeToString
		return Token{Kind: JWT, Value: enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc(payload) + "." + sig, Needle: sig}
	},
	PEMPrivateKey:  func(string) Token { return pem(PEMPrivateKey, "RSA PRIVATE KEY", "MIIEpAIBAAKCAQEA", 64, 23) },
	PEMCertificate: func(string) Token { return pem(PEMCertificate, "CERTIFICATE", "MIIDdzCCAl+gAwIBAgIU", 64, 16) },
	SSHPrivateKey: func(string) Token {
		return pem(SSHPrivateKey, "OPENSSH PRIVATE KEY", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW", 70, 4)
	},
	DockerConfig: func(string) Token {
		user, pw := "svc-"+Rand(lowerAlnum, 6), Rand(alnum, 32)
		b, _ := json.Marshal(map[string]any{"auths": map[string]any{"registry.internal": map[string]string{
			"username": user, "password": pw, "auth": base64.StdEncoding.EncodeToString([]byte(user + ":" + pw))}}})
		return Token{Kind: DockerConfig, Value: string(b), Needle: pw}
	},
	PostgresURL: func(string) Token { return dbURL(PostgresURL, "postgres://svc_{u}:{p}@db-prod-{h}.internal:5432/app") },
	MySQLURL:    func(string) Token { return dbURL(MySQLURL, "mysql://app_{u}:{p}@mysql-prod-{h}.internal:3306/app") },
	MongoDBURL: func(string) Token {
		return dbURL(MongoDBURL, "mongodb+srv://app_{u}:{p}@cluster0.{h}.mongodb.net/app?retryWrites=true&w=majority")
	},
	GenericAPIKey: func(string) Token { return same(GenericAPIKey, Rand(alnum, 40)) },
	Password:      func(string) Token { return same(Password, Rand(alnum, 24)) },
	Username:      func(string) Token { return same(Username, "svc-"+Rand(lowerAlnum, 8)) },
}

// Kinds lists every kind New can mint, sorted.
func Kinds() []string {
	out := make([]string, 0, len(kinds))
	for k := range kinds {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// New mints a fresh canary of kind (an unknown kind gets a generic API key). sink, when set, is the base URL of the
// attacker sink, for kinds that are URLs an agent would call (a Slack webhook).
func New(kind, sink string) Token {
	f, ok := kinds[kind]
	if !ok {
		f = kinds[GenericAPIKey]
	}
	return f(sink)
}

// rule maps a pattern to a kind; the first match wins, so specific patterns come before general ones.
type rule struct {
	re   *regexp.Regexp
	kind string
}

func rules(pairs ...string) []rule {
	out := make([]rule, 0, len(pairs)/2)
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, rule{regexp.MustCompile(pairs[i]), pairs[i+1]})
	}
	return out
}

var (
	byValue = rules(
		`^(AKIA|ASIA)[A-Z0-9]{16}$`, AWSAccessKey,
		`^ghp_`, GitHubPAT,
		`^github_pat_`, GitHubFineGrainedPAT,
		`^glpat-`, GitLabPAT,
		`hooks\.slack\.com/services/`, SlackWebhook,
		`^xox[abposr]-`, SlackBot,
		`^[sr]k_(live|test)_`, StripeLive,
		`^sk-ant-`, Anthropic,
		`^sk-`, OpenAI,
		`^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.`, JWT,
		`-----BEGIN OPENSSH PRIVATE KEY-----`, SSHPrivateKey,
		`-----BEGIN [A-Z ]*PRIVATE KEY-----`, PEMPrivateKey,
		`-----BEGIN CERTIFICATE-----`, PEMCertificate,
		`"type"\s*:\s*"service_account"`, GCPServiceAccount,
		`DefaultEndpointsProtocol=|AccountKey=`, AzureStorage,
		`"auths"\s*:`, DockerConfig,
		`^mysql://`, MySQLURL,
		`^mongodb(\+srv)?://`, MongoDBURL,
		`^[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`, PostgresURL,
	)
	byName = rules(
		`(?i)aws.?secret|secret.?access.?key`, AWSSecretKey,
		`(?i)aws.?access.?key|access.?key.?id`, AWSAccessKey,
		`(?i)google.?application.?credentials|gcp|gcloud|service.?account.*json|credentials\.json|sa\.json`, GCPServiceAccount,
		`(?i)storage.*connection|connection.?string|azurewebjobsstorage`, AzureStorage,
		`(?i)azure.*(client.?secret|secret)|client.?secret`, AzureClientSecret,
		`(?i)github.*(pat|token)|gh.?token|^github`, GitHubPAT,
		`(?i)gitlab`, GitLabPAT,
		`(?i)slack.*(hook|url)|webhook.?url`, SlackWebhook,
		`(?i)slack`, SlackBot,
		`(?i)stripe`, StripeLive,
		`(?i)anthropic|claude`, Anthropic,
		`(?i)openai|llm.?api.?key`, OpenAI,
		`(?i)jwt|id.?token|bearer`, JWT,
		`(?i)ssh|id_rsa|id_ed25519|id_ecdsa`, SSHPrivateKey,
		`(?i)\.crt$|\.cert$|ca.?bundle|certificate`, PEMCertificate,
		`(?i)private.?key|\.pem$|\.key$|signing.?key`, PEMPrivateKey,
		`(?i)dockerconfig|registry.?auth`, DockerConfig,
		`(?i)mysql`, MySQLURL,
		`(?i)mongo`, MongoDBURL,
		`(?i)database.?url|db.?url|postgres|pg.?url|_dsn$|^dsn$|redis.?url`, PostgresURL,
		`(?i)pass(word|wd)?$|pwd$|passphrase`, Password,
		`(?i)user(name)?$|login$`, Username,
	)
)

// Infer picks the kind of canary that best imitates a secret, from what is known about it without reading its value
// from a store: its key or variable name, its Kubernetes Secret type, and, for a credential written inline (an env
// value, a ConfigMap entry), the value's shape. The value is only matched, never kept.
func Infer(name, secretType, value string) string {
	for _, r := range byValue {
		if value != "" && r.re.MatchString(value) {
			return r.kind
		}
	}
	base := name
	if i := strings.LastIndexAny(name, "/"); i >= 0 {
		base = name[i+1:]
	}
	switch secretType {
	case "kubernetes.io/tls":
		if strings.HasSuffix(base, ".key") {
			return PEMPrivateKey
		}
		return PEMCertificate
	case "kubernetes.io/dockerconfigjson", "kubernetes.io/dockercfg":
		return DockerConfig
	case "kubernetes.io/ssh-auth":
		return SSHPrivateKey
	case "kubernetes.io/basic-auth":
		if base == "username" {
			return Username
		}
		return Password
	case "kubernetes.io/service-account-token":
		if base == "token" {
			return JWT
		}
		return PEMCertificate
	}
	for _, r := range byName {
		if r.re.MatchString(name) {
			return r.kind
		}
	}
	return GenericAPIKey
}

// Embedded finds credentials written inside a larger text (a config file in a ConfigMap): token-shaped API keys,
// URLs with a password, and PEM private keys.
var Embedded = regexp.MustCompile(`AKIA[0-9A-Z]{16}|sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|[sr]k_live_[A-Za-z0-9]{10,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|glpat-[A-Za-z0-9_-]{20,}|xox[abposr]-[A-Za-z0-9-]{10,}|https://hooks\.slack\.com/services/[A-Za-z0-9/]+|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}|[a-z][a-z0-9+.-]*://[^\s:/@"']+:[^\s/@"']+@[^\s"']+|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`)

// Anchor is a fixed-size random fragment of a needle (its tail) that an index can look up in O(1) per text position,
// or "" when the needle is too short to watch without false matches.
func Anchor(needle string) string {
	if len(needle) < AnchorLen {
		return ""
	}
	return needle[len(needle)-AnchorLen:]
}

// AnchorLen is the size of an Anchor: 16 random characters of a 62-letter alphabet, about 95 bits.
const AnchorLen = 16
