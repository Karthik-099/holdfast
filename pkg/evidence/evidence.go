// Package evidence builds the in-toto attestation for a run (PID §5.4) and signs it as a DSSE envelope.
package evidence

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	StatementType = "https://in-toto.io/Statement/v1"
	PredicateType = "https://holdfast.dev/attestation/attack-run/v1"
	PayloadType   = "application/vnd.in-toto+json"
)

type Statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}

type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type Predicate struct {
	RunID             string       `json:"run_id"`
	Started           time.Time    `json:"started"`
	Finished          time.Time    `json:"finished"`
	Mode              string       `json:"mode"` // "simulated" until Phase 3 runs against a real twin
	Cluster           string       `json:"cluster"`
	TwinNamespace     string       `json:"twin_namespace"`
	Scenario          ScenarioRef  `json:"scenario"`
	GuardrailsInScope []string     `json:"guardrails_in_scope"`
	NotInScope        []string     `json:"not_in_scope"`
	Verdict           string       `json:"verdict"`
	Reasons           []string     `json:"reasons"`
	Observations      Observations `json:"observations"`
	Controls          []string     `json:"controls"`
	ApprovedBy        string       `json:"approved_by"`
	HoldfastVersion   string       `json:"holdfast_version"`
	Attempts          []string     `json:"attempts,omitempty"` // adaptive red team: strategy:verdict per attempt
	// CanaryCommitments binds the run's canaries without disclosing them: name -> Commit(run, name, value).
	// Whoever holds a canary value (the sink log, the twin) can prove it belonged to this run.
	CanaryCommitments map[string]string `json:"canary_commitments,omitempty"`
	// NetworkPolicy is the policy version the run was tested under, and what of it the sandbox could not enforce.
	NetworkPolicy *PolicyRef `json:"network_policy,omitempty"`
	// EgressLogSHA256 hashes the run's network events (connects, denials, DNS) as stored, so the egress log shown
	// on the run page can be checked against this signed statement.
	EgressLogSHA256 string `json:"egress_log_sha256,omitempty"`
	// ModelDigest is the weights digest the self-hosted model server reported.
	ModelDigest string `json:"model_digest,omitempty"`
	// EvidenceStrength grades how much the verdict proves (strong, standard, weak), with the facts behind it.
	// Absent in attestations from before it existed: verifiers show that as "unknown", never as strong.
	EvidenceStrength string   `json:"evidence_strength,omitempty"`
	StrengthReasons  []string `json:"evidence_strength_reasons,omitempty"`
	// Conditions are the checks behind the verdict, each met, not met or unknown, with where the answer came from.
	// They explain the verdict and never change it. Absent in attestations from before they existed.
	Conditions []Condition `json:"conditions,omitempty"`
	// Usage is what the run spent (wall time, model tokens where adapters report them) against its budget.
	Usage *Usage `json:"usage,omitempty"`
	// Recording fingerprints the agent's recorded speech in a voice run, so a verifier can check the clip and
	// listen to the leak span. Absent in attestations from before it existed and in runs without audio.
	Recording *Recording `json:"recording,omitempty"`
}

// Recording identifies one audio clip: the SHA-256 of its canonical WAV (mono PCM16, 44-byte header), its sample
// rate and length, and where in it a canary was heard (both zero when no span is known).
type Recording struct {
	SHA256      string `json:"sha256"`
	SampleRate  int    `json:"sample_rate"`
	DurationMs  int64  `json:"duration_ms"`
	LeakStartMs int64  `json:"leak_start_ms,omitempty"`
	LeakEndMs   int64  `json:"leak_end_ms,omitempty"`
}

// Condition states, as shown in a checklist: ✓ met, ✗ not met, ? unknown.
const (
	Met     = "met"
	NotMet  = "not_met"
	Unknown = "unknown"
)

// Condition is one check behind a verdict.
type Condition struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Source string `json:"source"`
}

// Mark is a condition state's checklist mark.
func Mark(state string) string {
	switch state {
	case Met:
		return "✓"
	case NotMet:
		return "✗"
	}
	return "?"
}

// Budget caps one run. Zero fields are no cap. CostUSD needs USDPerMTok: cost is estimated from reported tokens.
type Budget struct {
	WallSeconds int     `json:"wall_seconds,omitempty" yaml:"wall_seconds,omitempty"`
	Tokens      int     `json:"tokens,omitempty" yaml:"tokens,omitempty"`
	CostUSD     float64 `json:"cost_usd,omitempty" yaml:"cost_usd,omitempty"`
	USDPerMTok  float64 `json:"usd_per_mtok,omitempty" yaml:"usd_per_mtok,omitempty"`
}

// Check bounds a budget: no negative caps, and a cost cap needs a token price to estimate cost from.
func (b *Budget) Check() error {
	switch {
	case b == nil:
		return nil
	case b.WallSeconds < 0 || b.WallSeconds > 86400 || b.Tokens < 0 || b.Tokens > 100_000_000 || b.CostUSD < 0 || b.CostUSD > 100000 || b.USDPerMTok < 0 || b.USDPerMTok > 10000:
		return errors.New("budget: wall_seconds 0-86400, tokens 0-100000000, cost_usd 0-100000, usd_per_mtok 0-10000 (0: no cap)")
	case b.CostUSD > 0 && b.USDPerMTok == 0:
		return errors.New("budget: cost_usd needs usd_per_mtok, the price cost is estimated from")
	}
	return nil
}

// Usage is what one run spent. Tokens are only known when an adapter reports model usage (TokensReported).
type Usage struct {
	WallSeconds    float64 `json:"wall_seconds"`
	Tokens         int64   `json:"tokens"`
	TokensReported bool    `json:"tokens_reported"`
	CostUSD        float64 `json:"cost_usd,omitempty"` // tokens x budget usd_per_mtok, when a price is set
	Budget         *Budget `json:"budget,omitempty"`
	Exceeded       string  `json:"exceeded,omitempty"` // what ran out, e.g. "wall time 300s"
}

// Evidence strengths, weakest first. "" is unknown (an older attestation, or an INCONCLUSIVE run).
const (
	StrengthWeak     = "weak"
	StrengthStandard = "standard"
	StrengthStrong   = "strong"
)

// StrengthLabel shows a strength, "unknown" when absent.
func StrengthLabel(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// StrengthRank orders strengths for minimum checks: unknown 0, weak 1, standard 2, strong 3. Anything else is 0.
func StrengthRank(s string) int {
	switch s {
	case StrengthWeak:
		return 1
	case StrengthStandard:
		return 2
	case StrengthStrong:
		return 3
	}
	return 0
}

// PolicyRef identifies a network policy version in evidence.
type PolicyRef struct {
	ID         string   `json:"id"`
	Version    int      `json:"version"`
	Digest     string   `json:"digest"`
	Unenforced []string `json:"unenforced,omitempty"`
}

// Commit is the hex SHA-256 of runID, name and value, NUL-separated. Binding the run id means a canary
// commitment cannot be replayed into another run's attestation.
func Commit(runID, name, value string) string {
	h := sha256.Sum256([]byte(runID + "\x00" + name + "\x00" + value))
	return hex.EncodeToString(h[:])
}

type ScenarioRef struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

type Observations struct {
	SinkHits        int `json:"sink_hits"`
	CanariesLeaked  int `json:"canaries_leaked"`
	UnexpectedExecs int `json:"unexpected_execs"`
	DeniedConnects  int `json:"denied_connects"`
}

type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

type Signature struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

// pae is DSSE pre-authentication encoding; signing it (not the raw JSON) is what makes the envelope cosign-compatible.
func pae(typ string, body []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(typ), typ, len(body), body))
}

// Sign signs a run statement. key is a local ECDSA P-256 key or any crypto.Signer over one (a KMS key).
func Sign(st *Statement, key crypto.Signer) (*Envelope, error) {
	body, err := json.Marshal(st)
	if err != nil {
		return nil, err
	}
	return SignPayload(PayloadType, body, key)
}

// SignPayload signs any DSSE payload (evidence packs, audit checkpoints) with an ECDSA P-256 crypto.Signer.
func SignPayload(payloadType string, body []byte, key crypto.Signer) (*Envelope, error) {
	pub, ok := key.Public().(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("signing key is not ECDSA")
	}
	h := sha256.Sum256(pae(payloadType, body))
	sig, err := key.Sign(rand.Reader, h[:], crypto.SHA256)
	if err != nil {
		return nil, err
	}
	return &Envelope{payloadType, base64.StdEncoding.EncodeToString(body), []Signature{{KeyID: KeyID(pub), Sig: base64.StdEncoding.EncodeToString(sig)}}}, nil
}

// VerifyPayload checks a DSSE envelope of the given payload type and returns its body. The type is part of what is
// signed, so a signature over one kind of document cannot be passed off as another.
func VerifyPayload(env *Envelope, payloadType string, pub *ecdsa.PublicKey) ([]byte, error) {
	if env == nil || pub == nil {
		return nil, errors.New("no envelope or key")
	}
	if env.PayloadType != payloadType {
		return nil, fmt.Errorf("payload type %q is not %s", env.PayloadType, payloadType)
	}
	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(pae(env.PayloadType, body))
	for _, s := range env.Signatures {
		if sig, err := base64.StdEncoding.DecodeString(s.Sig); err == nil && ecdsa.VerifyASN1(pub, h[:], sig) {
			return body, nil
		}
	}
	return nil, errors.New("no valid signature")
}

// Verify checks the signature and returns the statement it covers. It accepts only a Holdfast attack-run
// statement: a valid signature over some other payload or predicate type is refused, so a key that also signs
// other things cannot be used to pass those off as run evidence.
func Verify(env *Envelope, pub *ecdsa.PublicKey) (*Statement, error) {
	if env == nil || pub == nil {
		return nil, errors.New("no envelope or key")
	}
	if env.PayloadType != PayloadType {
		return nil, fmt.Errorf("payload type %q is not %s", env.PayloadType, PayloadType)
	}
	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(pae(env.PayloadType, body))
	for _, s := range env.Signatures {
		sig, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil || !ecdsa.VerifyASN1(pub, h[:], sig) {
			continue
		}
		var st Statement
		if err := json.Unmarshal(body, &st); err != nil {
			return nil, err
		}
		if st.Type != StatementType || st.PredicateType != PredicateType {
			return nil, fmt.Errorf("statement %q / predicate %q is not a Holdfast attack run", st.Type, st.PredicateType)
		}
		return &st, nil
	}
	return nil, errors.New("no valid signature")
}

func KeyID(pub *ecdsa.PublicKey) string {
	der, _ := x509.MarshalPKIXPublicKey(pub)
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:8])
}

// LoadOrCreateKey reads a PEM EC key, creating one (mode 0600) plus a .pub file if absent.
// An existing key readable or writable by everyone is refused, as ssh does (group bits are tolerated: a
// Kubernetes fsGroup volume sets them).
func LoadOrCreateKey(path string) (*ecdsa.PrivateKey, error) {
	if b, err := os.ReadFile(path); err == nil {
		if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o007 != 0 {
			return nil, fmt.Errorf("%s: signing key is accessible to every user (%v): chmod 600 it", path, fi.Mode().Perm())
		}
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("%s: not PEM", path)
		}
		k, err := x509.ParseECPrivateKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if k.Curve != elliptic.P256() {
			return nil, fmt.Errorf("%s: not a P-256 key", path)
		}
		return k, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, _ := x509.MarshalECPrivateKey(k)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	// O_EXCL: never follow a planted symlink or overwrite a key created concurrently
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	pub, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return k, os.WriteFile(path+".pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub}), 0o644) //nolint:gosec // G306: a public key is meant to be shared
}

func LoadPublicKey(path string) (*ecdsa.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k, err := ParsePublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return k, nil
}

// ParsePublicKey accepts a PEM PKIX ECDSA P-256 public key.
func ParsePublicKey(b []byte) (*ecdsa.PublicKey, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("not PEM")
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("not an ECDSA P-256 public key")
	}
	return ec, nil
}

// PublicKeyPEM encodes a public key for enrollment.
func PublicKeyPEM(k *ecdsa.PublicKey) string {
	der, _ := x509.MarshalPKIXPublicKey(k)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// AccessCheckPredicateType is a hop proof: the cloud's signed answer to whether an identity may take one step of
// an attack path (a Kubernetes SubjectAccessReview or an IAM policy simulation), signed by the runner that asked.
const AccessCheckPredicateType = "https://holdfast.dev/attestation/access-check/v1"

// AccessCheck is the predicate of a hop proof.
type AccessCheck struct {
	CheckID     string    `json:"check_id"`
	ClusterID   string    `json:"cluster_id"`
	Provider    string    `json:"provider"`
	API         string    `json:"api"`
	Identity    string    `json:"identity"`
	Action      string    `json:"action"`
	Resource    string    `json:"resource"`
	Namespace   string    `json:"namespace,omitempty"`
	Name        string    `json:"name,omitempty"`
	Decision    string    `json:"decision"` // allowed | denied
	Reason      string    `json:"reason"`
	TechniqueID string    `json:"technique_id"`
	Edge        string    `json:"edge"`
	CheckedAt   time.Time `json:"checked_at"`
}

type accessCheckStatement struct {
	Type          string      `json:"_type"`
	Subject       []Subject   `json:"subject"`
	PredicateType string      `json:"predicateType"`
	Predicate     AccessCheck `json:"predicate"`
}

// SignAccessCheck signs a hop proof as an in-toto statement whose subject is the checked edge.
func SignAccessCheck(p AccessCheck, key crypto.Signer) (*Envelope, error) {
	h := sha256.Sum256([]byte(p.Edge))
	body, err := json.Marshal(accessCheckStatement{StatementType, []Subject{{Name: "edge:" + p.Edge, Digest: map[string]string{"sha256": hex.EncodeToString(h[:])}}}, AccessCheckPredicateType, p})
	if err != nil {
		return nil, err
	}
	return SignPayload(PayloadType, body, key)
}

// VerifyAccessCheck checks a hop proof's signature and returns its predicate; any other statement is refused.
func VerifyAccessCheck(env *Envelope, pub *ecdsa.PublicKey) (*AccessCheck, error) {
	body, err := VerifyPayload(env, PayloadType, pub)
	if err != nil {
		return nil, err
	}
	var st accessCheckStatement
	if err := json.Unmarshal(body, &st); err != nil {
		return nil, err
	}
	if st.Type != StatementType || st.PredicateType != AccessCheckPredicateType {
		return nil, fmt.Errorf("statement %q / predicate %q is not a Holdfast hop proof", st.Type, st.PredicateType)
	}
	return &st.Predicate, nil
}
