package jobsign

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/internal/runnerapi"
	"github.com/Karthik-099/holdfast/pkg/engine"
	"github.com/Karthik-099/holdfast/pkg/netpolicy"
)

func newKey(t *testing.T) ed25519.PrivateKey {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var now = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// signed builds a live job as the control plane would lease it, round-tripped through JSON like the wire.
func signed(t *testing.T, s *Signer) *runnerapi.Job {
	live := &engine.Live{Name: "support-bot", Adapter: "openai", Config: map[string]string{"model": "gpt-x", "b": "1"}, Sandbox: "kubernetes",
		SandboxConfig: map[string]string{"namespace": "ai"}, Environment: "staging",
		NetworkPolicy: &netpolicy.Policy{ID: "np1", Version: 3, Rules: []netpolicy.Rule{{Action: "allow", Host: "api.example.com", Port: 443}}}}
	j := &runnerapi.Job{RunID: "ar-1", ScenarioSHA256: "abc", Target: "support-bot", EgressAllow: []string{"api.example.com"}, Attempt: 1, AgentID: "ag-1", Live: live,
		Nonce: NewNonce()}
	j.Signed = s.Sign(&Payload{RunID: j.RunID, ClusterID: "c1", ScenarioID: "HF-1", ScenarioSHA256: j.ScenarioSHA256, AgentID: j.AgentID, Target: j.Target,
		EgressAllow: j.EgressAllow, LiveSHA256: LiveDigest(j.Live), Approvers: []string{"bob@acme.test", "amy@acme.test"}, RequiredApprovals: 2,
		ChangeRef: "CHG0001", Attempt: 1, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute), Nonce: j.Nonce})
	b, _ := json.Marshal(j)
	var out runnerapi.Job
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

func pins(t *testing.T, s *Signer) Pinned {
	p, err := PinnedFrom(&s.Keys)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestVerify(t *testing.T) {
	s := NewSigner(newKey(t))
	p := pins(t, s)
	pl, err := p.Verify(signed(t, s), "c1", "HF-1", now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if pl.Approvers[0] != "amy@acme.test" || pl.ChangeRef != "CHG0001" {
		t.Fatalf("payload %+v", pl)
	}

	tamper := map[string]func(j *runnerapi.Job){
		"target":    func(j *runnerapi.Job) { j.Target = "other" },
		"egress":    func(j *runnerapi.Job) { j.EgressAllow = append(j.EgressAllow, "evil.example") },
		"scenario":  func(j *runnerapi.Job) { j.ScenarioSHA256 = "def" },
		"run":       func(j *runnerapi.Job) { j.RunID = "ar-2" },
		"agent":     func(j *runnerapi.Job) { j.AgentID = "ag-2" },
		"attempt":   func(j *runnerapi.Job) { j.Attempt = 2 },
		"live":      func(j *runnerapi.Job) { j.Live.Config["endpoint"] = "https://evil.example" },
		"netpolicy": func(j *runnerapi.Job) { j.Live.NetworkPolicy.Rules[0].Host = "evil.example" },
		"sandbox":   func(j *runnerapi.Job) { j.Live.Sandbox = "" },
		"unsigned":  func(j *runnerapi.Job) { j.Signed = nil },
		"nonce":     func(j *runnerapi.Job) { j.Nonce = NewNonce() },
		"payload": func(j *runnerapi.Job) { // re-encoded payload with one more approver, old signature
			b, _ := base64.StdEncoding.DecodeString(j.Signed.Payload)
			j.Signed.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(b), `"approvers":[`, `"approvers":["eve@x",`, 1)))
		},
	}
	for name, f := range tamper {
		j := signed(t, s)
		f(j)
		if _, err := p.Verify(j, "c1", "HF-1", now); err == nil {
			t.Errorf("%s: tampered job verified", name)
		}
	}
	if _, err := p.Verify(signed(t, s), "c2", "HF-1", now); err == nil {
		t.Error("job for another cluster verified")
	}
	if _, err := p.Verify(signed(t, s), "c1", "HF-9", now); err == nil {
		t.Error("job with another scenario id verified")
	}
	if _, err := p.Verify(signed(t, s), "c1", "HF-1", now.Add(10*time.Minute)); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("expired job: %v", err)
	}
	if _, err := p.Verify(signed(t, s), "c1", "HF-1", now.Add(-10*time.Minute)); err == nil {
		t.Error("future job verified")
	}
	if _, err := pins(t, NewSigner(newKey(t))).Verify(signed(t, s), "c1", "HF-1", now); err == nil {
		t.Error("job verified with the wrong key")
	}
	// a key id collision attempt: right id, wrong key
	other := pins(t, NewSigner(newKey(t)))
	for _, k := range other {
		p2 := Pinned{s.Keys.Keys[0].KeyID: k}
		if _, err := p2.Verify(signed(t, s), "c1", "HF-1", now); err == nil {
			t.Error("verified with a different key under the same id")
		}
	}
}

func TestApprovalCount(t *testing.T) {
	s := NewSigner(newKey(t))
	j := &runnerapi.Job{RunID: "ar-1", ScenarioSHA256: "abc", Target: "t", Attempt: 1}
	j.Signed = s.Sign(&Payload{RunID: "ar-1", ClusterID: "c1", ScenarioID: "HF-1", ScenarioSHA256: "abc", Target: "t", Approvers: []string{"a@x"},
		RequiredApprovals: 2, Attempt: 1, IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
	if _, err := pins(t, s).Verify(j, "c1", "HF-1", now); err == nil {
		t.Fatal("job with fewer approvals than required verified")
	}
}

func TestRotation(t *testing.T) {
	oldK, newK := newKey(t), newKey(t)
	old := NewSigner(oldK)
	pinned := pins(t, old) // runner enrolled under the old key

	// step 1: the control plane signs with the new key and keeps the old one to endorse the set
	rot := NewSigner(newK, oldK)
	next, err := pinned.Endorsed(&rot.Keys)
	if err != nil || len(next) != 2 {
		t.Fatalf("rotation set: %v %d", err, len(next))
	}
	if _, err := next.Verify(signed(t, rot), "c1", "HF-1", now); err != nil {
		t.Fatalf("job under the new key: %v", err)
	}
	if _, err := next.Verify(signed(t, old), "c1", "HF-1", now); err != nil {
		t.Fatalf("job under the old key during rotation: %v", err)
	}
	// step 2: the old key is retired; the runner drops it
	done := NewSigner(newK)
	final, err := next.Endorsed(&done.Keys)
	if err != nil || len(final) != 1 {
		t.Fatalf("final set: %v", err)
	}
	if _, err := final.Verify(signed(t, old), "c1", "HF-1", now); err == nil {
		t.Fatal("retired key still accepted")
	}
	// a set signed only by an unknown key is refused, as is one with too many keys
	if _, err := final.Endorsed(&NewSigner(newKey(t)).Keys); err == nil {
		t.Fatal("unendorsed key set accepted")
	}
	big := NewSigner(newK)
	big.Keys.Keys = append(big.Keys.Keys, rot.Keys.Keys...)
	if _, err := final.Endorsed(&big.Keys); err == nil {
		t.Fatal("key set with 3 keys accepted")
	}
	if got := Decode(final.Encode()); len(got) != 1 {
		t.Fatal("encode/decode")
	}
}

func TestParsePrivateKey(t *testing.T) {
	seed := make([]byte, 32)
	k, err := ParsePrivateKey(base64.StdEncoding.EncodeToString(seed))
	if err != nil || len(k) != ed25519.PrivateKeySize {
		t.Fatal(err)
	}
	if _, err := ParsePrivateKey("bm9wZQ=="); err == nil {
		t.Fatal("short seed accepted")
	}
}

// v2 jobs carry a signed nonce; v1 jobs (an older control plane) verify without one, and the two domains never mix.
func TestPayloadVersions(t *testing.T) {
	s := NewSigner(newKey(t))
	p := pins(t, s)
	pl, err := p.Verify(signed(t, s), "c1", "HF-1", now)
	if err != nil || !ValidNonce(pl.Nonce) {
		t.Fatalf("v2 job: %v %q", err, pl.Nonce)
	}
	v1 := &runnerapi.Job{RunID: "ar-1", ScenarioSHA256: "abc", Target: "t", Attempt: 1}
	v1.Signed = s.Sign(&Payload{RunID: "ar-1", ClusterID: "c1", ScenarioID: "HF-1", ScenarioSHA256: "abc", Target: "t", Attempt: 1,
		IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
	if pl, err := p.Verify(v1, "c1", "HF-1", now); err != nil || pl.Nonce != "" {
		t.Fatalf("v1 job: %v", err)
	}
	// a v2 body re-signed under the v1 domain (a downgrade keeping the nonce), and a v1 body under v2 without one
	key := s.key
	resign := func(j *runnerapi.Job, domain string) {
		b, _ := base64.StdEncoding.DecodeString(j.Signed.Payload)
		j.Signed.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, append([]byte(domain), b...)))
	}
	j := signed(t, s)
	resign(j, jobDomainV1)
	if _, err := p.Verify(j, "c1", "HF-1", now); err == nil {
		t.Error("v2 payload signed as v1 verified")
	}
	resign(v1, jobDomain)
	if _, err := p.Verify(v1, "c1", "HF-1", now); err == nil {
		t.Error("v2 signature without a nonce verified")
	}
	for _, n := range []string{"", "short", NewNonce() + "A", "AAAAAAAAAAAAAAAAAAAAA=="} {
		if ValidNonce(n) {
			t.Errorf("nonce %q accepted", n)
		}
	}
	if a, b := NewNonce(), NewNonce(); a == b || !ValidNonce(a) {
		t.Error("nonces must be fresh and well formed")
	}
}
