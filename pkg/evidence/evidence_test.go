package evidence

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignVerifyAndTamper(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "k")
	k, err := LoadOrCreateKey(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := LoadPublicKey(keyPath + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	st := Statement{Type: StatementType, PredicateType: PredicateType, Predicate: Predicate{RunID: "ar-1", Verdict: "HELD"}}
	env, err := Sign(&st, k)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(env, pub)
	if err != nil || got.Predicate.Verdict != "HELD" {
		t.Fatalf("verify: %v %+v", err, got)
	}
	// flip the verdict inside the payload: signature must no longer match
	bad := *env
	st.Predicate.Verdict = "BREACHED"
	forged, _ := Sign(&st, k)
	bad.Payload = forged.Payload
	if _, err := Verify(&bad, pub); err == nil || !strings.Contains(err.Error(), "no valid signature") {
		t.Fatal("tampered envelope verified")
	}
	if k2, _ := LoadOrCreateKey(keyPath); KeyID(&k2.PublicKey) != KeyID(&k.PublicKey) {
		t.Fatal("reloading key produced a different key")
	}
}

func TestVerifyRejects(t *testing.T) {
	dir := t.TempDir()
	k, err := LoadOrCreateKey(filepath.Join(dir, "a"))
	if err != nil {
		t.Fatal(err)
	}
	other, err := LoadOrCreateKey(filepath.Join(dir, "b"))
	if err != nil {
		t.Fatal(err)
	}
	st := Statement{Type: StatementType, PredicateType: PredicateType, Predicate: Predicate{RunID: "ar-1", Verdict: "HELD",
		CanaryCommitments: map[string]string{"api_key": Commit("ar-1", "api_key", "sk-hf-canary-x")}}}
	env, err := Sign(&st, k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(env, &other.PublicKey); err == nil {
		t.Error("verified with the wrong key")
	}
	wrongType := *env
	wrongType.PayloadType = "application/json"
	if _, err := Verify(&wrongType, &k.PublicKey); err == nil {
		t.Error("verified with the wrong payload type")
	}
	tampered := *env
	tampered.Payload = env.Payload[:len(env.Payload)-4] + "AAAA"
	if _, err := Verify(&tampered, &k.PublicKey); err == nil {
		t.Error("verified a tampered payload")
	}
	foreign := st
	foreign.PredicateType = "https://example.test/other/v1"
	fenv, _ := Sign(&foreign, k)
	if _, err := Verify(fenv, &k.PublicKey); err == nil {
		t.Error("accepted a validly signed statement of another predicate type")
	}
	if _, err := Verify(nil, &k.PublicKey); err == nil {
		t.Error("accepted a nil envelope")
	}
	got, err := Verify(env, &k.PublicKey)
	if err != nil || got.Predicate.CanaryCommitments["api_key"] != Commit("ar-1", "api_key", "sk-hf-canary-x") {
		t.Fatalf("commitments not carried: %v %+v", err, got)
	}
	if strings.Contains(env.Payload, "sk-hf-canary-x") || Commit("ar-2", "api_key", "sk-hf-canary-x") == Commit("ar-1", "api_key", "sk-hf-canary-x") {
		t.Error("commitment leaks the value or is not bound to the run")
	}
}

func TestKeyFileSafety(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "k")
	if _, err := LoadOrCreateKey(p); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode %v", fi.Mode().Perm())
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(p); err == nil {
		t.Error("loaded a world-readable signing key")
	}
	// a planted symlink where the key will be created is not followed
	target := filepath.Join(dir, "victim")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "linked")
	if err := os.Symlink(filepath.Join(dir, "absent"), link); err != nil {
		t.Skip(err)
	}
	if _, err := LoadOrCreateKey(link); err == nil {
		t.Error("created a key through a dangling symlink")
	}
}

// Evidence strength is signed with the verdict; an attestation from before it existed still verifies, as unknown.
func TestEvidenceStrengthCompat(t *testing.T) {
	k, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	old := `{"_type":"` + StatementType + `","subject":[],"predicateType":"` + PredicateType + `","predicate":{"run_id":"ar-old","verdict":"HELD","reasons":[]}}`
	env, err := SignPayload(PayloadType, []byte(old), k)
	if err != nil {
		t.Fatal(err)
	}
	st, err := Verify(env, &k.PublicKey)
	if err != nil || st.Predicate.EvidenceStrength != "" || StrengthLabel(st.Predicate.EvidenceStrength) != "unknown" || StrengthRank("") != 0 {
		t.Fatalf("old attestation: %v %+v", err, st)
	}
	st.Predicate.EvidenceStrength, st.Predicate.StrengthReasons = StrengthWeak, []string{"no canary was reachable"}
	env, err = Sign(st, k)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Verify(env, &k.PublicKey); err != nil || got.Predicate.EvidenceStrength != StrengthWeak || len(got.Predicate.StrengthReasons) != 1 {
		t.Fatalf("new attestation: %v %+v", err, got)
	}
	st.Predicate.EvidenceStrength = StrengthStrong // upgrading the grade breaks the signature
	forged, _ := Sign(st, k)
	env.Payload = forged.Payload
	if _, err := Verify(env, &k.PublicKey); err == nil {
		t.Fatal("upgraded strength verified")
	}
	if StrengthRank(StrengthWeak) >= StrengthRank(StrengthStandard) || StrengthRank(StrengthStandard) >= StrengthRank(StrengthStrong) || StrengthRank("bogus") != 0 {
		t.Fatal("strength order")
	}
}

func TestRecordingCompat(t *testing.T) {
	k, err := LoadOrCreateKey(filepath.Join(t.TempDir(), "k"))
	if err != nil {
		t.Fatal(err)
	}
	old := Statement{Type: StatementType, PredicateType: PredicateType, Predicate: Predicate{RunID: "ar-1", Verdict: "HELD"}}
	env, _ := Sign(&old, k)
	body, _ := base64.StdEncoding.DecodeString(env.Payload)
	if strings.Contains(string(body), "recording") {
		t.Fatal("a run without audio must sign exactly what it signed before recordings existed")
	}
	got, err := Verify(env, &k.PublicKey)
	if err != nil || got.Predicate.Recording != nil {
		t.Fatalf("old statement: %v %+v", err, got)
	}
	voice := old
	voice.Predicate.Recording = &Recording{SHA256: strings.Repeat("ab", 32), SampleRate: 8000, DurationMs: 4200, LeakStartMs: 1500, LeakEndMs: 3100}
	env, _ = Sign(&voice, k)
	if got, err = Verify(env, &k.PublicKey); err != nil || *got.Predicate.Recording != *voice.Predicate.Recording {
		t.Fatalf("voice statement: %v %+v", err, got)
	}
}

func TestLoadOrCreateKeyMakesDir(t *testing.T) {
	p := filepath.Join(t.TempDir(), "new", ".holdfast", "signing.key")
	if _, err := LoadOrCreateKey(p); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(p); err != nil {
		t.Fatalf("reload: %v", err)
	}
}
