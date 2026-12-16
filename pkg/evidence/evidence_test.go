package evidence

import (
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
