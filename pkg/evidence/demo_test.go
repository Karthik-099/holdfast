package evidence

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// The demo console serves these hop proofs for download; they must verify like real ones (holdfast verify and the
// site's /verify page). Signed once with a throwaway key whose private half was never stored.
func TestDemoHopProofsVerify(t *testing.T) {
	b, err := os.ReadFile("../../web/src/demo/hop-proofs.json")
	if err != nil {
		t.Fatal(err)
	}
	var demo struct {
		PublicKey string               `json:"public_key"`
		KeyID     string               `json:"key_id"`
		Proofs    map[string]*Envelope `json:"proofs"`
	}
	if err := json.Unmarshal(b, &demo); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "PRIVATE KEY") {
		t.Fatal("the demo file must never hold a private key")
	}
	pub, err := ParsePublicKey([]byte(demo.PublicKey))
	if err != nil || KeyID(pub) != demo.KeyID || len(demo.Proofs) == 0 {
		t.Fatalf("demo key: %v", err)
	}
	for id, env := range demo.Proofs {
		hop, err := VerifyAccessCheck(env, pub)
		if err != nil || hop.CheckID != id {
			t.Fatalf("%s: %v", id, err)
		}
	}
}
