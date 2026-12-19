package auditchain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/evidence"
)

func chain(n int) []Entry {
	var out []Entry
	var prev []byte
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	for i := 1; i <= n; i++ {
		d := json.RawMessage(`{"b":1,"a":"x"}`)
		c, _ := Canon(d)
		h := Hash(prev, "org-1", at, "ana@example.com", "run.approve", "run", c)
		out = append(out, Entry{ID: int64(i * 10), OrgID: "org-1", At: at, Actor: "ana@example.com", Action: "run.approve", Object: "run", Detail: d, PrevHash: hex.EncodeToString(prev), Hash: hex.EncodeToString(h)})
		prev, at = h, at.Add(time.Minute)
	}
	return out
}

// rechain recomputes every hash from i on: what a DB superuser does to hide an edit from the chain check alone.
func rechain(es []Entry) {
	var prev []byte
	for i := range es {
		c, _ := Canon(es[i].Detail)
		h := Hash(prev, es[i].OrgID, es[i].At, es[i].Actor, es[i].Action, es[i].Object, c)
		es[i].PrevHash, es[i].Hash = hex.EncodeToString(prev), hex.EncodeToString(h)
		prev = h
	}
}

func TestVerifyDetectsRewrite(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	es := chain(5)
	cp := &Checkpoint{Type: StatementType, OrgID: "org-1", Seq: es[3].ID, Entries: 4, HeadHash: es[3].Hash, At: time.Now().UTC()}
	body, _ := json.Marshal(cp)
	env, err := evidence.SignPayload(CheckpointType, body, key)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(env, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if r := Verify(es, []*Checkpoint{got}); !r.Intact {
		t.Fatalf("intact log: %+v", r)
	}

	edited := append([]Entry(nil), es...)
	edited[1].Actor = "mallory@example.com"
	if r := Verify(edited, nil); r.Intact {
		t.Fatal("an edited entry must break the chain")
	}
	rechain(edited) // the superuser recomputes the chain: only the checkpoint catches it
	if r := Verify(edited, nil); !r.Intact {
		t.Fatalf("rechained log verifies on its own: %+v", r)
	}
	if r := Verify(edited, []*Checkpoint{got}); r.Intact || r.BreakID != es[3].ID {
		t.Fatalf("checkpoint must detect the rewrite: %+v", r)
	}

	dropped := append(append([]Entry(nil), es[:2]...), es[3:]...)
	rechain(dropped)
	if r := Verify(dropped, []*Checkpoint{got}); r.Intact {
		t.Fatal("a removed entry must be detected")
	}
	if r := Verify(es[:3], []*Checkpoint{got}); r.Intact {
		t.Fatal("a truncated tail must be detected")
	}

	// tampered checkpoint and wrong payload type
	env.Payload = env.Payload[:len(env.Payload)-4] + "AAAA"
	if _, err := Open(env, &key.PublicKey); err == nil {
		t.Fatal("tampered checkpoint must not verify")
	}
	other, _ := evidence.SignPayload("application/vnd.in-toto+json", body, key)
	if _, err := Open(other, &key.PublicKey); err == nil {
		t.Fatal("another payload type must not pass as a checkpoint")
	}
}
