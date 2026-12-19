package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/auditchain"
	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/evidencepack"
)

func TestVerifyPackAndAuditCLI(t *testing.T) {
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	keyPath := filepath.Join(dir, "evidence.pem")
	_ = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600)

	var buf bytes.Buffer
	if err := evidencepack.Write(&buf, evidencepack.Manifest{Org: "Example Corp", Framework: "soc2", Generated: time.Now()}, map[string][]byte{"controls.csv": []byte("a,b\n")}, key); err != nil {
		t.Fatal(err)
	}
	packPath := filepath.Join(dir, "pack.zip")
	_ = os.WriteFile(packPath, buf.Bytes(), 0o600)
	if code, err := cmdVerifyPack([]string{packPath, "--key", keyPath}); code != 0 || err != nil {
		t.Fatalf("valid pack: %d %v", code, err)
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	oder, _ := x509.MarshalPKIXPublicKey(&other.PublicKey)
	otherPath := filepath.Join(dir, "other.pem")
	_ = os.WriteFile(otherPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: oder}), 0o600)
	if code, _ := cmdVerifyPack([]string{packPath, "--key", otherPath}); code != 1 {
		t.Fatalf("wrong key: exit %d, want 1", code)
	}

	// a two-entry log, a checkpoint at its head, then the log rewritten and re-chained
	var prev []byte
	var es []auditchain.Entry
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	for i, actor := range []string{"ana@example.com", "ben@example.com"} {
		h := auditchain.Hash(prev, "org-1", at, actor, "run.approve", "run", []byte("{}"))
		es = append(es, auditchain.Entry{ID: int64(i + 1), OrgID: "org-1", At: at, Actor: actor, Action: "run.approve", Object: "run", Detail: json.RawMessage("{}"), PrevHash: hex.EncodeToString(prev), Hash: hex.EncodeToString(h)})
		prev = h
	}
	write := func(es []auditchain.Entry) string {
		p := filepath.Join(dir, "audit.jsonl")
		var b bytes.Buffer
		for _, e := range es {
			_ = json.NewEncoder(&b).Encode(e)
		}
		_ = os.WriteFile(p, b.Bytes(), 0o600)
		return p
	}
	cpDir := filepath.Join(dir, "cps", "org-1")
	_ = os.MkdirAll(cpDir, 0o700)
	body, _ := json.Marshal(auditchain.Checkpoint{Type: auditchain.StatementType, OrgID: "org-1", Seq: 2, Entries: 2, HeadHash: es[1].Hash, At: at})
	env, _ := evidence.SignPayload(auditchain.CheckpointType, body, key)
	envb, _ := json.Marshal(env)
	_ = os.WriteFile(filepath.Join(cpDir, "2-1.json"), envb, 0o400)
	cps := filepath.Join(dir, "cps")
	if code, err := auditVerify(write(es), cps, keyPath); code != 0 || err != nil {
		t.Fatalf("intact log: %d %v", code, err)
	}
	es[0].Actor = "mallory@example.com"
	prev = nil
	for i := range es {
		h := auditchain.Hash(prev, "org-1", es[i].At, es[i].Actor, es[i].Action, es[i].Object, []byte("{}"))
		es[i].PrevHash, es[i].Hash = hex.EncodeToString(prev), hex.EncodeToString(h)
		prev = h
	}
	if code, _ := auditVerify(write(es), cps, keyPath); code != 1 {
		t.Fatalf("rewritten log: exit %d, want 1", code)
	}
}
