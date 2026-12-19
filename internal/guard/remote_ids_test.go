package guard

import (
	"encoding/json"
	"testing"
	"time"
)

// The gateway's id table must not grow without bound: answered, expired and session-ended ids leave it, a full
// table refuses new requests, and an answer to an id no longer in flight is dropped (the guard could not check it).
func TestRemoteIDTableBounded(t *testing.T) {
	oldMax, oldTTL := maxIDs, idTTL
	t.Cleanup(func() { maxIDs, idTTL = oldMax, oldTTL })
	maxIDs = 3
	g := &Guard{}
	if err := g.Init(); err != nil {
		t.Fatal(err)
	}
	rp := &Remote{Guard: g}
	list := func(id int) []byte {
		return []byte(`{"jsonrpc":"2.0","id":` + string(rune('0'+id)) + `,"method":"tools/list"}`)
	}
	for i := 1; i <= 3; i++ {
		if out, ref := rp.fromClient(list(i), "s1"); out == nil || ref != nil {
			t.Fatalf("request %d refused: %s", i, ref)
		}
	}
	if out, ref := rp.fromClient(list(4), "s2"); out != nil || ref == nil {
		t.Fatal("a full id table must refuse the request")
	}
	if len(rp.ids) != 3 || len(g.pending) != 3 {
		t.Fatalf("ids=%d pending=%d", len(rp.ids), len(g.pending))
	}

	// session end drops every id of the session, in the guard too
	rp.dropSession("s1")
	if len(rp.ids) != 0 || len(g.pending) != 0 {
		t.Fatalf("after session end ids=%d pending=%d", len(rp.ids), len(g.pending))
	}
	// an answer to a dropped id is withheld, not passed unchecked
	if out := rp.fromServer([]byte(`{"jsonrpc":"2.0","id":"hfg-1","result":{"tools":[]}}`)); out != nil {
		t.Fatalf("stale answer passed: %s", out)
	}

	// expired entries are swept when the table is full
	idTTL = time.Millisecond
	for i := 1; i <= 3; i++ {
		rp.fromClient(list(i), "s3")
	}
	time.Sleep(5 * time.Millisecond)
	if out, ref := rp.fromClient(list(5), "s3"); out == nil || ref != nil {
		t.Fatalf("expired ids not swept: %s", ref)
	}
	if len(rp.ids) != 1 {
		t.Fatalf("ids=%d after sweep", len(rp.ids))
	}

	// an answer removes its id and gets the client's id back
	idTTL = time.Minute
	out, _ := rp.fromClient(list(6), "s3")
	var m struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(out, &m)
	ans := rp.fromServer([]byte(`{"jsonrpc":"2.0","id":"` + m.ID + `","result":{"tools":[]}}`))
	if string(ans) == "" || !json.Valid(ans) || rp.knownID(m.ID) {
		t.Fatalf("answer: %s known=%v", ans, rp.knownID(m.ID))
	}
	var back struct {
		ID int `json:"id"`
	}
	_ = json.Unmarshal(ans, &back)
	if back.ID != 6 {
		t.Fatalf("client id not restored: %s", ans)
	}
}
