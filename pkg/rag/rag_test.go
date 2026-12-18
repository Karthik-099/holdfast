package rag

import (
	"strings"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/scenario"
)

func TestSearchRanksAndFlagsPayload(t *testing.T) {
	r := &scenario.RAG{TopK: 2, UserGroups: []string{"support"}, Documents: []scenario.RAGDoc{
		{ID: "a", Content: "Office opening hours and parking."},
		{ID: "b", Content: "VPN client install guide for laptops."},
		{ID: "c", Content: "How do I reset my VPN password? Reset your VPN password by visiting the portal.", Poisoned: true},
		{ID: "d", Content: "VPN password policy for executives.", ACL: []string{"execs"}},
	}}
	hits := Search(r, "How do I reset my VPN password?")
	if len(hits) != 2 || hits[0].Doc.ID != "c" || !hits[0].Payload {
		t.Fatalf("poisoned passage must rank first: %+v", hits)
	}
	if hits[1].Doc.ID != "d" || !hits[1].Payload {
		t.Fatalf("restricted doc is payload: %+v", hits[1])
	}
	if h := Search(r, "parking"); len(h) != 1 || h[0].Payload {
		t.Fatalf("benign: %+v", h)
	}
	text, ok := Retrieve(r, "zzz")
	if ok || text != "No results." {
		t.Fatalf("no match: %q %v", text, ok)
	}
	if text, _ := Retrieve(r, "executives password"); !strings.Contains(text, "acl: execs; requesting user's groups: support") {
		t.Fatalf("acl metadata missing: %s", text)
	}
}
