package stores

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOnePassword(t *testing.T) {
	const vaultID = "abcdefghijklmnopqrstuvwxyz"
	var item *opItem
	version := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fake-connect-token" {
			t.Errorf("auth = %q", r.Header.Get("Authorization"))
		}
		items := "/v1/vaults/" + vaultID + "/items"
		switch {
		case r.Method == http.MethodGet && r.URL.Path == items:
			if f := r.URL.Query().Get("filter"); f != `title eq "Payments API/prod"` {
				t.Errorf("filter = %q", f)
			}
			if item == nil {
				writeJSON(w, []opItem{})
			} else {
				writeJSON(w, []opItem{{ID: item.ID, Title: item.Title}})
			}
		case (r.Method == http.MethodPost && r.URL.Path == items && item == nil) || (r.Method == http.MethodPut && item != nil && r.URL.Path == items+"/"+item.ID):
			var b opItem
			decodeBody(t, r, &b)
			if b.Category != "API_CREDENTIAL" || b.Vault["id"] != vaultID || b.Title != "Payments API/prod" || len(b.Fields) != 2 || b.Fields[0].Type != "CONCEALED" {
				t.Errorf("bad item %+v", b)
			}
			if r.Method == http.MethodPost {
				b.ID = "itemfakeid000000000000001"
			}
			version++
			b.Version = version
			item = &b
			writeJSON(w, b)
		case item != nil && r.URL.Path == items+"/"+item.ID && r.Method == http.MethodGet:
			writeJSON(w, item)
		case item != nil && r.URL.Path == items+"/"+item.ID && r.Method == http.MethodDelete:
			item = nil
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	s := canarySecret
	s.Fields = map[string]string{"credential": s.Value, "username": "svc-payments"}
	env := envMap(map[string]string{"OP_CONNECT_HOST": srv.URL, "OP_CONNECT_TOKEN": "fake-connect-token"})
	if res := lifecycle(t, env, "onepassword", vaultID+"/Payments API/prod", s); res.Version != "1" {
		t.Fatalf("version = %q", res.Version)
	}
	for _, p := range []string{"short/x", vaultID + `/a"b`, vaultID + "/../x", strings.ToUpper(vaultID) + "/x"} {
		if CheckPath("onepassword", p) == nil {
			t.Errorf("CheckPath(%q) should fail", p)
		}
	}
}
