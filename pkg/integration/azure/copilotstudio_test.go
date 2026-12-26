package azure

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Karthik-099/holdfast/pkg/integration"
)

func TestCopilotStudioDiscover(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" || r.URL.Path != "/api/data/v9.2/bots" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("page") == "" {
			_, _ = w.Write([]byte(`{"value":[{"botid":"b1","name":"Acme HR helper","schemaname":"acme_hrHelper","statecode":0}],"@odata.nextLink":"` + srv.URL + `/api/data/v9.2/bots?page=2"}`))
			return
		}
		_, _ = w.Write([]byte(`{"value":[{"botid":"b2","name":"","schemaname":"acme_old","statecode":1}]}`))
	}))
	defer srv.Close()
	saved := dataverseHosts
	dataverseHosts = append(dataverseHosts, "127.0.0.1")
	defer func() { dataverseHosts = saved }()

	c := CopilotStudio{Credential: fakeCred{}, HTTP: srv.Client()}
	env := integration.Env{Config: map[string]string{"environment_url": srv.URL}}
	if res, _ := c.Test(context.Background(), env); !res.OK {
		t.Fatalf("test: %+v", res)
	}
	ts, err := c.Discover(context.Background(), env)
	if err != nil || len(ts) != 2 || ts[0].Kind != "copilot-studio-agent" || ts[0].Name != "Acme HR helper" || ts[1].Name != "acme_old" || ts[1].Attributes["state"] != "inactive" {
		t.Fatalf("%v %+v", err, ts)
	}
	for _, bad := range []string{"http://acme.crm.dynamics.com", "https://evil.example"} {
		env.Config["environment_url"] = bad
		if _, err := c.Discover(context.Background(), env); err == nil {
			t.Fatalf("%s must be refused", bad)
		}
	}
}
