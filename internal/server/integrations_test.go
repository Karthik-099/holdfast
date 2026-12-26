package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/internal/config"
	"github.com/Karthik-099/holdfast/internal/runner"
)

// fakeMCP is a minimal authenticated MCP server exposing one high-agency tool.
func fakeMCP(auth string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != auth {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
		}
		b, _ := io.ReadAll(r.Body)
		json.Unmarshal(b, &req)
		result := `{}`
		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "s1")
			result = `{"protocolVersion":"2025-06-18","serverInfo":{"name":"ops-mcp","version":"1"},"capabilities":{"tools":{}}}`
		case "notifications/initialized":
			w.WriteHeader(202)
			return
		case "tools/list":
			result = `{"tools":[{"name":"run_command","description":"Execute a shell command."}]}`
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%v,"result":%s}`, req.ID, result)
	}))
}

func TestIntegrationTasks(t *testing.T) {
	d := testDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := testConfig()
	cfg.Bootstrap = config.Bootstrap{OrgName: "Acme", AdminEmail: "admin@acme.test", AdminPassword: adminPW, ClusterName: "local", EnrollToken: "hfe_test"}
	s, err := New(d, log, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RunBootstrap(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.LoadContent(ctx); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()
	rn, err := runner.New(ctx, runnerConfig(ts.URL, "hfe_test", t.TempDir()), log)
	if err != nil {
		t.Fatal(err)
	}
	go rn.Run(ctx)
	mcp := fakeMCP("Bearer s3cret-value")
	defer mcp.Close()

	admin := newClient(t, ts.URL)
	admin.login("admin@acme.test", adminPW)
	var specs []struct{ Provider string }
	admin.must("GET", "/api/v1/integrations/providers", nil, &specs)
	if len(specs) != 16 { // aws, azure, azure-foundry, cloudflare, copilot-studio, docker, external, gcp, host, kubernetes, langfuse, langsmith, mcp, okta, agentforce, voice
		t.Fatalf("providers: %+v", specs)
	}
	var clusters []Cluster
	admin.must("GET", "/api/v1/clusters", nil, &clusters)

	req := map[string]any{"cluster_id": clusters[0].ID, "provider": "mcp", "name": "ops",
		"config": map[string]string{"endpoints": mcp.URL, "auth_value": "Bearer s3cret-value"}}
	if code := admin.do("POST", "/api/v1/integrations", map[string]any{"cluster_id": clusters[0].ID, "provider": "mcp", "name": "x",
		"config": map[string]string{"endpoints": mcp.URL, "typo": "1"}}, nil); code != 400 {
		t.Fatalf("unknown config field accepted: %d", code)
	}
	var created struct {
		ID     string `json:"id"`
		TaskID string `json:"task_id"`
	}
	admin.must("POST", "/api/v1/integrations", req, &created)

	wait := func(cond func(Integration) bool) Integration {
		t.Helper()
		var last any
		for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			var got struct{ Integration Integration }
			admin.must("GET", "/api/v1/integrations/"+created.ID, nil, &got)
			last = got
			if cond(got.Integration) {
				return got.Integration
			}
		}
		t.Fatalf("integration did not reach the expected state: %+v", last)
		return Integration{}
	}
	it := wait(func(i Integration) bool { return i.LastStatus != nil })
	if *it.LastStatus != "ok" || strings.Join(it.SecretKeys, ",") != "auth_value" || it.Config["auth_value"] != "" {
		t.Fatalf("after test: %+v", it)
	}

	// credentials are encrypted at rest and never come back through the API
	var raw []byte
	s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT secrets FROM integrations WHERE id=$1`, created.ID).Scan(&raw)
	})
	if len(raw) == 0 || strings.Contains(string(raw), "s3cret") {
		t.Fatal("secret stored in plaintext")
	}

	admin.must("POST", "/api/v1/integrations/"+created.ID+"/discover", nil, nil)
	wait(func(i Integration) bool { return i.Targets == 1 })
	var targets []TargetRow
	admin.must("GET", "/api/v1/targets?findings=true", nil, &targets)
	if len(targets) != 1 || targets[0].Kind != "mcp-server" || len(targets[0].Findings) == 0 {
		t.Fatalf("targets: %+v", targets)
	}

	// an edit that leaves the secret empty keeps it, and re-tests the connection
	admin.must("PATCH", "/api/v1/integrations/"+created.ID, map[string]any{"config": map[string]string{"auth_value": "", "protocol_version": "2025-03-26"}}, nil)
	it = wait(func(i Integration) bool {
		return i.Config["protocol_version"] == "2025-03-26" && i.LastCheckedAt != nil
	})
	if len(it.SecretKeys) != 1 {
		t.Fatalf("secret lost on edit: %+v", it)
	}
	if code := admin.do("PATCH", "/api/v1/integrations/"+created.ID, map[string]any{"provider": "aws"}, nil); code != 400 {
		t.Fatalf("provider change accepted: %d", code)
	}

	// a wrong credential is reported as an error status, not a crash
	admin.must("PATCH", "/api/v1/integrations/"+created.ID, map[string]any{"config": map[string]string{"auth_value": "Bearer wrong"}}, nil)
	time.Sleep(300 * time.Millisecond)
	wait(func(i Integration) bool { return i.LastStatus != nil && *i.LastStatus == "error" })

	// the scheduler queues due discoveries once, not again while one is pending
	s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE integrations SET next_discovery_at = now() - interval '1 minute'`)
		return err
	})
	if n, err := s.EnqueueDiscoveries(ctx); err != nil || n != 1 {
		t.Fatalf("enqueue: %d %v", n, err)
	}
	if n, _ := s.EnqueueDiscoveries(ctx); n != 0 {
		t.Fatalf("re-enqueued a pending discovery: %d", n)
	}

	// without an encryption key, secret fields are refused rather than stored in the clear. A second server on the
	// same database: flipping s.box under the running runner's lease would race.
	nokeyCfg := *cfg
	nokeyCfg.Secrets.EncryptionKey = ""
	nk, err := New(d, log, &nokeyCfg)
	if err != nil {
		t.Fatal(err)
	}
	nts := httptest.NewServer(nk.Handler())
	defer nts.Close()
	nkAdmin := newClient(t, nts.URL)
	nkAdmin.login("admin@acme.test", adminPW)
	req["name"] = "nokey"
	if code := nkAdmin.do("POST", "/api/v1/integrations", req, nil); code != 400 {
		t.Fatalf("secret stored without key: %d", code)
	}

	viewer := newClient(t, ts.URL)
	admin.must("POST", "/api/v1/users", map[string]string{"email": "v@acme.test", "name": "V", "password": adminPW, "role": "viewer"}, nil)
	viewer.login("v@acme.test", adminPW)
	if code := viewer.do("POST", "/api/v1/integrations/"+created.ID+"/discover", nil, nil); code != 403 {
		t.Fatalf("viewer queued discovery: %d", code)
	}
	admin.must("DELETE", "/api/v1/integrations/"+created.ID, nil, nil)
	admin.must("GET", "/api/v1/targets", nil, &targets)
	if len(targets) != 0 {
		t.Fatal("targets must go with their integration")
	}
}
