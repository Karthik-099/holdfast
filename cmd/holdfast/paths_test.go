package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Karthik-099/holdfast/pkg/evidence"
	"github.com/Karthik-099/holdfast/pkg/paths"
)

// fakeCTEM answers like a CTEM product's MCP server: list_attack_paths pages, get_attack_path with path_summary.
func fakeCTEM(t *testing.T) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer s3cret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var result any = map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}}
		switch req.Params.Name {
		case "list_attack_paths":
			result = map[string]any{"content": []any{map[string]any{"type": "text", "text": `{"attack_paths":[{"id":"ap-1","name":"web to exports"}],"total":1}`}}}
		case "get_attack_path":
			result = map[string]any{"structuredContent": map[string]any{"path_summary": map[string]any{
				"nodes": []any{map[string]any{"id": "n1", "name": "Threat Actor", "type": "Public Internet"}, map[string]any{"id": "n2", "name": "web", "type": "K8s Container", "properties": map[string]any{"namespace": "support", "replicas": 2}},
					map[string]any{"id": "n3", "name": "acme-customer-exports", "type": "S3 Bucket"}},
				"edges": []any{map[string]any{"source": "n1", "target": "n2", "technique": "Exploit Public-Facing Application"}, map[string]any{"source": "n2", "target": "n3", "technique": "Read objects from S3"}}}}}
		}
		if req.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
}

func TestPathsImportFromMCP(t *testing.T) {
	srv := fakeCTEM(t)
	defer srv.Close()
	doc, err := importMCP(context.Background(), srv.URL, "Bearer s3cret", "job-7", "")
	if err != nil {
		t.Fatal(err)
	}
	doc.Source = "Northwind CTEM"
	if err := doc.Validate(); err != nil {
		t.Fatal(err)
	}
	p := doc.Paths[0]
	if p.ID != "ap-1" || len(p.Nodes) != 3 || len(p.Edges) != 2 || p.Nodes[1].Attributes["replicas"] != "2" || p.Edges[1].Technique != "Read objects from S3" {
		t.Fatalf("converted: %+v", p)
	}
	if _, err := importMCP(context.Background(), srv.URL, "", "job-7", ""); err == nil {
		t.Fatal("no token accepted")
	}
	for _, bad := range []string{"http://ctem.example.com/mcp", "file:///etc/passwd", "https://user:pw@ctem.example.com/"} {
		if _, err := mcpURL(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if _, err := mcpURL("http://127.0.0.1:8080/mcp"); err != nil {
		t.Error(err)
	}
}

func TestVerifyHopProof(t *testing.T) {
	dir := t.TempDir()
	key, err := evidence.LoadOrCreateKey(filepath.Join(dir, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	env, _ := evidence.SignAccessCheck(evidence.AccessCheck{CheckID: "c1", Provider: "kubernetes", API: "SubjectAccessReview", Identity: "system:serviceaccount:support:bot",
		Action: "get secrets", Namespace: "support", Decision: "allowed", Reason: "RBAC", TechniqueID: "hf.k8s.credential_access.002", Edge: "a -> b", CheckedAt: time.Now()}, key)
	b, _ := json.Marshal(env)
	f := filepath.Join(dir, "hop.intoto.json")
	_ = os.WriteFile(f, b, 0o600)
	if err := cmdVerify([]string{f, "--key", filepath.Join(dir, "signing.key.pub")}); err != nil {
		t.Fatal(err)
	}
	env.Payload = env.Payload[:len(env.Payload)-4] + "AAAA"
	b, _ = json.Marshal(env)
	_ = os.WriteFile(f, b, 0o600)
	if err := cmdVerify([]string{f, "--key", filepath.Join(dir, "signing.key.pub")}); err == nil {
		t.Fatal("tampered hop proof verified")
	}
}

// More paths than one server import takes (an MCP import gathers up to 500) are validated and sent in chunks.
func TestPathsImportChunks(t *testing.T) {
	doc := paths.ExternalDoc{Version: paths.ExternalVersion, Source: "ctem"}
	for i := range paths.MaxImportPaths + 50 {
		doc.Paths = append(doc.Paths, paths.ExternalPath{ID: fmt.Sprint(i), Nodes: []paths.ExternalNode{{ID: "a", Name: "a"}, {ID: "b", Name: "b"}},
			Edges: []paths.ExternalEdge{{From: "a", To: "b"}}})
	}
	b, _ := json.Marshal(doc)
	f := filepath.Join(t.TempDir(), "paths.json")
	if err := os.WriteFile(f, b, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout := os.Stdout
	os.Stdout, _ = os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	defer func() { os.Stdout = stdout }()
	if err := cmdPaths(context.Background(), []string{"import", "--file", f, "--server", ""}); err != nil {
		t.Fatal(err)
	}
}
