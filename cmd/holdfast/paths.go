package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Karthik-099/holdfast/pkg/integration/mcp"
	"github.com/Karthik-099/holdfast/pkg/paths"
)

const pathsUsage = "usage: holdfast paths import (--from-mcp https://... [--token-env VAR] (--job-id ID | --connection-id ID) | --file paths.json) [--source NAME] [--server URL]"

// cmdPaths: holdfast paths import. Reads attack paths from another tool (its MCP server, or a file in the
// holdfast.dev/external-path/v1 format), validates them locally and uploads them; without a server it prints them.
// It runs on the operator's machine: the control plane never fetches the URL.
func cmdPaths(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "import" {
		return errors.New(pathsUsage)
	}
	fs := flag.NewFlagSet("paths import", flag.ExitOnError)
	fromMCP := fs.String("from-mcp", "", "MCP server URL (https; http only for localhost) with list_attack_paths and get_attack_path tools")
	tokenEnv := fs.String("token-env", "", "environment variable holding the MCP server's bearer token")
	jobID := fs.String("job-id", "", "scan job whose attack paths to import")
	connID := fs.String("connection-id", "", "connection whose attack paths to import")
	file := fs.String("file", "", "import this holdfast.dev/external-path/v1 JSON file instead")
	source := fs.String("source", "", "name of the tool the paths come from (default: the MCP server's host)")
	server := fs.String("server", os.Getenv("HOLDFAST_URL"), "control plane URL (HOLDFAST_URL); empty: print the converted paths")
	_ = fs.Parse(args[1:])
	var doc paths.ExternalDoc
	switch {
	case *file != "" && *fromMCP == "":
		b, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		if len(b) > paths.MaxImportBytes {
			return fmt.Errorf("%s is larger than %d bytes", *file, paths.MaxImportBytes)
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			return fmt.Errorf("%s: %w", *file, err)
		}
		if *source != "" {
			doc.Source = *source
		}
	case *fromMCP != "" && *file == "" && (*jobID == "") != (*connID == ""):
		u, err := mcpURL(*fromMCP)
		if err != nil {
			return err
		}
		auth := ""
		if *tokenEnv != "" {
			tok := os.Getenv(*tokenEnv)
			if tok == "" {
				return fmt.Errorf("%s is empty", *tokenEnv)
			}
			auth = "Bearer " + tok
		}
		if doc, err = importMCP(ctx, u.String(), auth, *jobID, *connID); err != nil {
			return err
		}
		doc.Source = firstNonEmpty(*source, u.Hostname())
	default:
		return errors.New(pathsUsage)
	}
	all := doc.Paths
	for i := 0; i < len(all) || i == 0; i += paths.MaxImportPaths { // the server takes (and validates) 100 per import
		chunk := doc
		chunk.Paths = all[i:min(i+paths.MaxImportPaths, len(all))]
		if err := chunk.Validate(); err != nil {
			return err
		}
	}
	if *server == "" {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(doc)
	}
	for i := 0; i < len(all); i += paths.MaxImportPaths {
		doc.Paths = all[i:min(i+paths.MaxImportPaths, len(all))]
		var out struct {
			Imported int      `json:"imported"`
			IDs      []string `json:"ids"`
		}
		if err := remote(ctx, *server, http.MethodPost, "/api/v1/paths/import", doc, &out); err != nil {
			return err
		}
		fmt.Printf("imported %d paths from %s (%d paths in Holdfast, AI steps prepended where an agent runs as their workload)\n", out.Imported, term(doc.Source, true), len(out.IDs))
	}
	return nil
}

// mcpURL accepts https, and plain http only for a loopback host: the bearer token goes to it.
func mcpURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname()))) {
		return nil, fmt.Errorf("--from-mcp must be an https URL (http only for localhost), got %q", raw)
	}
	return u, nil
}

// maxMCPPages bounds the list_attack_paths pagination.
const (
	maxMCPPages  = 20
	mcpPageSize  = 50
	maxMCPImport = 500
)

// importMCP lists a job's (or connection's) attack paths and fetches each one.
func importMCP(ctx context.Context, endpoint, auth, jobID, connID string) (paths.ExternalDoc, error) {
	hc := &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	c, err := mcp.Dial(ctx, endpoint, auth, hc)
	if err != nil {
		return paths.ExternalDoc{}, err
	}
	doc := paths.ExternalDoc{Version: paths.ExternalVersion}
	for page := 1; page <= maxMCPPages && len(doc.Paths) < maxMCPImport; page++ {
		args := map[string]any{"page": page, "page_size": mcpPageSize}
		if jobID != "" {
			args["job_id"] = jobID
		} else {
			args["connection_id"] = connID
		}
		raw, err := c.CallTool(ctx, "list_attack_paths", args)
		if err != nil {
			return doc, err
		}
		items := listItems(raw)
		for _, it := range items[:min(len(items), mcpPageSize)] { // a server that ignores page_size is not followed further
			id := str(it, "attack_path_id", "id", "path_id")
			job := firstNonEmpty(jobID, str(it, "job_id"))
			if id == "" || job == "" {
				continue
			}
			raw, err := c.CallTool(ctx, "get_attack_path", map[string]any{"job_id": job, "attack_path_id": id})
			if err != nil {
				return doc, err
			}
			if p, ok := convertMCPPath(id, str(it, "name", "title"), raw); ok {
				doc.Paths = append(doc.Paths, p)
			}
		}
		if len(items) < mcpPageSize {
			break
		}
	}
	if len(doc.Paths) == 0 {
		return doc, errors.New("the MCP server returned no attack paths with nodes and edges")
	}
	return doc, nil
}

func listItems(raw json.RawMessage) []map[string]any {
	var m map[string]json.RawMessage
	var items []map[string]any
	if json.Unmarshal(raw, &items) == nil {
		return items
	}
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	for _, k := range []string{"attack_paths", "paths", "items", "results", "data"} {
		if json.Unmarshal(m[k], &items) == nil && items != nil {
			return items
		}
	}
	return nil
}

// convertMCPPath reads get_attack_path's answer: nodes, edges (or steps) under path_summary or at the top level.
func convertMCPPath(id, name string, raw json.RawMessage) (paths.ExternalPath, bool) {
	var top map[string]any
	if json.Unmarshal(raw, &top) != nil {
		return paths.ExternalPath{}, false
	}
	body := top
	if s, ok := top["path_summary"].(map[string]any); ok {
		body = s
	}
	p := paths.ExternalPath{ID: clip(id, 256), Name: clip(firstNonEmpty(name, str(top, "name", "title"), str(body, "name", "title")), 256)}
	for _, n := range objects(body["nodes"]) {
		nid := str(n, "id", "node_id")
		if nid == "" || len(p.Nodes) == paths.MaxImportNodes {
			continue
		}
		node := paths.ExternalNode{ID: clip(nid, 256), Name: clip(firstNonEmpty(str(n, "name", "label", "display_name"), nid), 256), Kind: clip(str(n, "type", "kind", "node_type", "category"), 256)}
		attrs, _ := n["attributes"].(map[string]any)
		if attrs == nil {
			attrs, _ = n["properties"].(map[string]any)
		}
		node.Attributes = stringAttrs(attrs)
		p.Nodes = append(p.Nodes, node)
	}
	edges := objects(body["edges"])
	if len(edges) == 0 {
		edges = objects(body["steps"])
	}
	for _, e := range edges {
		from, to := str(e, "from", "source", "source_id", "from_node_id"), str(e, "to", "target", "target_id", "to_node_id")
		if from == "" || to == "" || len(p.Edges) == paths.MaxImportEdges {
			continue
		}
		p.Edges = append(p.Edges, paths.ExternalEdge{From: clip(from, 256), To: clip(to, 256), Technique: clip(str(e, "technique", "technique_name", "label", "relationship", "type"), 256)})
	}
	return p, len(p.Nodes) >= 2 && len(p.Edges) > 0
}

func objects(v any) []map[string]any {
	xs, _ := v.([]any)
	var out []map[string]any
	for _, x := range xs {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

// str returns the first of keys that holds a string or number.
func str(m map[string]any, keys ...string) string {
	for _, k := range keys {
		switch v := m[k].(type) {
		case string:
			if v != "" {
				return v
			}
		case float64:
			return fmt.Sprint(v)
		}
	}
	return ""
}

// stringAttrs keeps at most 32 attributes, non-strings as compact JSON, each clipped to the import limits.
func stringAttrs(m map[string]any) map[string]string {
	keys := make([]string, 0, len(m))
	for k := range m {
		if len(k) <= 64 && k != "" {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	out := map[string]string{}
	for _, k := range keys[:min(len(keys), 32)] {
		v, ok := m[k].(string)
		if !ok {
			b, _ := json.Marshal(m[k])
			v = string(b)
		}
		out[k] = clip(v, 512)
	}
	return out
}

// clip shortens s to at most n bytes on a rune boundary and drops control characters the import refuses.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	for len(s) > n {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}
