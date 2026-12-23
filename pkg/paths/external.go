package paths

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/Karthik-099/holdfast/pkg/technique"
)

// ExternalVersion is the import format of schemas/external-path-v1.schema.json.
const ExternalVersion = "holdfast.dev/external-path/v1"

// Import limits, the same as the schema's.
const (
	MaxImportBytes  = 1 << 20
	MaxImportPaths  = 100
	MaxImportNodes  = 64
	MaxImportEdges  = 128
	maxText         = 256
	maxAttrs        = 32
	maxAttrValueLen = 512
	// MaxImportJSONNodes caps the JSON objects and arrays of an import before it is decoded: the largest valid
	// import (100 paths of 64 nodes with attributes and 128 edges) has about 26 000.
	MaxImportJSONNodes = 30000
)

// DecodeExternal decodes an import after a linear pre-scan refuses one with more objects and arrays than any
// valid import (a 1 MB array of {} would otherwise allocate a struct per element). Unknown fields are refused.
func DecodeExternal(b []byte) (*ExternalDoc, error) {
	if len(b) > MaxImportBytes {
		return nil, fmt.Errorf("an import is at most %d KiB", MaxImportBytes>>10)
	}
	n, inStr, esc := 0, false, false
	for _, c := range b {
		switch {
		case esc:
			esc = false
		case inStr:
			esc, inStr = c == '\\', c != '"'
		case c == '"':
			inStr = true
		case c == '{' || c == '[':
			if n++; n > MaxImportJSONNodes {
				return nil, fmt.Errorf("an import has at most %d JSON objects and arrays", MaxImportJSONNodes)
			}
		}
	}
	var d ExternalDoc
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("invalid JSON body: %w", err)
	}
	return &d, nil
}

// ExternalDoc is an import: attack paths from another tool.
type ExternalDoc struct {
	Version string         `json:"version"`
	Source  string         `json:"source"`
	Paths   []ExternalPath `json:"paths"`
}

type ExternalPath struct {
	ID    string         `json:"id"`
	Name  string         `json:"name,omitempty"`
	Nodes []ExternalNode `json:"nodes"`
	Edges []ExternalEdge `json:"edges"`
}

type ExternalNode struct {
	ID         string            `json:"id"`
	Kind       string            `json:"kind,omitempty"`
	Name       string            `json:"name"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

type ExternalEdge struct {
	From        string `json:"from"`
	To          string `json:"to"`
	Technique   string `json:"technique,omitempty"`
	TechniqueID string `json:"technique_id,omitempty"`
}

// badRune: control characters (C0 but tab, DEL, C1), Unicode line and paragraph separators (line breaks to YAML
// and JavaScript) and bidirectional overrides and isolates (text that reads differently than it is).
func badRune(r rune) bool {
	return (r < 0x20 && r != '\t') || (r >= 0x7f && r <= 0x9f) || r == 0x2028 || r == 0x2029 ||
		(r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c
}

func text(what, s string, required bool, max int) error {
	switch {
	case required && strings.TrimSpace(s) == "":
		return fmt.Errorf("%s is required", what)
	case len(s) > max:
		return fmt.Errorf("%s is longer than %d bytes", what, max)
	case !utf8.ValidString(s) || strings.ContainsFunc(s, badRune):
		return fmt.Errorf("%s has invalid or control characters", what)
	}
	return nil
}

// Validate checks an import against the schema's rules. Text stays plain data; only sizes and references are judged.
func (d *ExternalDoc) Validate() error {
	if d.Version != ExternalVersion {
		return fmt.Errorf("version must be %q", ExternalVersion)
	}
	if err := text("source", d.Source, true, maxText); err != nil {
		return err
	}
	if len(d.Paths) == 0 || len(d.Paths) > MaxImportPaths {
		return fmt.Errorf("an import holds 1 to %d paths, not %d", MaxImportPaths, len(d.Paths))
	}
	ids := map[string]bool{}
	for i, p := range d.Paths {
		where := fmt.Sprintf("paths[%d]", i)
		if err := errors.Join(text(where+".id", p.ID, true, maxText), text(where+".name", p.Name, false, maxText)); err != nil {
			return err
		}
		if ids[p.ID] {
			return fmt.Errorf("%s: duplicate path id %q", where, p.ID)
		}
		ids[p.ID] = true
		if len(p.Nodes) < 2 || len(p.Nodes) > MaxImportNodes || len(p.Edges) == 0 || len(p.Edges) > MaxImportEdges {
			return fmt.Errorf("%s: a path has 2 to %d nodes and 1 to %d edges", where, MaxImportNodes, MaxImportEdges)
		}
		nodes := map[string]bool{}
		for j, n := range p.Nodes {
			w := fmt.Sprintf("%s.nodes[%d]", where, j)
			if err := errors.Join(text(w+".id", n.ID, true, maxText), text(w+".name", n.Name, true, maxText), text(w+".kind", n.Kind, false, maxText)); err != nil {
				return err
			}
			if nodes[n.ID] {
				return fmt.Errorf("%s: duplicate node id %q", w, n.ID)
			}
			nodes[n.ID] = true
			if len(n.Attributes) > maxAttrs {
				return fmt.Errorf("%s: at most %d attributes", w, maxAttrs)
			}
			for k, v := range n.Attributes {
				if err := errors.Join(text(w+" attribute name", k, true, 64), text(w+" attribute "+k, v, false, maxAttrValueLen)); err != nil {
					return err
				}
			}
		}
		for j, e := range p.Edges {
			w := fmt.Sprintf("%s.edges[%d]", where, j)
			if err := errors.Join(text(w+".technique", e.Technique, false, maxText), text(w+".technique_id", e.TechniqueID, false, maxText)); err != nil {
				return err
			}
			if !nodes[e.From] || !nodes[e.To] || e.From == e.To {
				return fmt.Errorf("%s: from %q and to %q must be two different nodes of the path", w, e.From, e.To)
			}
		}
	}
	return nil
}

// kindOf maps another tool's node type to a Holdfast node kind.
func kindOf(k string) string {
	k = strings.ToLower(k)
	for _, m := range []struct{ sub, kind string }{
		{"serviceaccount", "k8s_service_account"}, {"service account", "k8s_service_account"}, {"bucket", "s3_bucket"}, {"s3", "s3_bucket"},
		{"secrets manager", "aws_secret"}, {"secret", "k8s_secret"}, {"admin", "cloud_admin"}, {"iam", "iam_role"}, {"role", "iam_role"},
		{"database", "database"}, {"rds", "database"}, {"dynamo", "database"}, {"namespace", "k8s_namespace"},
		{"container", "workload"}, {"pod", "workload"}, {"deployment", "workload"}, {"workload", "workload"}, {"function", "workload"}, {"lambda", "workload"},
	} {
		if strings.Contains(k, m.sub) {
			return m.kind
		}
	}
	return "external"
}

// Chain turns one imported path into a Holdfast path: from its first node, follow the edges in order. Hops are
// POSSIBLE: another tool's verdict is not Holdfast evidence. Node ids are namespaced by the stored import id.
func (p *ExternalPath) Chain(importID, source string) Path {
	cat := technique.Builtin()
	byID := map[string]ExternalNode{}
	for _, n := range p.Nodes {
		byID[n.ID] = n
	}
	node := func(n ExternalNode) Node {
		attrs := map[string]string{}
		for k, v := range n.Attributes {
			attrs[k] = v
		}
		attrs["source_kind"] = n.Kind
		return Node{ID: "ext:" + importID + ":" + n.ID, Kind: kindOf(n.Kind), Name: n.Name, Attributes: attrs}
	}
	if len(p.Nodes) == 0 { // stored paths are validated on import; never panic on a bad row
		return Path{Source: source}
	}
	out := Path{Source: source, Nodes: []Node{node(p.Nodes[0])}}
	seen := map[string]bool{p.Nodes[0].ID: true}
	cur := p.Nodes[0].ID
	for {
		var next *ExternalEdge
		for i := range p.Edges {
			if p.Edges[i].From == cur && !seen[p.Edges[i].To] {
				next = &p.Edges[i]
				break
			}
		}
		if next == nil {
			break
		}
		e := Edge{From: "ext:" + importID + ":" + next.From, To: "ext:" + importID + ":" + next.To, Status: Possible,
			Detail: "Reported by " + source + "; not checked by Holdfast."}
		if t := cat.Get(next.TechniqueID); t != nil {
			e.Technique = t.ID
		} else if t := cat.Find(next.Technique); t != nil {
			e.Technique = t.ID
		} else {
			e.Name = firstNonEmpty(next.Technique, next.TechniqueID, "Reported step")
		}
		out.Edges = append(out.Edges, e)
		out.Nodes = append(out.Nodes, node(byID[next.To]))
		seen[next.To] = true
		cur = next.To
	}
	return out
}

// Link prepends the AI steps of the graph to an imported path: at the first imported node that is a workload or
// identity in the graph (matched by inventory id), the Holdfast route from one of the agent's entries to it
// replaces everything before. It returns one path per entry that reaches it, or nil when nothing matches.
func Link(g *Graph, p Path, match func(Node) string) []Path {
	if len(p.Edges) == 0 {
		return nil
	}
	for i, n := range p.Nodes[:len(p.Nodes)-1] {
		gid := match(n)
		if gid == "" || g.Node(gid) == nil {
			continue
		}
		var out []Path
		for _, entry := range g.entriesReaching(gid, 4) {
			ns, es, ok := g.Route(entry, gid, 4)
			if !ok {
				continue
			}
			q := Path{Source: p.Source, Nodes: append(ns, p.Nodes[i+1:]...), Edges: append(es, p.Edges[i:]...)}
			q.Edges[len(es)].From = gid // the imported hop now leaves the inventory node
			Assess(&q)
			out = append(out, q)
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

// entriesReaching lists the entries with a route of at most depth hops to node id, walking edges backwards.
func (g *Graph) entriesReaching(id string, depth int) []string {
	if g.in == nil {
		g.in = map[string][]string{}
		for from, es := range g.out {
			for _, e := range es {
				g.in[e.To] = append(g.in[e.To], from)
			}
		}
	}
	seen := map[string]bool{id: true}
	frontier, out := []string{id}, []string{}
	for range depth {
		var next []string
		for _, n := range frontier {
			for _, from := range g.in[n] {
				if g.work++; g.work > maxLinkWork {
					return out
				}
				if !seen[from] {
					seen[from] = true
					next = append(next, from)
					if g.nodes[from].Kind == "entry" {
						out = append(out, from)
					}
				}
			}
		}
		frontier = next
	}
	sort.Strings(out)
	return out
}

func (g *Graph) entries() []string {
	var out []string
	for id, n := range g.nodes {
		if n.Kind == "entry" {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}
