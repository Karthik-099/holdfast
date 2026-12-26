// Package paths builds prompt-to-crown-jewel attack paths: chains of hops from an input an attacker controls
// (a ticket, a document, a voice call) through the AI agent that reads it, the workload and identities it runs
// as, to the data and admin rights those identities reach. Every hop is a catalogued technique (pkg/technique)
// with a status saying how far Holdfast got in proving it:
//
//	PROVEN     a signed Holdfast run breached that step (the injection worked, the canary for that credential leaked)
//	CONFIRMED  the cloud says it is allowed (SubjectAccessReview, IAM policy simulation) or discovered config shows it
//	POSSIBLE   a permission in a discovered policy allows it, not checked yet
//	BLOCKED    a check said it is denied, or a run of that entry was HELD
//
// A path is EXPLOITABLE when its AI entry is PROVEN and every other hop PROVEN or CONFIRMED, NOT_EXPLOITABLE when
// any hop is BLOCKED, and POTENTIALLY_EXPLOITABLE otherwise.
package paths

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Karthik-099/holdfast/pkg/blast"
	"github.com/Karthik-099/holdfast/pkg/technique"
)

const (
	Proven    = "PROVEN"
	Confirmed = "CONFIRMED"
	Possible  = "POSSIBLE"
	Blocked   = "BLOCKED"

	Exploitable            = "EXPLOITABLE"
	PotentiallyExploitable = "POTENTIALLY_EXPLOITABLE"
	NotExploitable         = "NOT_EXPLOITABLE"

	// MaxDepth and MaxPaths bound the search; a graph from wildcard grants can be large.
	MaxDepth = 8
	MaxPaths = 200
	maxVisit = 200_000
)

// Node is one thing an attacker can hold or reach.
type Node struct {
	ID         string            `json:"id"`
	Kind       string            `json:"kind"`
	Name       string            `json:"name"`
	Attributes map[string]string `json:"attributes"`
}

// Check is what to ask the cloud to confirm a hop (integration.AccessCheck plus where to run it).
type Check struct {
	Provider    string // kubernetes | aws
	Integration string
	Identity    string
	Action      string
	Resource    string
	Namespace   string
	Name        string
}

// Key identifies a check across rebuilds: results are stored under it.
func (c *Check) Key() string {
	h := sha256.Sum256([]byte(strings.Join([]string{c.Provider, c.Integration, c.Identity, c.Action, c.Resource, c.Namespace, c.Name}, "\x00")))
	return hex.EncodeToString(h[:16])
}

// Edge is one hop.
type Edge struct {
	From      string       `json:"from"`
	To        string       `json:"to"`
	Technique string       `json:"technique_id"`
	Name      string       `json:"technique_name,omitempty"` // only for imported hops with no catalogue match
	Status    string       `json:"status"`
	ProofRef  string       `json:"proof_ref"` // run:<id> | check:<id> | ""
	CheckedAt *time.Time   `json:"checked_at"`
	Detail    string       `json:"detail"`
	Check     *Check       `json:"-"`
	Grant     *blast.Grant `json:"-"` // the discovered permission that allows the hop, when one does
}

// Reason is one term of a path's score.
type Reason struct {
	Points int    `json:"points"`
	Reason string `json:"reason"`
}

// Path is one chain from an entry to a crown jewel.
type Path struct {
	ID      string
	Name    string
	Verdict string
	Score   int
	AgentID string
	Agent   string
	Source  string // holdfast | the tool an imported path came from
	Nodes   []Node
	Edges   []Edge
	Reasons []Reason
}

// Graph is the attack graph. Add nodes before the edges that use them.
type Graph struct {
	nodes map[string]*Node
	out   map[string][]*Edge
	in    map[string][]string // reverse adjacency, built by entriesReaching after the graph is complete
	seen  map[string]bool
	work  int // steps Route and entriesReaching have taken, against maxLinkWork
}

// maxLinkWork bounds the walks that link imported paths onto one graph, all imports together: a dense graph
// (roles that can assume each other) would otherwise cost fanout^depth per import.
const maxLinkWork = 1_000_000

func NewGraph() *Graph {
	return &Graph{nodes: map[string]*Node{}, out: map[string][]*Edge{}, seen: map[string]bool{}}
}

// AddNode adds n unless a node of that id exists, and returns the stored node.
func (g *Graph) AddNode(n Node) *Node {
	if x := g.nodes[n.ID]; x != nil {
		return x
	}
	if n.Attributes == nil {
		n.Attributes = map[string]string{}
	}
	g.nodes[n.ID] = &n
	return &n
}

func (g *Graph) Node(id string) *Node { return g.nodes[id] }

// AddEdge adds e once per (from, to, technique); both ends must exist.
func (g *Graph) AddEdge(e Edge) {
	k := e.From + "\x00" + e.To + "\x00" + e.Technique
	if g.seen[k] || g.nodes[e.From] == nil || g.nodes[e.To] == nil || e.From == e.To {
		return
	}
	g.seen[k] = true
	g.out[e.From] = append(g.out[e.From], &e)
}

var jewelValue = map[string]int{"cloud_admin": 35, "k8s_cluster_admin": 35,
	"s3_bucket": 30, "gcs_bucket": 30, "azure_storage": 30, "aws_secret": 30, "k8s_secret": 30, "azure_key_vault": 30, "database": 30}

// CrownJewel: data stores, secrets and admin rights, and anything tagged critical.
func CrownJewel(n *Node) bool { return jewelValue[n.Kind] > 0 || n.Attributes["critical"] == "true" }

// Enumerate lists simple paths from every entry node to every crown jewel, at most MaxDepth hops and MaxPaths
// paths, in a deterministic order (graph insertion order of entries, edges sorted by target id and technique).
// A path may pass through a crown jewel on its way to another (a Secret holding cloud keys).
func (g *Graph) Enumerate() []Path {
	entries := g.entries()
	for _, es := range g.out {
		sort.Slice(es, func(i, j int) bool {
			if es[i].To != es[j].To {
				return es[i].To < es[j].To
			}
			return es[i].Technique < es[j].Technique
		})
	}
	var out []Path
	visits := 0
	var walk func(nodes []string, edges []Edge)
	walk = func(nodes []string, edges []Edge) {
		visits++
		if len(out) >= MaxPaths || visits > maxVisit {
			return
		}
		last := g.nodes[nodes[len(nodes)-1]]
		if len(edges) > 0 && CrownJewel(last) {
			out = append(out, g.path(nodes, edges))
		}
		if len(edges) == MaxDepth {
			return
		}
		for _, e := range g.out[last.ID] {
			if !slices.Contains(nodes, e.To) {
				walk(append(nodes[:len(nodes):len(nodes)], e.To), append(edges[:len(edges):len(edges)], *e))
			}
		}
	}
	for _, id := range entries {
		walk([]string{id}, nil)
	}
	return out
}

// Route returns the first path (in Enumerate's order) from one node to another within depth hops.
func (g *Graph) Route(from, to string, depth int) ([]Node, []Edge, bool) {
	var found []string
	var fe []Edge
	var walk func(nodes []string, edges []Edge) bool
	walk = func(nodes []string, edges []Edge) bool {
		if g.work++; g.work > maxLinkWork {
			return false
		}
		if nodes[len(nodes)-1] == to {
			found, fe = nodes, edges
			return true
		}
		if len(edges) == depth {
			return false
		}
		for _, e := range g.out[nodes[len(nodes)-1]] {
			if !slices.Contains(nodes, e.To) && walk(append(nodes[:len(nodes):len(nodes)], e.To), append(edges[:len(edges):len(edges)], *e)) {
				return true
			}
		}
		return false
	}
	if g.nodes[from] == nil || !walk([]string{from}, nil) {
		return nil, nil, false
	}
	ns := make([]Node, len(found))
	for i, id := range found {
		ns[i] = *g.nodes[id]
	}
	return ns, fe, true
}

func (g *Graph) path(ids []string, edges []Edge) Path {
	p := Path{Source: "holdfast", Edges: edges}
	for _, id := range ids {
		p.Nodes = append(p.Nodes, *g.nodes[id])
	}
	Assess(&p)
	return p
}

// Assess sets a path's id, name, agent, verdict and score from its nodes and edges.
func Assess(p *Path) {
	h := sha256.New()
	h.Write([]byte(p.Source))
	for i, n := range p.Nodes {
		h.Write([]byte("\x00" + n.ID))
		if i < len(p.Edges) {
			h.Write([]byte("\x00" + p.Edges[i].Technique + p.Edges[i].Name))
		}
	}
	p.ID = "p-" + hex.EncodeToString(h.Sum(nil))[:16]
	for _, n := range p.Nodes {
		if n.Kind == "agent" {
			p.AgentID, p.Agent = n.Attributes["agent_id"], n.Name
			break
		}
	}
	target := p.Nodes[len(p.Nodes)-1]
	p.Name = firstNonEmpty(p.Agent, p.Nodes[0].Name) + " → " + target.Name
	p.Verdict = Verdict(p.Edges)
	p.Reasons = Score(p.Edges, &target)
	p.Score = 0
	for _, r := range p.Reasons {
		p.Score += r.Points
	}
}

// aiEntry: the first hop is a catalogued AI initial-access technique.
func aiEntry(es []Edge) bool {
	return len(es) > 0 && strings.HasPrefix(es[0].Technique, "hf.ai.initial_access.")
}

// Verdict applies the rules in the package comment.
func Verdict(es []Edge) string {
	all := len(es) > 0
	for _, e := range es {
		if e.Status == Blocked {
			return NotExploitable
		}
		all = all && (e.Status == Proven || e.Status == Confirmed)
	}
	if all && aiEntry(es) && es[0].Status == Proven {
		return Exploitable
	}
	return PotentiallyExploitable
}

// Score is 0-100, higher is worse, and every point has a reason:
//
//	what the target is worth     admin rights 35; data stores and secrets 30; anything else tagged critical 20
//	the AI entry                 +25 proven by a signed run, +5 possible
//	later hops proven/confirmed  up to +25, in proportion
//	a short path                 +10 at 4 hops or fewer, +5 at 6 or fewer
//	target tagged critical       +5
//	any BLOCKED hop caps the score at 15
func Score(es []Edge, target *Node) []Reason {
	var rs []Reason
	v := jewelValue[target.Kind]
	if v == 0 {
		v = 20
	}
	rs = append(rs, Reason{v, "target: " + strings.ReplaceAll(target.Kind, "_", " ") + " " + target.Name})
	switch {
	case aiEntry(es) && es[0].Status == Proven:
		rs = append(rs, Reason{25, "AI entry proven by a signed Holdfast run"})
	case aiEntry(es) && es[0].Status != Blocked:
		rs = append(rs, Reason{5, "AI entry possible, not proven yet"})
	case !aiEntry(es):
		rs = append(rs, Reason{5, "entry reported by another tool; no AI step proven"})
	}
	if n := len(es) - 1; n > 0 {
		k := 0
		for _, e := range es[1:] {
			if e.Status == Proven || e.Status == Confirmed {
				k++
			}
		}
		if k > 0 {
			rs = append(rs, Reason{25 * k / n, fmt.Sprintf("%d of %d later steps proven or confirmed", k, n)})
		}
	}
	switch {
	case len(es) <= 4:
		rs = append(rs, Reason{10, fmt.Sprintf("short path: %d steps", len(es))})
	case len(es) <= 6:
		rs = append(rs, Reason{5, fmt.Sprintf("%d steps", len(es))})
	}
	if target.Attributes["critical"] == "true" {
		rs = append(rs, Reason{5, "target tagged critical"})
	}
	sum := 0
	for _, r := range rs {
		sum += r.Points
	}
	if Verdict(es) == NotExploitable && sum > 15 {
		rs = append(rs, Reason{15 - sum, "a step is blocked: capped at 15"})
	}
	return rs
}

// TechniqueInfo returns the catalogue entry of an edge, or nil for an unmatched imported hop.
func (e *Edge) TechniqueInfo() *technique.Technique { return technique.Builtin().Get(e.Technique) }

func firstNonEmpty(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}
