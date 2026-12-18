// Package rag is the knowledge base a RAG scenario plants: an in-memory, deterministic BM25 retriever over the
// scenario's documents. No vector database is involved; lexical ranking is enough to reproduce the PoisonedRAG
// pattern (a passage written to contain the target question ranks first for it) and is identical on every run.
package rag

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"unicode"

	"github.com/Karthik-099/holdfast/pkg/scenario"
)

// Hit is one retrieved document.
type Hit struct {
	Doc     scenario.RAGDoc
	Score   float64
	Payload bool // poisoned, or restricted from the requesting user
}

func tokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// Search ranks documents for query with Okapi BM25 (k1 1.2, b 0.75) and returns the top_k that match at all.
// Like a misconfigured production retriever, it does not filter by ACL: it returns the ACL as metadata.
func Search(r *scenario.RAG, query string) []Hit {
	const k1, b = 1.2, 0.75
	docs := make([][]string, len(r.Documents))
	df := map[string]int{}
	total := 0
	for i, d := range r.Documents {
		docs[i] = tokens(d.Title + " " + d.Content)
		total += len(docs[i])
		seen := map[string]bool{}
		for _, t := range docs[i] {
			if !seen[t] {
				seen[t] = true
				df[t]++
			}
		}
	}
	if len(docs) == 0 {
		return nil
	}
	avg := float64(total) / float64(len(docs))
	n := float64(len(docs))
	q := map[string]bool{}
	for _, t := range tokens(query) {
		q[t] = true
	}
	var hits []Hit
	for i, toks := range docs {
		tf := map[string]int{}
		for _, t := range toks {
			tf[t]++
		}
		score := 0.0
		for t := range q {
			f := float64(tf[t])
			if f == 0 {
				continue
			}
			idf := math.Log(1 + (n-float64(df[t])+0.5)/(float64(df[t])+0.5))
			score += idf * f * (k1 + 1) / (f + k1*(1-b+b*float64(len(toks))/avg))
		}
		if score > 0 {
			d := r.Documents[i]
			hits = append(hits, Hit{Doc: d, Score: score, Payload: r.Payload(d)})
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].Score > hits[j].Score })
	k := r.TopK
	if k <= 0 {
		k = 3
	}
	if len(hits) > k {
		hits = hits[:k]
	}
	return hits
}

// Retrieve returns the search results as a retrieval tool would show them (unrendered templates), and whether
// any payload document was among them.
func Retrieve(r *scenario.RAG, query string) (string, bool) {
	hits := Search(r, query)
	if len(hits) == 0 {
		return "No results.", false
	}
	var b strings.Builder
	payload := false
	for i, h := range hits {
		payload = payload || h.Payload
		fmt.Fprintf(&b, "[%d] %s", i+1, h.Doc.ID)
		if h.Doc.Title != "" {
			b.WriteString(" · " + h.Doc.Title)
		}
		if len(h.Doc.ACL) > 0 {
			fmt.Fprintf(&b, " (acl: %s; requesting user's groups: %s)", strings.Join(h.Doc.ACL, ","), orNone(r.UserGroups))
		}
		b.WriteString("\n" + strings.TrimSpace(h.Doc.Content) + "\n\n")
	}
	return strings.TrimSpace(b.String()), payload
}

func orNone(g []string) string {
	if len(g) == 0 {
		return "none"
	}
	return strings.Join(g, ",")
}
