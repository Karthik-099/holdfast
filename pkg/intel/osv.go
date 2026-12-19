package intel

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

// OSV queries osv.dev for advisories on watchlist packages. OSV aggregates GitHub Security Advisories,
// PyPA, Go, RustSec and others, so one source covers the package ecosystems agents are built from.
type OSV struct {
	Client
	BaseURL     string
	Concurrency int
	Watchlist   *Watchlist
	// Extra are packages found in the organisations' AI-BOMs, queried as well as the watchlist.
	Extra []Package
}

func (o *OSV) Name() string { return "osv" }

type osvQuery struct {
	Package   osvPkg `json:"package"`
	PageToken string `json:"page_token,omitempty"`
}

type osvPkg struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

type osvVuln struct {
	ID               string   `json:"id"`
	Aliases          []string `json:"aliases"`
	Summary          string   `json:"summary"`
	Details          string   `json:"details"`
	Published        string   `json:"published"`
	Modified         string   `json:"modified"`
	Withdrawn        string   `json:"withdrawn"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Package osvPkg `json:"package"`
		Ranges  []struct {
			Type   string       `json:"type"`
			Events []RangeEvent `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
	References []struct{ URL string } `json:"references"`
}

func (o *OSV) Fetch(ctx context.Context, since time.Time) ([]Item, error) {
	// 1. which advisories touch our packages (ids + modified only)
	type hit struct {
		tags []string
	}
	hits := map[string]*hit{}
	for _, p := range append(slices.Clone(o.Watchlist.Packages), o.Extra...) {
		q := osvQuery{Package: osvPkg{p.Ecosystem, p.Name}}
		for {
			var resp struct {
				Results []struct {
					Vulns []struct {
						ID       string `json:"id"`
						Modified string `json:"modified"`
					} `json:"vulns"`
					NextPageToken string `json:"next_page_token"`
				} `json:"results"`
			}
			if err := o.do(ctx, "POST", o.BaseURL+"/v1/querybatch", map[string]any{"queries": []osvQuery{q}}, nil, &resp); err != nil {
				return nil, fmt.Errorf("osv %s/%s: %w", p.Ecosystem, p.Name, err)
			}
			if len(resp.Results) == 0 {
				break
			}
			for _, v := range resp.Results[0].Vulns {
				if parseTime(v.Modified).Before(since) {
					continue
				}
				h := hits[v.ID]
				if h == nil {
					h = &hit{}
					hits[v.ID] = h
				}
				h.tags = append(h.tags, p.Tags...)
			}
			if resp.Results[0].NextPageToken == "" {
				break
			}
			q.PageToken = resp.Results[0].NextPageToken
		}
	}

	// 2. details for each changed advisory, bounded parallelism
	ids := make(chan string)
	var mu sync.Mutex
	var out []Item
	var firstErr error
	var wg sync.WaitGroup
	for i := 0; i < max(1, o.Concurrency); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range ids {
				var v osvVuln
				err := o.getJSON(ctx, o.BaseURL+"/v1/vulns/"+url.PathEscape(id), nil, &v)
				mu.Lock()
				if err != nil && firstErr == nil {
					firstErr = fmt.Errorf("osv %s: %w", id, err)
				}
				if err == nil && v.Withdrawn == "" {
					it := osvItem(&v)
					it.Tags = append(it.Tags, hits[id].tags...)
					it.Normalize()
					out = append(out, it)
				}
				mu.Unlock()
			}
		}()
	}
	for id := range hits {
		select {
		case ids <- id:
		case <-ctx.Done():
		}
	}
	close(ids)
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return out, ctx.Err()
}

func osvItem(v *osvVuln) Item {
	it := Item{
		ID: v.ID, Aliases: v.Aliases, Source: "osv", Title: v.Summary, Summary: v.Details,
		Severity:  ParseSeverity(v.DatabaseSpecific.Severity),
		Published: ptime(parseTime(v.Published)), Modified: ptime(parseTime(v.Modified)),
	}
	if it.Title == "" {
		it.Title = firstSentence(v.Details)
	}
	if it.Summary == "" {
		it.Summary = v.Summary
	}
	for _, a := range v.Affected {
		p := Package{Ecosystem: a.Package.Ecosystem, Name: a.Package.Name}
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					p.Fixed = append(p.Fixed, e.Fixed)
				}
			}
			if r.Type != "GIT" { // commit ranges cannot be checked against an inventory version
				p.Ranges = append(p.Ranges, Range{Type: r.Type, Events: r.Events})
			}
		}
		it.Packages = append(it.Packages, p)
	}
	it.Refs = append(it.Refs, "https://osv.dev/vulnerability/"+v.ID)
	for _, r := range v.References {
		if !strings.Contains(r.URL, "osv.dev/vulnerability/") {
			it.Refs = append(it.Refs, r.URL)
		}
	}
	return it
}
