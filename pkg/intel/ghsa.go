package intel

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// GHSA reads the GitHub Advisory Database REST API (/advisories) for the watchlist packages and the packages
// in the organisations' AI-BOMs. It carries version ranges, CWEs and EPSS, which OSV's copy can lag on.
type GHSA struct {
	Client
	BaseURL   string // https://api.github.com
	Token     string // optional; raises the limit from 60 to 5,000 requests an hour
	MaxPages  int    // per package chunk and sync, so a first sync cannot exhaust the hourly limit
	Watchlist *Watchlist
	Extra     []Package
}

func (g *GHSA) Name() string { return "ghsa" }

// ghsaEcosystems maps OSV ecosystem names (used by the watchlist and AI-BOM) to GitHub's.
var ghsaEcosystems = map[string]string{
	"PyPI": "pip", "npm": "npm", "Go": "go", "crates.io": "rust", "Maven": "maven", "NuGet": "nuget",
	"RubyGems": "rubygems", "Packagist": "composer", "Hex": "erlang", "Pub": "pub", "GitHub Actions": "actions",
}

func osvEcosystem(gh string) string {
	for k, v := range ghsaEcosystems {
		if v == gh {
			return k
		}
	}
	return gh
}

type ghsaAdvisory struct {
	GHSAID      string `json:"ghsa_id"`
	CVEID       string `json:"cve_id"`
	HTMLURL     string `json:"html_url"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
	Severity    string `json:"severity"`
	Published   string `json:"published_at"`
	Updated     string `json:"updated_at"`
	Withdrawn   string `json:"withdrawn_at"`
	References  []string
	CVSS        *struct {
		Score float64 `json:"score"`
	} `json:"cvss"`
	EPSS *struct {
		Percentage float64 `json:"percentage"`
	} `json:"epss"`
	Vulnerabilities []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Range        string `json:"vulnerable_version_range"`
		FirstPatched string `json:"first_patched_version"`
	} `json:"vulnerabilities"`
}

var nextLink = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

func (g *GHSA) Fetch(ctx context.Context, since time.Time) ([]Item, error) {
	hdr := map[string]string{"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
	if g.Token != "" {
		hdr["Authorization"] = "Bearer " + g.Token
	}
	pkgs := append(slices.Clone(g.Watchlist.Packages), g.Extra...)
	byEco := map[string][]Package{}
	for _, p := range pkgs {
		if eco, ok := ghsaEcosystems[p.Ecosystem]; ok {
			byEco[eco] = append(byEco[eco], p)
		}
	}
	seen := map[string]bool{}
	var out []Item
	for eco, list := range byEco {
		for start := 0; start < len(list); start += 50 { // keep the URL short
			chunk := list[start:min(start+50, len(list))]
			names := make([]string, len(chunk))
			for i, p := range chunk {
				names[i] = p.Name
			}
			q := url.Values{"ecosystem": {eco}, "affects": {strings.Join(names, ",")}, "per_page": {"100"},
				"modified": {">=" + since.UTC().Format(time.DateOnly)}}
			next := strings.TrimRight(g.BaseURL, "/") + "/advisories?" + q.Encode()
			for page := 0; next != "" && page < max(1, g.MaxPages); page++ {
				var advs []ghsaAdvisory
				h, err := g.send(ctx, "GET", next, nil, hdr, &advs, nil)
				if err != nil {
					return nil, fmt.Errorf("ghsa %s: %w", eco, err)
				}
				for i := range advs {
					if a := &advs[i]; a.Withdrawn == "" && !seen[a.GHSAID] {
						seen[a.GHSAID] = true
						out = append(out, g.item(a, chunk))
					}
				}
				next = ""
				if m := nextLink.FindStringSubmatch(h.Get("Link")); m != nil {
					next = m[1]
				}
			}
		}
	}
	return out, nil
}

func (g *GHSA) item(a *ghsaAdvisory, watched []Package) Item {
	it := Item{ID: a.GHSAID, Source: "ghsa", Title: a.Summary, Summary: a.Description, Severity: ParseSeverity(a.Severity),
		Published: ptime(parseTime(a.Published)), Modified: ptime(parseTime(a.Updated)), Refs: []string{a.HTMLURL}}
	if a.CVEID != "" {
		it.Aliases = []string{a.CVEID}
	}
	if a.CVSS != nil && a.CVSS.Score > 0 {
		s := a.CVSS.Score
		it.CVSS = &s
	}
	if a.EPSS != nil && a.EPSS.Percentage > 0 {
		e := a.EPSS.Percentage
		it.EPSS = &e
	}
	for _, v := range a.Vulnerabilities {
		p := Package{Ecosystem: osvEcosystem(v.Package.Ecosystem), Name: v.Package.Name}
		if v.FirstPatched != "" {
			p.Fixed = []string{v.FirstPatched}
		}
		if v.Range != "" {
			p.Ranges = []Range{{Type: "CONSTRAINT", Expr: v.Range}}
		}
		it.Packages = append(it.Packages, p)
		for _, w := range watched {
			if strings.EqualFold(w.Name, p.Name) {
				it.Tags = append(it.Tags, w.Tags...)
			}
		}
	}
	it.Tags = append(it.Tags, g.Watchlist.Match(a.Summary+" "+a.Description)...)
	it.Refs = append(it.Refs, a.References...)
	it.Normalize()
	return it
}
