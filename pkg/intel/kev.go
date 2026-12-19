package intel

import (
	"context"
	"strings"
	"time"
)

// KEV reads CISA's Known Exploited Vulnerabilities catalog: proof a CVE is being exploited in the wild.
// Entries matching the watchlist become full items; every other entry only flags records found elsewhere.
type KEV struct {
	Client
	cond
	URL       string
	Watchlist *Watchlist
}

func (k *KEV) Name() string { return "kev" }

type kevCatalog struct {
	CatalogVersion  string `json:"catalogVersion"`
	Vulnerabilities []struct {
		CVEID       string `json:"cveID"`
		Vendor      string `json:"vendorProject"`
		Product     string `json:"product"`
		Name        string `json:"vulnerabilityName"`
		DateAdded   string `json:"dateAdded"`
		Description string `json:"shortDescription"`
		Action      string `json:"requiredAction"`
		DueDate     string `json:"dueDate"`
		Ransomware  string `json:"knownRansomwareCampaignUse"`
		Notes       string `json:"notes"`
	} `json:"vulnerabilities"`
}

func (k *KEV) Fetch(ctx context.Context, since time.Time) ([]Item, error) {
	var cat kevCatalog
	// conditional: CISA serves ETag and Last-Modified, so an unchanged catalog is one 304
	if _, err := k.send(ctx, "GET", k.URL, nil, nil, &cat, &k.v); err != nil {
		return nil, err
	}
	// the catalog is small (~1.5k entries) and has no change feed, so it is re-read in full each sync
	out := make([]Item, 0, len(cat.Vulnerabilities))
	for i := range cat.Vulnerabilities {
		v := &cat.Vulnerabilities[i]
		added := parseTime(v.DateAdded)
		it := Item{
			ID: v.CVEID, Source: "kev", Title: v.Name, Summary: v.Description, Severity: Unknown,
			KEV: true, KEVAdded: ptime(added), KEVDue: ptime(parseTime(v.DueDate)),
			Ransomware: strings.EqualFold(v.Ransomware, "Known"),
			Refs:       []string{"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + v.CVEID},
		}
		it.Tags = k.Watchlist.Match(strings.Join([]string{v.Vendor, v.Product, v.Name, v.Description}, " "))
		it.FlagOnly = len(it.Tags) == 0
		it.Normalize()
		out = append(out, it)
	}
	return out, nil
}
