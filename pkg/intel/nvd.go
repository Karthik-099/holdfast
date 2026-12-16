package intel

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// NVD queries the NIST National Vulnerability Database CVE API 2.0 for each watchlist keyword.
type NVD struct {
	Client
	BaseURL   string
	APIKey    string
	Delay     time.Duration // between requests, to stay inside NVD's published rate limits
	MaxWindow time.Duration // NVD rejects lastMod ranges longer than 120 days
	Watchlist *Watchlist
}

func (n *NVD) Name() string { return "nvd" }

type nvdResponse struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdCVE struct {
	ID             string                         `json:"id"`
	Published      string                         `json:"published"`
	LastModified   string                         `json:"lastModified"`
	VulnStatus     string                         `json:"vulnStatus"`
	CISAExploitAdd string                         `json:"cisaExploitAdd"`
	CISAActionDue  string                         `json:"cisaActionDue"`
	CISAVulnName   string                         `json:"cisaVulnerabilityName"`
	Descriptions   []struct{ Lang, Value string } `json:"descriptions"`
	References     []struct{ URL string }         `json:"references"`
	Metrics        map[string][]struct {
		CVSSData struct {
			BaseScore    float64 `json:"baseScore"`
			BaseSeverity string  `json:"baseSeverity"`
		} `json:"cvssData"`
		BaseSeverity string `json:"baseSeverity"` // v2 keeps it outside cvssData
		Type         string `json:"type"`
	} `json:"metrics"`
}

const nvdTime = "2006-01-02T15:04:05.000Z"

func (n *NVD) Fetch(ctx context.Context, since time.Time) ([]Item, error) {
	hdr := map[string]string{}
	if n.APIKey != "" {
		hdr["apiKey"] = n.APIKey
	}
	byID := map[string]*Item{}
	now := time.Now().UTC()
	first := true
	for _, theme := range n.Watchlist.Themes {
		for _, kw := range theme.Keywords {
			for start := since.UTC(); start.Before(now); start = start.Add(n.MaxWindow) {
				end := start.Add(n.MaxWindow)
				if end.After(now) {
					end = now
				}
				for idx := 0; ; {
					if !first {
						if err := sleep(ctx, n.Delay); err != nil {
							return nil, err
						}
					}
					first = false
					q := url.Values{
						"keywordSearch":    {kw},
						"lastModStartDate": {start.Format(nvdTime)},
						"lastModEndDate":   {end.Format(nvdTime)},
						"startIndex":       {strconv.Itoa(idx)},
						"resultsPerPage":   {"2000"},
					}
					if strings.Contains(kw, " ") {
						q.Set("keywordExactMatch", "") // otherwise NVD matches the words anywhere, in any order
					}
					var resp nvdResponse
					if err := n.getJSON(ctx, n.BaseURL+"?"+q.Encode(), hdr, &resp); err != nil {
						return nil, fmt.Errorf("nvd %q: %w", kw, err)
					}
					for i := range resp.Vulnerabilities {
						v := &resp.Vulnerabilities[i]
						if v.CVE.VulnStatus == "Rejected" {
							continue
						}
						c := nvdItem(&v.CVE)
						// NVD's keyword search is looser than ours; keep only CVEs whose text really names the theme
						if !slices.Contains(n.Watchlist.Match(c.Title+" "+c.Summary), theme.Tag) {
							continue
						}
						it, ok := byID[c.ID]
						if !ok {
							it = &c
							byID[c.ID] = it
						}
						it.Tags = append(it.Tags, theme.Tag)
					}
					idx += len(resp.Vulnerabilities)
					if len(resp.Vulnerabilities) == 0 || idx >= resp.TotalResults {
						break
					}
				}
			}
		}
	}
	out := make([]Item, 0, len(byID))
	for _, it := range byID {
		it.Normalize()
		out = append(out, *it)
	}
	return out, nil
}

func nvdItem(c *nvdCVE) Item {
	it := Item{ID: c.ID, Source: "nvd", Title: c.CISAVulnName, Severity: Unknown}
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			it.Summary = d.Value
		}
	}
	if it.Title == "" {
		it.Title = firstSentence(it.Summary)
	}
	// prefer the newest CVSS version NVD has scored
	for _, k := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		if ms := c.Metrics[k]; len(ms) > 0 {
			m := ms[0]
			for _, x := range ms { // NVD's own ("Primary") score wins over CNA scores
				if x.Type == "Primary" {
					m = x
				}
			}
			score := m.CVSSData.BaseScore
			it.CVSS = &score
			sev := m.CVSSData.BaseSeverity
			if sev == "" {
				sev = m.BaseSeverity
			}
			it.Severity = ParseSeverity(sev)
			break
		}
	}
	it.Published, it.Modified = ptime(parseTime(c.Published)), ptime(parseTime(c.LastModified))
	if c.CISAExploitAdd != "" {
		it.KEV, it.KEVAdded, it.KEVDue = true, ptime(parseTime(c.CISAExploitAdd)), ptime(parseTime(c.CISAActionDue))
	}
	for _, r := range c.References {
		it.Refs = append(it.Refs, r.URL)
	}
	it.Refs = append([]string{"https://nvd.nist.gov/vuln/detail/" + c.ID}, it.Refs...)
	return it
}

func firstSentence(s string) string {
	for i, r := range s {
		if (r == '.' && i > 20) || i > 140 {
			return s[:i]
		}
	}
	return s
}
