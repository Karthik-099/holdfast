package intel

import (
	"context"
	"net/url"
	"strconv"
	"strings"
)

// EPSS is FIRST's Exploit Prediction Scoring System API (https://api.first.org/data/v1/epss): the probability
// that a CVE is exploited in the next 30 days. It enriches records found by the other sources.
type EPSS struct {
	Client
	BaseURL string
}

type EPSSScore struct {
	EPSS       float64
	Percentile float64
}

// epssBatch is the API's page size; a request names at most this many CVEs.
const epssBatch = 100

// Scores looks up the given CVE ids. Unknown or malformed ids are simply absent from the result.
func (e *EPSS) Scores(ctx context.Context, cves []string) (map[string]EPSSScore, error) {
	out := map[string]EPSSScore{}
	for start := 0; start < len(cves); start += epssBatch {
		var ids []string
		for _, c := range cves[start:min(start+epssBatch, len(cves))] {
			if strings.HasPrefix(c, "CVE-") && !strings.ContainsAny(c, ",&?#/ ") {
				ids = append(ids, c)
			}
		}
		if len(ids) == 0 {
			continue
		}
		var resp struct {
			Data []struct {
				CVE        string `json:"cve"`
				EPSS       string `json:"epss"`
				Percentile string `json:"percentile"`
			} `json:"data"`
		}
		if err := e.getJSON(ctx, e.BaseURL+"?"+url.Values{"cve": {strings.Join(ids, ",")}}.Encode(), nil, &resp); err != nil {
			return out, err
		}
		for _, d := range resp.Data {
			p, err1 := strconv.ParseFloat(d.EPSS, 64)
			pc, err2 := strconv.ParseFloat(d.Percentile, 64)
			if err1 == nil && err2 == nil && p >= 0 && p <= 1 && pc >= 0 && pc <= 1 {
				out[d.CVE] = EPSSScore{EPSS: p, Percentile: pc}
			}
		}
	}
	return out, nil
}
