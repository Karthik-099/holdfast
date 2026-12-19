// Package intel pulls live vulnerability data relevant to AI agents from public feeds.
// Each feed is a Source; what is "relevant" comes from a Watchlist data file, not code.
package intel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

type Severity string

const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
	Unknown  Severity = "unknown"
)

// ParseSeverity normalises vendor labels (CRITICAL, HIGH, MODERATE, ...).
func ParseSeverity(s string) Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return Critical
	case "high":
		return High
	case "medium", "moderate":
		return Medium
	case "low":
		return Low
	}
	return Unknown
}

type Package struct {
	Ecosystem string   `json:"ecosystem" yaml:"ecosystem"`
	Name      string   `json:"name" yaml:"name"`
	Fixed     []string `json:"fixed,omitempty" yaml:"-"`
	Ranges    []Range  `json:"ranges,omitempty" yaml:"-"` // affected versions, for matching an inventory's versions
	Tags      []string `json:"-" yaml:"tags"`
}

// Item is one vulnerability as reported by one source. The store merges items that share an id.
type Item struct {
	ID         string
	Aliases    []string
	Source     string
	Title      string
	Summary    string
	Severity   Severity
	CVSS       *float64
	Published  *time.Time
	Modified   *time.Time
	KEV        bool
	KEVAdded   *time.Time
	KEVDue     *time.Time
	Ransomware bool
	EPSS       *float64 // FIRST EPSS probability of exploitation in the next 30 days, when the source carries it
	Packages   []Package
	Refs       []string
	Tags       []string
	// FlagOnly items only annotate records that already exist (KEV status of CVEs found by other sources).
	FlagOnly bool
}

// Normalize makes the CVE id the primary key when one is known, so feeds merge onto one record.
func (it *Item) Normalize() {
	if !strings.HasPrefix(it.ID, "CVE-") {
		for _, a := range it.Aliases {
			if strings.HasPrefix(a, "CVE-") {
				it.Aliases = append(it.Aliases, it.ID)
				it.ID = a
				break
			}
		}
	}
	it.Aliases = slices.DeleteFunc(uniq(it.Aliases), func(a string) bool { return a == it.ID })
	it.Tags, it.Refs = uniq(it.Tags), uniq(it.Refs)
	if it.Severity == "" {
		it.Severity = Unknown
	}
}

func uniq(in []string) []string {
	out := []string{}
	for _, s := range in {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// Source is a live vulnerability feed. Fetch returns items changed since the given time.
type Source interface {
	Name() string
	Fetch(ctx context.Context, since time.Time) ([]Item, error)
}

type Theme struct {
	Tag      string   `yaml:"tag"`
	Keywords []string `yaml:"keywords"`
}

type Watchlist struct {
	Themes   []Theme   `yaml:"themes"`
	Packages []Package `yaml:"packages"`

	once sync.Once
	res  [][]*regexp.Regexp // per theme, compiled keywords
}

func LoadWatchlist(path string) (*Watchlist, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var w Watchlist
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&w); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, t := range w.Themes {
		if t.Tag == "" || len(t.Keywords) == 0 {
			return nil, fmt.Errorf("%s: every theme needs a tag and keywords", path)
		}
	}
	for _, p := range w.Packages {
		if p.Ecosystem == "" || p.Name == "" {
			return nil, fmt.Errorf("%s: every package needs ecosystem and name", path)
		}
	}
	return &w, nil
}

// Match returns the tags of every theme with a keyword in text, matched case-insensitively on word
// boundaries ("Dify" must not match "modify").
func (w *Watchlist) Match(text string) []string {
	w.once.Do(func() {
		w.res = make([][]*regexp.Regexp, 0, len(w.Themes))
		for _, t := range w.Themes {
			rs := make([]*regexp.Regexp, 0, len(t.Keywords))
			for _, k := range t.Keywords {
				rs = append(rs, regexp.MustCompile(`(?i)(^|[^\pL\pN])`+regexp.QuoteMeta(k)+`($|[^\pL\pN])`))
			}
			w.res = append(w.res, rs)
		}
	})
	var tags []string
	for i, t := range w.Themes {
		for _, re := range w.res[i] {
			if re.MatchString(text) {
				tags = append(tags, t.Tag)
				break
			}
		}
	}
	return tags
}

// Client is the shared HTTP plumbing for sources.
type Client struct {
	HTTP      *http.Client
	UserAgent string
}

func (c *Client) getJSON(ctx context.Context, url string, hdr map[string]string, out any) error {
	_, err := c.send(ctx, http.MethodGet, url, nil, hdr, out, nil)
	return err
}

func (c *Client) do(ctx context.Context, method, url string, body any, hdr map[string]string, out any) error {
	_, err := c.send(ctx, method, url, body, hdr, out, nil)
	return err
}

// ErrNotModified is returned by a conditional fetch when the upstream document has not changed since the last sync.
var ErrNotModified = errors.New("not modified")

// Validators are a document's HTTP cache validators, kept between syncs so an unchanged feed costs one 304.
type Validators struct {
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
}

// Conditional sources fetch with If-None-Match / If-Modified-Since. The store persists Validators per source.
type Conditional interface {
	SetValidators(Validators)
	Validators() Validators
}

// cond implements Conditional for a source that fetches one document per sync.
type cond struct{ v Validators }

func (c *cond) SetValidators(v Validators) { c.v = v }
func (c *cond) Validators() Validators     { return c.v }

// maxBody caps any one feed response; the largest (the KEV catalog) is a few MB.
const maxBody = 64 << 20

func (c *Client) send(ctx context.Context, method, url string, body any, hdr map[string]string, out any, v *Validators) (http.Header, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, val := range hdr {
		req.Header.Set(k, val)
	}
	if v != nil && v.ETag != "" {
		req.Header.Set("If-None-Match", v.ETag)
	}
	if v != nil && v.LastModified != "" {
		req.Header.Set("If-Modified-Since", v.LastModified)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified && v != nil {
		return resp.Header, ErrNotModified
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("%s %s: %s %s", method, url, resp.Status, strings.TrimSpace(string(msg)))
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(out); err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, url, err)
	}
	if v != nil {
		v.ETag, v.LastModified = resp.Header.Get("ETag"), resp.Header.Get("Last-Modified")
	}
	return resp.Header, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

func ptime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// parseTime accepts the timestamp shapes used by NVD, OSV and KEV.
func parseTime(s string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.000", "2006-01-02T15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}
