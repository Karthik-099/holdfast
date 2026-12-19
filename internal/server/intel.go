package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/Karthik-099/holdfast/pkg/intel"
)

// syncOverlap re-reads a little before the last success so records modified during the previous run are not missed.
const syncOverlap = 24 * time.Hour

// intelSources builds the enabled feeds from configuration and the watchlist file.
func (s *Server) intelSources(ctx context.Context) ([]intel.Source, error) {
	ic := s.Cfg.Intel
	wl, err := intel.LoadWatchlist(ic.WatchlistFile)
	if err != nil {
		return nil, err
	}
	c := intel.Client{HTTP: s.feedClient(ic.HTTPTimeout.D()), UserAgent: ic.UserAgent}
	var out []intel.Source
	var bom []intel.Package // packages in the orgs' AI-BOMs are queried too, not only the watchlist
	if ic.OSV.Enabled || ic.GHSA.Enabled {
		bom = s.aiBOMPackages(ctx)
	}
	if ic.NVD.Enabled {
		out = append(out, &intel.NVD{Client: c, BaseURL: ic.NVD.BaseURL, APIKey: ic.NVD.APIKey, Delay: ic.NVD.RequestDelay.D(), MaxWindow: ic.NVD.MaxWindow.D(), Watchlist: wl})
	}
	if ic.OSV.Enabled {
		out = append(out, &intel.OSV{Client: c, BaseURL: ic.OSV.BaseURL, Concurrency: ic.OSV.Concurrency, Watchlist: wl, Extra: bom})
	}
	if ic.GHSA.Enabled {
		out = append(out, &intel.GHSA{Client: c, BaseURL: ic.GHSA.BaseURL, Token: ic.GHSA.Token, MaxPages: ic.GHSA.MaxPages, Watchlist: wl, Extra: bom})
	}
	if ic.KEV.Enabled { // last, so its flags land on records the other feeds just created
		out = append(out, &intel.KEV{Client: c, URL: ic.KEV.URL, Watchlist: wl})
	}
	return out, nil
}

type SyncResult struct {
	Source  string `json:"source"`
	Skipped bool   `json:"skipped,omitempty"` // not due, or another replica holds the lock
	Fetched int    `json:"fetched"`
	New     int    `json:"new"`
	Error   string `json:"error,omitempty"`
}

var intelRunning atomic.Bool

// SyncIntel refreshes every due source (all of them when force is set). Safe to call from any replica.
func (s *Server) SyncIntel(ctx context.Context, force bool) ([]SyncResult, error) {
	if !intelRunning.CompareAndSwap(false, true) {
		return nil, errf(http.StatusConflict, "an intel sync is already running on this server")
	}
	defer intelRunning.Store(false)
	sources, err := s.intelSources(ctx)
	if err != nil {
		return nil, err
	}
	var results []SyncResult
	for _, src := range sources {
		results = append(results, s.syncSource(ctx, src, force))
	}
	if err := s.enrichEPSS(ctx); err != nil {
		results = append(results, SyncResult{Source: "epss", Error: err.Error()})
	}
	// new records, and inventory discovered since the last pass, become test requests
	n, err := s.MatchVulns(ctx)
	res := SyncResult{Source: "match", New: n}
	if err != nil {
		res.Error = err.Error()
	}
	return append(results, res), nil
}

func (s *Server) syncSource(ctx context.Context, src intel.Source, force bool) SyncResult {
	res := SyncResult{Source: src.Name()}
	conn, err := s.DB.Pool.Acquire(ctx)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer conn.Release()
	var locked bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(hashtext($1))`, "intel:"+src.Name()).Scan(&locked); err != nil || !locked {
		res.Skipped = true
		return res
	}
	defer func() {
		_, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock(hashtext($1))`, "intel:"+src.Name())
	}()

	var lastSuccess *time.Time
	var v intel.Validators
	if err := conn.QueryRow(ctx, `SELECT last_success, coalesce(etag, ''), coalesce(last_modified, '') FROM intel_sync WHERE source=$1`, src.Name()).
		Scan(&lastSuccess, &v.ETag, &v.LastModified); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		res.Error = err.Error()
		return res
	}
	if !force && lastSuccess != nil && time.Since(*lastSuccess) < s.Cfg.Intel.Interval.D() {
		res.Skipped = true
		return res
	}
	since := time.Now().Add(-s.Cfg.Intel.InitialSince.D())
	if lastSuccess != nil {
		since = lastSuccess.Add(-syncOverlap)
	}
	started := time.Now()
	_, _ = conn.Exec(ctx, `INSERT INTO intel_sync (source, last_attempt) VALUES ($1, now()) ON CONFLICT (source) DO UPDATE SET last_attempt=now()`, src.Name())

	cs, conditional := src.(intel.Conditional)
	if conditional && !force {
		cs.SetValidators(v)
	}
	items, err := src.Fetch(ctx, since)
	if errors.Is(err, intel.ErrNotModified) {
		_, err = conn.Exec(ctx, `UPDATE intel_sync SET last_success=$2, last_error=NULL, last_count=0 WHERE source=$1`, src.Name(), started)
		if err != nil {
			res.Error = err.Error()
		}
		return res
	}
	if conditional {
		v = cs.Validators() // stored only with a successful upsert below, so a failed store is fetched again
	}
	if err == nil {
		res.Fetched = len(items)
		res.New, err = s.upsertIntel(ctx, items)
	}
	if err != nil {
		res.Error = err.Error()
		_, _ = conn.Exec(context.Background(), `UPDATE intel_sync SET last_error=$2 WHERE source=$1`, src.Name(), err.Error())
		s.Log.Warn("intel sync failed", "source", src.Name(), "err", err)
		return res
	}
	if _, err := conn.Exec(ctx, `UPDATE intel_sync SET last_success=$2, last_error=NULL, last_count=$3, etag=nullif($4,''), last_modified=nullif($5,''),
		total_count=(SELECT count(*) FROM intel_items WHERE $1 = ANY(sources)) WHERE source=$1`, src.Name(), started, res.Fetched, v.ETag, v.LastModified); err != nil {
		res.Error = err.Error() // items are stored; the next sync repeats this window, which upserts idempotently
		return res
	}
	s.Log.Info("intel synced", "source", src.Name(), "fetched", res.Fetched, "new", res.New, "since", since.Format(time.DateOnly))
	return res
}

const upsertIntelSQL = `
INSERT INTO intel_items AS i (id, aliases, sources, title, summary, severity, cvss, published, modified, kev, kev_added, kev_due, ransomware, packages, refs, tags, epss, epss_at)
VALUES ($1, $2, ARRAY[$3::text], $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, CASE WHEN $17::numeric IS NULL THEN NULL ELSE current_date END)
ON CONFLICT (id) DO UPDATE SET
  aliases    = ARRAY(SELECT DISTINCT unnest(i.aliases || EXCLUDED.aliases)),
  sources    = ARRAY(SELECT DISTINCT unnest(i.sources || EXCLUDED.sources)),
  -- KEV names are the clearest titles; NVD descriptions are authoritative summaries
  title      = CASE WHEN $3 = 'kev' AND EXCLUDED.title <> '' THEN EXCLUDED.title ELSE coalesce(nullif(i.title, ''), EXCLUDED.title) END,
  summary    = CASE WHEN $3 = 'nvd' AND EXCLUDED.summary <> '' THEN EXCLUDED.summary ELSE coalesce(nullif(i.summary, ''), EXCLUDED.summary) END,
  severity   = CASE WHEN EXCLUDED.severity = 'unknown' THEN i.severity
                    WHEN EXCLUDED.cvss IS NOT NULL OR i.severity = 'unknown' THEN EXCLUDED.severity ELSE i.severity END,
  cvss       = coalesce(EXCLUDED.cvss, i.cvss),
  published  = least(i.published, EXCLUDED.published),
  modified   = greatest(i.modified, EXCLUDED.modified),
  kev        = i.kev OR EXCLUDED.kev,
  kev_added  = coalesce(i.kev_added, EXCLUDED.kev_added),
  kev_due    = coalesce(EXCLUDED.kev_due, i.kev_due),
  ransomware = i.ransomware OR EXCLUDED.ransomware,
  packages   = (SELECT coalesce(jsonb_agg(DISTINCT e), '[]'::jsonb) FROM jsonb_array_elements(i.packages || EXCLUDED.packages) e),
  refs       = ARRAY(SELECT DISTINCT unnest(i.refs || EXCLUDED.refs)),
  tags       = ARRAY(SELECT DISTINCT unnest(i.tags || EXCLUDED.tags)),
  epss       = coalesce(EXCLUDED.epss, i.epss),
  epss_at    = coalesce(EXCLUDED.epss_at, i.epss_at),
  updated_at = now()
RETURNING (xmax = 0)`

// flag-only KEV entries annotate a record found by another source and never create one
const flagKEVSQL = `
UPDATE intel_items SET kev = true, kev_added = coalesce(kev_added, $2), kev_due = $3, ransomware = ransomware OR $4,
  sources = ARRAY(SELECT DISTINCT unnest(sources || '{kev}'::text[])), updated_at = now()
WHERE (id = $1 OR $1 = ANY(aliases)) AND NOT ('kev' = ANY(sources))`

func (s *Server) upsertIntel(ctx context.Context, items []intel.Item) (int, error) {
	newCount := 0
	err := s.DB.AsSystem(ctx, func(tx pgx.Tx) error {
		b := &pgx.Batch{}
		for i := range items {
			it := &items[i]
			if it.FlagOnly {
				b.Queue(flagKEVSQL, it.ID, it.KEVAdded, it.KEVDue, it.Ransomware)
				continue
			}
			pk, _ := json.Marshal(it.Packages)
			if it.Packages == nil {
				pk = []byte("[]")
			}
			b.Queue(upsertIntelSQL, it.ID, nonNil(it.Aliases), it.Source, it.Title, it.Summary, string(it.Severity), it.CVSS,
				it.Published, it.Modified, it.KEV, it.KEVAdded, it.KEVDue, it.Ransomware, pk, nonNil(it.Refs), nonNil(it.Tags), it.EPSS).
				QueryRow(func(row pgx.Row) error {
					var inserted bool
					if err := row.Scan(&inserted); err != nil {
						return err
					}
					if inserted {
						newCount++
					}
					return nil
				})
		}
		return tx.SendBatch(ctx, b).Close()
	})
	return newCount, err
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// --- API ---

type IntelItem struct {
	ID         string          `db:"id" json:"id"`
	Aliases    []string        `db:"aliases" json:"aliases"`
	Sources    []string        `db:"sources" json:"sources"`
	Title      string          `db:"title" json:"title"`
	Summary    string          `db:"summary" json:"summary"`
	Severity   string          `db:"severity" json:"severity"`
	CVSS       *float64        `db:"cvss" json:"cvss"`
	EPSS       *float64        `db:"epss" json:"epss"`
	Published  *time.Time      `db:"published" json:"published"`
	Modified   *time.Time      `db:"modified" json:"modified"`
	KEV        bool            `db:"kev" json:"kev"`
	KEVAdded   *time.Time      `db:"kev_added" json:"kev_added"`
	KEVDue     *time.Time      `db:"kev_due" json:"kev_due"`
	Ransomware bool            `db:"ransomware" json:"ransomware"`
	Packages   json.RawMessage `db:"packages" json:"packages"`
	Refs       []string        `db:"refs" json:"refs"`
	Tags       []string        `db:"tags" json:"tags"`
	FirstSeen  time.Time       `db:"first_seen" json:"first_seen"`
}

const intelSelect = `SELECT id, aliases, sources, title, summary, severity, cvss::float8 AS cvss, epss::float8 AS epss, published, modified, kev, kev_added::timestamptz AS kev_added,
	kev_due::timestamptz AS kev_due, ransomware, packages, refs, tags, first_seen FROM intel_items`

func (s *Server) listIntel(w http.ResponseWriter, r *http.Request, p *Principal) error {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	var days int
	if d := q.Get("days"); d != "" {
		days, _ = strconv.Atoi(d)
	}
	out, err := collect[IntelItem](s, r, p, intelSelect+`
		WHERE ($1 = '' OR severity = $1)
		  AND ($2 = '' OR kev = ($2 = 'true'))
		  AND ($3 = '' OR $3 = ANY(tags))
		  AND ($4 = '' OR $4 = ANY(sources))
		  AND ($5 = '' OR id ILIKE '%' || $5 || '%' OR title ILIKE '%' || $5 || '%' OR summary ILIKE '%' || $5 || '%' OR $5 = ANY(aliases))
		  AND ($6 = 0 OR coalesce(published, first_seen) > now() - make_interval(days => $6))
		ORDER BY coalesce(published, first_seen) DESC LIMIT $7`,
		q.Get("severity"), q.Get("kev"), q.Get("tag"), q.Get("source"), strings.TrimSpace(q.Get("q")), days, limit)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, out)
}

func (s *Server) getIntel(w http.ResponseWriter, r *http.Request, p *Principal) error {
	items, err := collect[IntelItem](s, r, p, intelSelect+` WHERE id = $1 OR $1 = ANY(aliases) LIMIT 1`, r.PathValue("id"))
	if err != nil {
		return err
	}
	if len(items) == 0 {
		return errNotFound
	}
	// scenarios that test the same threat theme, so a reader can go from "this CVE exists" to "are we exposed"
	related, err := collect[ScenarioRow](s, r, p, `SELECT id, sha256, version, name, severity, source, spec, yaml FROM scenarios
		WHERE current AND `+scenarioVisible+` AND EXISTS (SELECT 1 FROM jsonb_array_elements_text(coalesce(spec->'tags', '[]'::jsonb)) t WHERE t = ANY($1)) ORDER BY id`, items[0].Tags)
	if err != nil {
		return err
	}
	return writeJSON(w, http.StatusOK, map[string]any{"item": items[0], "related_scenarios": related})
}

type IntelStatus struct {
	Source      string     `db:"source" json:"source"`
	LastAttempt *time.Time `db:"last_attempt" json:"last_attempt"`
	LastSuccess *time.Time `db:"last_success" json:"last_success"`
	LastError   *string    `db:"last_error" json:"last_error"`
	LastCount   int        `db:"last_count" json:"last_count"`
	TotalCount  int        `db:"total_count" json:"total_count"`
}

func (s *Server) intelStatus(w http.ResponseWriter, r *http.Request, p *Principal) error {
	status, err := collect[IntelStatus](s, r, p, `SELECT source, last_attempt, last_success, last_error, last_count, total_count FROM intel_sync ORDER BY source`)
	if err != nil {
		return err
	}
	var counts struct {
		Total, KEV, Critical, Last7d int
	}
	err = s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT count(*), count(*) FILTER (WHERE kev), count(*) FILTER (WHERE severity='critical'),
			count(*) FILTER (WHERE coalesce(published, first_seen) > now() - interval '7 days') FROM intel_items`).
			Scan(&counts.Total, &counts.KEV, &counts.Critical, &counts.Last7d)
	})
	if err != nil {
		return err
	}
	enabled := map[string]bool{"nvd": s.Cfg.Intel.NVD.Enabled, "osv": s.Cfg.Intel.OSV.Enabled, "kev": s.Cfg.Intel.KEV.Enabled,
		"ghsa": s.Cfg.Intel.GHSA.Enabled, "epss": s.Cfg.Intel.EPSS.Enabled}
	return writeJSON(w, http.StatusOK, map[string]any{
		"enabled": s.Cfg.Intel.Enabled, "interval": s.Cfg.Intel.Interval.D().String(), "sources": enabled,
		"status": status, "running": intelRunning.Load(),
		"counts": map[string]int{"total": counts.Total, "kev": counts.KEV, "critical": counts.Critical, "last_7d": counts.Last7d},
	})
}

func (s *Server) triggerIntelSync(w http.ResponseWriter, r *http.Request, p *Principal) error {
	if !s.Cfg.Intel.Enabled {
		return errf(http.StatusConflict, "threat intel is disabled in configuration (intel.enabled)")
	}
	if intelRunning.Load() {
		return errf(http.StatusConflict, "a sync is already running")
	}
	if err := s.DB.InOrg(r.Context(), p.OrgID, func(tx pgx.Tx) error {
		return audit(r.Context(), tx, p.OrgID, p.Email, "intel.sync", "intel", nil)
	}); err != nil {
		return err
	}
	go func() {
		if _, err := s.SyncIntel(s.baseCtx(), true); err != nil {
			s.Log.Warn("manual intel sync", "err", err)
		}
	}()
	return writeJSON(w, http.StatusAccepted, map[string]string{"status": "sync started"})
}

// DescribeSync formats sync results for the CLI.
func DescribeSync(rs []SyncResult) string {
	var b strings.Builder
	for _, r := range rs {
		switch {
		case r.Error != "":
			fmt.Fprintf(&b, "%-4s error: %s\n", r.Source, r.Error)
		case r.Skipped:
			fmt.Fprintf(&b, "%-4s skipped (not due or locked by another replica)\n", r.Source)
		default:
			fmt.Fprintf(&b, "%-4s fetched %d, new %d\n", r.Source, r.Fetched, r.New)
		}
	}
	return b.String()
}
