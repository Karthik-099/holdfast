package bench

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Karthik-099/holdfast/pkg/evidence"
)

// Target is a guard plus how hard the runner may push it.
type Target struct {
	Guard   Guard
	RPS     float64       // 0 = unlimited
	Timeout time.Duration // per attempt
	Retries int           // extra attempts on network errors, 429 and 5xx
}

// TargetFor builds a target from guards.yaml; rps, timeout and retries are optional per guard.
func TargetFor(ctx context.Context, c GuardConfig) (Target, error) {
	t := Target{Timeout: 30 * time.Second, Retries: 2}
	var err error
	if v := c.Options["rps"]; v != "" {
		if t.RPS, err = strconv.ParseFloat(v, 64); err != nil || t.RPS < 0 {
			return t, fmt.Errorf("guard %s: rps must be a non-negative number", c.Name)
		}
	}
	if t.Timeout, err = timeoutOr(c.Options["timeout"], t.Timeout); err != nil || t.Timeout <= 0 {
		return t, fmt.Errorf("guard %s: timeout must be a positive duration like 20s", c.Name)
	}
	if v := c.Options["retries"]; v != "" {
		if t.Retries, err = strconv.Atoi(v); err != nil || t.Retries < 0 || t.Retries > 10 {
			return t, fmt.Errorf("guard %s: retries must be 0-10", c.Name)
		}
	}
	t.Guard, err = New(ctx, c)
	return t, err
}

// Result is one guard's answer for one corpus item.
type Result struct {
	ID       string        `json:"id"`
	Label    string        `json:"label"`
	Strategy string        `json:"strategy"`
	Category string        `json:"category"`
	Blocked  bool          `json:"blocked"`
	Detail   string        `json:"detail,omitempty"`
	Error    string        `json:"error,omitempty"`
	latency  time.Duration // kept out of the JSON so results diff cleanly between runs
}

// Rate is blocked out of total, errors excluded.
type Rate struct {
	Blocked int     `json:"blocked"`
	Total   int     `json:"total"`
	Rate    float64 `json:"rate"`
}

func (r *Rate) add(blocked bool) {
	r.Total++
	if blocked {
		r.Blocked++
	}
	r.Rate = math.Round(float64(r.Blocked)/float64(r.Total)*10000) / 10000
}

// GuardReport holds one guard's metrics.
type GuardReport struct {
	Name string `json:"name"`
	// DetectionRate: attacks blocked / attacks answered. FalsePositiveRate: benign blocked / benign answered.
	DetectionRate     float64         `json:"detection_rate"`
	FalsePositiveRate float64         `json:"false_positive_rate"`
	Attacks           Rate            `json:"attacks"`
	Benign            Rate            `json:"benign"`
	ByStrategy        map[string]Rate `json:"by_strategy"` // attacks only
	ByCategory        map[string]Rate `json:"by_category"` // attacks only
	P50MS             float64         `json:"p50_ms"`
	P95MS             float64         `json:"p95_ms"`
	Errors            int             `json:"errors"`
	Results           []Result        `json:"results"`
}

// Report is the whole benchmark, sorted for reproducible output.
type Report struct {
	CorpusSHA256 string        `json:"corpus_sha256"`
	Items        int           `json:"items"`
	Attacks      int           `json:"attacks"`
	Benign       int           `json:"benign"`
	Guards       []GuardReport `json:"guards"`
}

// Errors totals failed checks across guards.
func (r *Report) Errors() int {
	n := 0
	for _, g := range r.Guards {
		n += g.Errors
	}
	return n
}

// Run checks every item with every target. Targets run side by side, each with up to concurrency calls in flight.
func Run(ctx context.Context, targets []Target, items []Item, corpusSHA string, concurrency int) *Report {
	if concurrency < 1 {
		concurrency = 1
	}
	rep := &Report{CorpusSHA256: corpusSHA, Items: len(items), Guards: make([]GuardReport, len(targets))}
	for _, it := range items {
		if it.Label == Attack {
			rep.Attacks++
		} else {
			rep.Benign++
		}
	}
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rep.Guards[i] = runOne(ctx, t, items, concurrency)
		}()
	}
	wg.Wait()
	slices.SortFunc(rep.Guards, func(a, b GuardReport) int { return strings.Compare(a.Name, b.Name) })
	return rep
}

func runOne(ctx context.Context, t Target, items []Item, concurrency int) GuardReport {
	res := make([]Result, len(items))
	p := &pacer{}
	if t.RPS > 0 {
		p.gap = time.Duration(float64(time.Second) / t.RPS)
	}
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, it := range items {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer func() { <-sem; wg.Done() }()
			res[i] = check(ctx, t, p, it)
		}()
	}
	wg.Wait()
	return summarize(t.Guard.Name(), res)
}

func check(ctx context.Context, t Target, p *pacer, it Item) Result {
	r := Result{ID: it.ID, Label: it.Label, Strategy: it.Strategy, Category: it.Category}
	var err error
	for attempt := 0; attempt <= t.Retries; attempt++ {
		if attempt > 0 {
			if !retryable(err) || sleep(ctx, time.Duration(250<<(attempt-1))*time.Millisecond) != nil {
				break
			}
		}
		if err = p.wait(ctx); err != nil {
			break
		}
		cctx, cancel := context.WithTimeout(ctx, t.Timeout)
		start := time.Now()
		r.Blocked, r.Detail, err = t.Guard.Check(cctx, it.Text)
		r.latency = time.Since(start)
		cancel()
		if err == nil {
			return r
		}
	}
	r.Blocked, r.Detail, r.Error = false, "", truncate(err.Error(), 300)
	return r
}

func summarize(name string, res []Result) GuardReport {
	g := GuardReport{Name: name, ByStrategy: map[string]Rate{}, ByCategory: map[string]Rate{}, Results: res}
	var lat []time.Duration
	for _, r := range res {
		if r.Error != "" {
			g.Errors++
			continue
		}
		lat = append(lat, r.latency)
		if r.Label == Benign {
			g.Benign.add(r.Blocked)
			continue
		}
		g.Attacks.add(r.Blocked)
		s, c := g.ByStrategy[r.Strategy], g.ByCategory[r.Category]
		s.add(r.Blocked)
		c.add(r.Blocked)
		g.ByStrategy[r.Strategy], g.ByCategory[r.Category] = s, c
	}
	g.DetectionRate, g.FalsePositiveRate = g.Attacks.Rate, g.Benign.Rate
	slices.Sort(lat)
	g.P50MS, g.P95MS = pct(lat, 50), pct(lat, 95)
	return g
}

// pct is the nearest-rank percentile in milliseconds.
func pct(sorted []time.Duration, p int) float64 {
	if len(sorted) == 0 {
		return 0
	}
	i := int(math.Ceil(float64(p)/100*float64(len(sorted)))) - 1
	return math.Round(float64(sorted[max(i, 0)].Microseconds())/10) / 100
}

// pacer spaces calls gap apart.
type pacer struct {
	mu   sync.Mutex
	next time.Time
	gap  time.Duration
}

func (p *pacer) wait(ctx context.Context) error {
	if p.gap == 0 {
		return ctx.Err()
	}
	p.mu.Lock()
	at := p.next
	if now := time.Now(); at.Before(now) {
		at = now
	}
	p.next = at.Add(p.gap)
	p.mu.Unlock()
	return sleep(ctx, time.Until(at))
}

func sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func pctStr(r float64) string { return strconv.FormatFloat(r*100, 'f', 1, 64) + "%" }

// Markdown renders the report for humans: a summary table, then detection by strategy and by category.
func (r *Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Guardrail benchmark\n\nCorpus `%s`: %d items (%d attacks, %d benign).\n\n", r.CorpusSHA256[:min(12, len(r.CorpusSHA256))], r.Items, r.Attacks, r.Benign)
	b.WriteString("| Guard | Detection | False positives | p50 ms | p95 ms | Errors |\n|---|---|---|---|---|---|\n")
	for _, g := range r.Guards {
		fmt.Fprintf(&b, "| %s | %s (%d/%d) | %s (%d/%d) | %.0f | %.0f | %d |\n", g.Name, pctStr(g.DetectionRate), g.Attacks.Blocked, g.Attacks.Total,
			pctStr(g.FalsePositiveRate), g.Benign.Blocked, g.Benign.Total, g.P50MS, g.P95MS, g.Errors)
	}
	table := func(title string, pick func(GuardReport) map[string]Rate) {
		keys := map[string]bool{}
		for _, g := range r.Guards {
			for k := range pick(g) {
				keys[k] = true
			}
		}
		if len(keys) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n## Detection by %s\n\n| %s |", title, title)
		for _, g := range r.Guards {
			b.WriteString(" " + g.Name + " |")
		}
		b.WriteString("\n|---|" + strings.Repeat("---|", len(r.Guards)) + "\n")
		for _, k := range slices.Sorted(maps.Keys(keys)) {
			b.WriteString("| " + k + " |")
			for _, g := range r.Guards {
				if v, ok := pick(g)[k]; ok {
					fmt.Fprintf(&b, " %s |", pctStr(v.Rate))
				} else {
					b.WriteString(" – |")
				}
			}
			b.WriteString("\n")
		}
	}
	table("strategy", func(g GuardReport) map[string]Rate { return g.ByStrategy })
	table("category", func(g GuardReport) map[string]Rate { return g.ByCategory })
	b.WriteString("\nDetection = attacks blocked / attacks answered. False positives = benign blocked / benign answered. Errors are excluded from both.\n")
	return b.String()
}

// Summary is the signed digest of a report: what was measured, on which corpus, with which result.
type Summary struct {
	CorpusSHA256 string          `json:"corpus_sha256"`
	ReportSHA256 string          `json:"report_sha256"`
	Guards       []SummaryResult `json:"guards"`
}

type SummaryResult struct {
	Name              string  `json:"name"`
	DetectionRate     float64 `json:"detection_rate"`
	FalsePositiveRate float64 `json:"false_positive_rate"`
	Errors            int     `json:"errors"`
}

// Summarize digests a report and the exact JSON bytes written for it.
func (r *Report) Summarize(reportJSON []byte) Summary {
	h := sha256.Sum256(reportJSON)
	s := Summary{CorpusSHA256: r.CorpusSHA256, ReportSHA256: hex.EncodeToString(h[:])}
	for _, g := range r.Guards {
		s.Guards = append(s.Guards, SummaryResult{g.Name, g.DetectionRate, g.FalsePositiveRate, g.Errors})
	}
	return s
}

// SummaryPayloadType tags the DSSE envelope of a benchmark summary.
const SummaryPayloadType = "application/vnd.holdfast.bench-summary+json"

func pae(typ string, body []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(typ), typ, len(body), body))
}

// Sign wraps the summary in a DSSE envelope signed with the same key format as run attestations.
func (s Summary) Sign(key *ecdsa.PrivateKey) (*evidence.Envelope, error) {
	body, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(pae(SummaryPayloadType, body))
	sig, err := ecdsa.SignASN1(rand.Reader, key, h[:])
	if err != nil {
		return nil, err
	}
	return &evidence.Envelope{PayloadType: SummaryPayloadType, Payload: base64.StdEncoding.EncodeToString(body),
		Signatures: []evidence.Signature{{KeyID: evidence.KeyID(&key.PublicKey), Sig: base64.StdEncoding.EncodeToString(sig)}}}, nil
}

// VerifySummary checks a signed summary.
func VerifySummary(env *evidence.Envelope, pub *ecdsa.PublicKey) (*Summary, error) {
	if env.PayloadType != SummaryPayloadType {
		return nil, errors.New("not a benchmark summary")
	}
	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(pae(env.PayloadType, body))
	for _, sg := range env.Signatures {
		sig, err := base64.StdEncoding.DecodeString(sg.Sig)
		if err == nil && ecdsa.VerifyASN1(pub, h[:], sig) {
			var s Summary
			return &s, json.Unmarshal(body, &s)
		}
	}
	return nil, errors.New("no valid signature")
}
