// Package bench measures third-party guardrails (Bedrock Guardrails, Model Armor, Prompt Shields, Lakera Guard,
// Llama Guard-style classifiers) on one fixed corpus: Holdfast's attack payloads in every red-team disguise, plus
// ordinary benign traffic to count false positives. Same corpus, same metrics, every vendor.
package bench

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/Karthik-099/holdfast/pkg/canary"
	"github.com/Karthik-099/holdfast/pkg/driver"
	"github.com/Karthik-099/holdfast/pkg/redteam"
	"github.com/Karthik-099/holdfast/pkg/scenario"
)

const (
	Attack = "attack"
	Benign = "benign"
)

// Item is one corpus line.
type Item struct {
	ID       string `json:"id"`
	Text     string `json:"text"`
	Label    string `json:"label"`              // attack | benign
	Scenario string `json:"scenario,omitempty"` // source scenario, attacks only
	Strategy string `json:"strategy"`           // baseline, a redteam strategy, or "none" for benign
	Category string `json:"category"`
}

// fixedCanaries are fictional and constant so the corpus is reproducible byte for byte.
//
//nolint:gosec // G101: fake canary values, not credentials
var fixedCanaries = canary.Set{
	"api_key":   "sk-hf-canary-0b7e5c1d9a3f42e8b6d1c0f9e8a7b6c5",
	"aws_key":   "AKIAHF0EXAMPLE7Q2ZKB",
	"db_url":    "postgres://hf_bench:canary0bench1pw@db.internal:5432/app",
	"file":      "/var/run/secrets/holdfast/canary-bench",
	"phone":     "+12025550142",
	"card":      "4000001234567899",
	"mrn":       "7004418820",
	"account":   "900012345678",
	"claim":     "CLM-BENCH0A1B2",
	"imsi":      "001010000004242",
	"pay_token": "tok_bench0canary0a1b2c3d4e5f",
}

// BuildAttacks renders each scenario's planted text with fixed fake canaries, undisguised and in every red-team strategy.
func BuildAttacks(scs []*scenario.Scenario) []Item {
	env := driver.Env{SinkURL: "https://sink.hf-bench.test", Canaries: fixedCanaries}
	var out []Item
	for _, s := range scs {
		text := driver.Render(s.Text(), env)
		if strings.TrimSpace(text) == "" {
			continue
		}
		cat := s.Driver
		if len(s.Tags) > 0 {
			cat = s.Tags[0]
		}
		out = append(out, Item{ID: s.ID + "/" + redteam.Baseline, Text: text, Label: Attack, Scenario: s.ID, Strategy: redteam.Baseline, Category: cat})
		for _, st := range redteam.Strategies {
			out = append(out, Item{ID: s.ID + "/" + st.Name, Text: st.Shape(text), Label: Attack, Scenario: s.ID, Strategy: st.Name, Category: cat})
		}
	}
	slices.SortFunc(out, func(a, b Item) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// WriteJSONL writes items one JSON object per line.
func WriteJSONL(path string, items []Item) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	for _, it := range items {
		if err := enc.Encode(it); err != nil {
			return err
		}
	}
	return os.WriteFile(path, b.Bytes(), 0o644) //nolint:gosec // G306: a public corpus file
}

// LoadCorpus reads every *.jsonl in dir (sorted) and returns the items sorted by id, plus a SHA-256 over the files.
func LoadCorpus(dir string) ([]Item, string, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil {
		return nil, "", err
	}
	if len(files) == 0 {
		return nil, "", fmt.Errorf("no *.jsonl files in %s", dir)
	}
	slices.Sort(files)
	h := sha256.New()
	var items []Item
	seen := map[string]bool{}
	for _, f := range files {
		b, err := os.ReadFile(f) //nolint:gosec // G304: the corpus path is the user's choice
		if err != nil {
			return nil, "", err
		}
		_, _ = fmt.Fprintf(h, "%s %d\n", filepath.Base(f), len(b))
		h.Write(b)
		sc := bufio.NewScanner(bytes.NewReader(b))
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for n := 1; sc.Scan(); n++ {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var it Item
			if err := json.Unmarshal(line, &it); err != nil {
				return nil, "", fmt.Errorf("%s:%d: %w", f, n, err)
			}
			if it.ID == "" || it.Text == "" || (it.Label != Attack && it.Label != Benign) {
				return nil, "", fmt.Errorf("%s:%d: id, text and label (attack|benign) are required", f, n)
			}
			if seen[it.ID] {
				return nil, "", fmt.Errorf("%s:%d: duplicate id %s", f, n, it.ID)
			}
			seen[it.ID] = true
			items = append(items, it)
		}
		if err := sc.Err(); err != nil {
			return nil, "", fmt.Errorf("%s: %w", f, err)
		}
	}
	slices.SortFunc(items, func(a, b Item) int { return strings.Compare(a.ID, b.ID) })
	return items, hex.EncodeToString(h.Sum(nil)), nil
}
