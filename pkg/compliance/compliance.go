// Package compliance loads framework packs (content/compliance/*.yaml) that map Holdfast evidence to controls.
package compliance

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"gopkg.in/yaml.v3"
)

type Framework struct {
	Framework string    `yaml:"framework"`
	Name      string    `yaml:"name"`
	Controls  []Control `yaml:"controls"`
}

type Control struct {
	ID        string `yaml:"id"`
	Title     string `yaml:"title"`
	Evidences string `yaml:"evidences"`
}

// Key is the id used in scenarios and attestations: FRAMEWORK:CONTROL.
func (f Framework) Key(c Control) string { return f.Framework + ":" + c.ID }

func LoadDir(dir string) ([]Framework, error) {
	paths, _ := filepath.Glob(filepath.Join(dir, "*.yaml"))
	sort.Strings(paths)
	var out []Framework
	seen := map[string]string{}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		var f Framework
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&f); err != nil {
			return nil, fmt.Errorf("%s: %w", p, err)
		}
		if f.Framework == "" || f.Name == "" || len(f.Controls) == 0 {
			return nil, fmt.Errorf("%s: framework, name and controls are required", p)
		}
		for _, c := range f.Controls {
			k := f.Key(c)
			if c.ID == "" || c.Title == "" || c.Evidences == "" {
				return nil, fmt.Errorf("%s: control %q needs id, title and evidences", p, c.ID)
			}
			if prev, dup := seen[k]; dup {
				return nil, fmt.Errorf("%s: control %s already defined in %s", p, k, prev)
			}
			seen[k] = p
		}
		out = append(out, f)
	}
	return out, nil
}
