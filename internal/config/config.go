// Package config loads Holdfast configuration with this precedence (later wins):
//
//  1. built-in defaults (Default*, the single place defaults live)
//  2. a YAML file (HOLDFAST_CONFIG=/etc/holdfast/config.yaml)
//  3. environment variables (each field's `env` tag)
//  4. <ENV>_FILE variables pointing at a file holding the value (Kubernetes/Docker secrets)
//
// Every value is validated before the process starts; nothing else in the codebase reads the environment.
package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration is a time.Duration that reads "90s"/"5m" from YAML and env.
type Duration time.Duration

func (d Duration) D() time.Duration { return time.Duration(d) }

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	v, err := time.ParseDuration(n.Value)
	*d = Duration(v)
	return err
}

func (d Duration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

// Load reads the file named by HOLDFAST_CONFIG (if set) into cfg, then applies the environment, then validates.
func Load[T interface{ Validate() error }](cfg T) (T, error) {
	if path := os.Getenv("HOLDFAST_CONFIG"); path != "" {
		b, err := os.ReadFile(path) //nolint:gosec // G703: the operator chooses the config path
		if err != nil {
			return cfg, fmt.Errorf("config file: %w", err)
		}
		dec := yaml.NewDecoder(strings.NewReader(string(b)))
		dec.KnownFields(true) // a typo in a config key must fail loudly, not silently use a default
		if err := dec.Decode(cfg); err != nil && !errors.Is(err, io.EOF) {
			return cfg, fmt.Errorf("config file %s: %w", path, err)
		}
	}
	v := reflect.ValueOf(cfg).Elem()
	if err := applyEnv(v, envNames(v.Type(), map[string]bool{})); err != nil {
		return cfg, err
	}
	if err := cfg.Validate(); err != nil {
		return cfg, fmt.Errorf("invalid configuration: %w", err)
	}
	return cfg, nil
}

// envNames lists every env key a config struct declares.
func envNames(t reflect.Type, out map[string]bool) map[string]bool {
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Type.Kind() == reflect.Struct && f.Type != reflect.TypeOf(Duration(0)) {
			envNames(f.Type, out)
		} else if k := f.Tag.Get("env"); k != "" {
			out[k] = true
		}
	}
	return out
}

// applyEnv sets fields from their env keys; KEY_FILE reads KEY from a file, unless KEY_FILE is a setting of its own
// (HOLDFAST_ENROLL_TOKEN_FILE names an optional re-enrolment secret, not the file form of HOLDFAST_ENROLL_TOKEN).
func applyEnv(v reflect.Value, declared map[string]bool) error {
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f, fv := t.Field(i), v.Field(i)
		if f.Type.Kind() == reflect.Struct && f.Type != reflect.TypeOf(Duration(0)) {
			if err := applyEnv(fv, declared); err != nil {
				return err
			}
			continue
		}
		key := f.Tag.Get("env")
		if key == "" {
			continue
		}
		raw, ok := os.LookupEnv(key)
		if file, fok := os.LookupEnv(key + "_FILE"); fok && !declared[key+"_FILE"] {
			b, err := os.ReadFile(file)
			if err != nil {
				return fmt.Errorf("%s_FILE: %w", key, err)
			}
			raw, ok = strings.TrimSpace(string(b)), true
		}
		if !ok {
			continue
		}
		if err := set(fv, raw); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
	}
	return nil
}

func set(fv reflect.Value, raw string) error {
	switch {
	case fv.Type() == reflect.TypeOf(Duration(0)):
		d, err := time.ParseDuration(raw)
		if err != nil {
			return err
		}
		fv.SetInt(int64(d))
	case fv.Kind() == reflect.String:
		fv.SetString(raw)
	case fv.Kind() == reflect.Bool:
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return err
		}
		fv.SetBool(b)
	case fv.Kind() == reflect.Int:
		n, err := strconv.Atoi(raw)
		if err != nil {
			return err
		}
		fv.SetInt(int64(n))
	case fv.Kind() == reflect.Slice && fv.Type().Elem().Kind() == reflect.String:
		var parts []string
		for _, p := range strings.Split(raw, ",") {
			if p = strings.TrimSpace(p); p != "" {
				parts = append(parts, p)
			}
		}
		fv.Set(reflect.ValueOf(parts))
	default:
		return fmt.Errorf("unsupported config type %s", fv.Type())
	}
	return nil
}

// Redacted renders cfg as YAML with every `secret:"true"` field masked, for `config print` and support bundles.
func Redacted(cfg any) string {
	cp := reflect.New(reflect.TypeOf(cfg).Elem())
	cp.Elem().Set(reflect.ValueOf(cfg).Elem())
	mask(cp.Elem())
	b, _ := yaml.Marshal(cp.Interface())
	return string(b)
}

func mask(v reflect.Value) {
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		f, fv := t.Field(i), v.Field(i)
		if f.Type.Kind() == reflect.Struct && f.Type != reflect.TypeOf(Duration(0)) {
			mask(fv)
		} else if f.Tag.Get("secret") == "true" && fv.Kind() == reflect.String && fv.String() != "" {
			fv.SetString("<redacted>")
		}
	}
}

// EnvKeys lists every supported environment variable with its YAML path, for docs and `config env`.
func EnvKeys(cfg any) []string {
	var out []string
	var walk func(t reflect.Type, prefix string)
	walk = func(t reflect.Type, prefix string) {
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			name := strings.Split(f.Tag.Get("yaml"), ",")[0]
			if f.Type.Kind() == reflect.Struct && f.Type != reflect.TypeOf(Duration(0)) {
				walk(f.Type, prefix+name+".")
			} else if k := f.Tag.Get("env"); k != "" {
				out = append(out, fmt.Sprintf("%-46s %s", k, prefix+name))
			}
		}
	}
	walk(reflect.TypeOf(cfg).Elem(), "")
	return out
}
