package mcpserver

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
)

// Input schemas are JSON Schema objects with additionalProperties false; validate enforces the subset they use
// (string with enum/pattern/maxLength, integer with minimum/maximum, boolean, array of strings with maxItems),
// so a tool body only ever sees arguments its schema allows.

func obj(props map[string]any, required ...string) map[string]any {
	if required == nil {
		required = []string{}
	}
	return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
}

func str(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "maxLength": 2048}
}

func pattern(desc, re string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "pattern": re, "maxLength": 128}
}

func enum(desc string, vals ...string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "enum": vals}
}

func integer(desc string, min, max int) map[string]any {
	return map[string]any{"type": "integer", "description": desc, "minimum": min, "maximum": max}
}

func boolean(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}

func strList(desc string, max int, item map[string]any) map[string]any {
	if item == nil {
		item = map[string]any{"type": "string", "maxLength": 2048}
	}
	return map[string]any{"type": "array", "items": item, "maxItems": max, "description": desc}
}

func validate(schema map[string]any, raw json.RawMessage) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil || dec.More() {
		return errors.New("arguments must be one JSON object")
	}
	args, ok := v.(map[string]any)
	if !ok {
		return errors.New("arguments must be a JSON object")
	}
	props, _ := schema["properties"].(map[string]any)
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys) // the first bad argument is the same one every time
	for _, k := range keys {
		ps, ok := props[k].(map[string]any)
		if !ok {
			return fmt.Errorf("unknown argument %q", truncate(k, 64))
		}
		if err := check(k, ps, args[k]); err != nil {
			return err
		}
	}
	req, _ := schema["required"].([]string)
	for _, k := range req {
		if _, ok := args[k]; !ok {
			return fmt.Errorf("missing required argument %q", k)
		}
	}
	return nil
}

func check(name string, ps map[string]any, v any) error {
	switch ps["type"] {
	case "string":
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("%s must be a string", name)
		}
		if n, ok := ps["maxLength"].(int); ok && len(s) > n {
			return fmt.Errorf("%s is longer than %d characters", name, n)
		}
		if vals, ok := ps["enum"].([]string); ok && !slices.Contains(vals, s) {
			return fmt.Errorf("%s must be one of %v", name, vals)
		}
		if re, ok := ps["pattern"].(string); ok && !regexp.MustCompile(re).MatchString(s) {
			return fmt.Errorf("%s is not a valid identifier", name)
		}
	case "integer":
		n, ok := v.(json.Number)
		i, err := n.Int64()
		if !ok || err != nil {
			return fmt.Errorf("%s must be an integer (a JSON number, not a string)", name)
		}
		if lo, hi := ps["minimum"].(int), ps["maximum"].(int); i < int64(lo) || i > int64(hi) {
			return fmt.Errorf("%s must be between %d and %d", name, lo, hi)
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("%s must be true or false", name)
		}
	case "array":
		a, ok := v.([]any)
		if !ok {
			return fmt.Errorf("%s must be an array", name)
		}
		if n, ok := ps["maxItems"].(int); ok && len(a) > n {
			return fmt.Errorf("%s has more than %d items", name, n)
		}
		item, _ := ps["items"].(map[string]any)
		for _, x := range a {
			if err := check(name+" item", item, x); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("%s: unsupported schema", name)
	}
	return nil
}
