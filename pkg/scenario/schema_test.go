package scenario

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// TestSchemaCoversStruct keeps schemas/scenario.schema.json in step with the Go struct: every yaml field must appear.
func TestSchemaCoversStruct(t *testing.T) {
	b, err := os.ReadFile("../../schemas/scenario.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var root map[string]any
	if err := json.Unmarshal(b, &root); err != nil {
		t.Fatal(err)
	}
	resolve := func(n map[string]any) map[string]any {
		for n != nil {
			ref, ok := n["$ref"].(string)
			if !ok {
				return n
			}
			n = root
			for _, p := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
				n, _ = n[p].(map[string]any)
			}
		}
		return n
	}
	seen := map[reflect.Type]bool{}
	var walk func(t reflect.Type, n map[string]any, at string)
	walk = func(typ reflect.Type, n map[string]any, at string) {
		n = resolve(n)
		if n == nil {
			t.Errorf("%s: no schema", at)
			return
		}
		switch typ.Kind() {
		case reflect.Pointer:
			walk(typ.Elem(), n, at)
		case reflect.Slice:
			if typ.Elem().Kind() == reflect.Struct || typ.Elem().Kind() == reflect.Pointer {
				items, _ := n["items"].(map[string]any)
				walk(typ.Elem(), items, at+"[]")
			}
		case reflect.Map:
			if typ.Elem().Kind() == reflect.Struct {
				ap, _ := n["additionalProperties"].(map[string]any)
				walk(typ.Elem(), ap, at+".*")
			}
		case reflect.Struct:
			if typ == reflect.TypeFor[Duration]() || seen[typ] {
				return
			}
			seen[typ] = true
			defer delete(seen, typ)
			props, _ := n["properties"].(map[string]any)
			for i := range typ.NumField() {
				f := typ.Field(i)
				name, _, _ := strings.Cut(f.Tag.Get("yaml"), ",")
				if name == "-" || !f.IsExported() {
					continue
				}
				if name == "" {
					name = strings.ToLower(f.Name)
				}
				p, ok := props[name].(map[string]any)
				if !ok {
					t.Errorf("%s.%s: field missing from schemas/scenario.schema.json", at, name)
					continue
				}
				walk(f.Type, p, at+"."+name)
			}
		}
	}
	walk(reflect.TypeFor[Scenario](), root, "scenario")
}
