package technique

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"testing/fstest"
)

func TestBuiltinCatalogue(t *testing.T) {
	c := Builtin()
	if len(c.All) < 25 {
		t.Fatalf("catalogue has %d techniques", len(c.All))
	}
	if c.Get("hf.ai.initial_access.006") == nil || c.Find("read objects from s3") == nil {
		t.Fatal("lookup by id or name failed")
	}
}

func TestParseRefusesBadTechniques(t *testing.T) {
	good, err := os.ReadFile("../../techniques/hf.aws.collection.001.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string][2]string{
		"unknown field":   {"safety:", "colour: red\nsafety:"},
		"bad safety":      {"safety: production_safe", "safety: yolo"},
		"tactic mismatch": {"tactic: collection", "tactic: execution"},
		"no actions":      {"actions:", "x_actions:"},
		"bad sigma":       {"  logsource:", "  nologsource:"},
	} {
		if _, err := Parse([]byte(strings.Replace(string(good), edit[0], edit[1], 1))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	fsys := fstest.MapFS{"techniques/wrong-name.yaml": {Data: good}}
	if _, err := LoadFS(fsys, "techniques"); err == nil {
		t.Error("file not named after its id accepted")
	}
}

// TestSchemaCoversStruct keeps schemas/technique.schema.json in step with the struct.
func TestSchemaCoversStruct(t *testing.T) {
	b, err := os.ReadFile("../../schemas/technique.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Properties map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	ty := reflect.TypeOf(Technique{})
	for i := range ty.NumField() {
		tag := strings.Split(ty.Field(i).Tag.Get("yaml"), ",")[0]
		if _, ok := s.Properties[tag]; !ok {
			t.Errorf("schema lacks %q", tag)
		}
	}
}
