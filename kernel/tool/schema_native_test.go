package tool

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNativeSchemaValidatesCompleteDocumentAndComposition(t *testing.T) {
	schema := map[string]any{"type": "object", "required": []string{"count", "tag"}, "additionalProperties": false, "properties": map[string]any{"count": map[string]any{"type": "integer", "minimum": 1}, "tag": map[string]any{"anyOf": []map[string]any{{"const": "safe"}, {"type": "string", "pattern": "^ok-"}}}}}
	for _, input := range []string{`{"count":2,"tag":"safe"}`, `{"count":2,"tag":"ok-local"}`} {
		if err := ValidateInput(schema, json.RawMessage(input)); err != nil {
			t.Fatal(err)
		}
	}
	for _, input := range []string{`{"count":0,"tag":"safe"}`, `{"count":1.5,"tag":"safe"}`, `{"count":2,"tag":"bad"}`, `{"tag":"safe"}`, `{"count":2,"tag":"safe","extra":true}`, `{"count":2,"tag":"safe"} {}`} {
		if err := ValidateInput(schema, json.RawMessage(input)); err == nil {
			t.Fatalf("accepted %s", input)
		}
	}
}
func TestNativeSchemaBoundsNestedComposition(t *testing.T) {
	schema := map[string]any{"type": "string"}
	for i := 0; i < 110; i++ {
		schema = map[string]any{"allOf": []any{schema}}
	}
	if err := ValidateInput(schema, json.RawMessage(`"value"`)); err == nil {
		t.Fatal("unbounded composition accepted")
	}
	deep := strings.Repeat("[", 120) + "0" + strings.Repeat("]", 120)
	if err := ValidateInput(map[string]any{"type": "object"}, json.RawMessage(deep)); err == nil {
		t.Fatal("invalid nested value accepted")
	}
}

func TestCoerceScalarArgumentsLossless(t *testing.T) {
	schema := map[string]any{
		"type":                 "object",
		"required":             []string{"limit", "id", "live"},
		"additionalProperties": false,
		"properties": map[string]any{
			"limit": map[string]any{"type": "integer", "minimum": 1},
			"id":    map[string]any{"type": "string"},
			"live":  map[string]any{"type": "boolean"},
		},
	}
	coerced, changed := CoerceScalarArguments(schema, json.RawMessage(`{"limit":"20","id":105,"live":"true"}`))
	if !changed {
		t.Fatal("expected scalar coercion to report changed=true")
	}
	if err := ValidateInput(schema, coerced); err != nil {
		t.Fatalf("coerced payload failed validation: %v (%s)", err, string(coerced))
	}

	// Non-numeric string must NOT coerce to integer.
	bad, badChanged := CoerceScalarArguments(schema, json.RawMessage(`{"limit":"twenty","id":105,"live":"true"}`))
	if !badChanged {
		t.Fatal("expected partial coercion on id/live")
	}
	if err := ValidateInput(schema, bad); err == nil {
		t.Fatalf("expected invalid integer string to still fail validation: %s", string(bad))
	}
}
