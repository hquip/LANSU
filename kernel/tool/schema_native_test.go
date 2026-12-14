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

func TestCoerceStringifiedContainerArguments(t *testing.T) {
	schema := map[string]any{
		"type":     "object",
		"required": []string{"finding_id", "validation"},
		"properties": map[string]any{
			"finding_id": map[string]any{"type": "integer"},
			"validation": map[string]any{
				"type":     "object",
				"required": []string{"version", "mode", "evidence"},
				"properties": map[string]any{
					"version": map[string]any{"type": "integer"},
					"mode":    map[string]any{"type": "string", "enum": []string{"live", "static"}},
					"evidence": map[string]any{"type": "array", "minItems": 1, "items": map[string]any{
						"type": "object", "required": []string{"id"}, "properties": map[string]any{"id": map[string]any{"type": "string"}},
					}},
				},
			},
		},
	}
	in := `{"finding_id":7,"validation":"{\"version\":\"3\",\"mode\":\"static\",\"evidence\":\"[{\\\"id\\\":12}]\"}"}`
	if err := ValidateInput(schema, json.RawMessage(in)); err == nil {
		t.Fatal("stringified validation should fail raw validation")
	}
	coerced, changed := CoerceScalarArguments(schema, json.RawMessage(in))
	if !changed {
		t.Fatal("expected stringified object to be decoded")
	}
	if err := ValidateInput(schema, coerced); err != nil {
		t.Fatalf("decoded payload failed validation: %v (%s)", err, coerced)
	}
	var got struct {
		Validation struct {
			Version  int
			Mode     string
			Evidence []struct{ ID string }
		}
	}
	if err := json.Unmarshal(coerced, &got); err != nil || got.Validation.Version != 3 || got.Validation.Mode != "static" || len(got.Validation.Evidence) != 1 || got.Validation.Evidence[0].ID != "12" {
		t.Fatalf("unexpected decoded payload: %s (%v)", coerced, err)
	}

	for _, bad := range []string{
		`{"finding_id":7,"validation":"not json"}`,
		`{"finding_id":7,"validation":"[1,2]"}`,
		`{"finding_id":7,"validation":"{\"version\":1} {}"}`,
		`{"finding_id":7,"validation":"{\"version\":1,\"mode\":\"bogus\",\"evidence\":[{\"id\":\"1\"}]}"}`,
	} {
		out, _ := CoerceScalarArguments(schema, json.RawMessage(bad))
		if err := ValidateInput(schema, out); err == nil {
			t.Fatalf("accepted invalid stringified validation %s -> %s", bad, out)
		}
	}
}
