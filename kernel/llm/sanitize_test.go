package llm

import (
	"encoding/json"
	"strings"
	"testing"
)

// 工具 schema 规范化:oneOf/anyOf/allOf 必须在所有嵌套层级被移除,
// 其余关键字(properties/required/enum/items)原样保留。
func TestSanitizeToolSchemaStripsCombinators(t *testing.T) {
	// 真实抓取导致 grok 中转站 400 的 workspace_run_command schema 结构。
	schema := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"oneOf": []map[string]any{
			{"required": []string{"argv"}},
			{"required": []string{"command"}},
		},
		"properties": map[string]any{
			"argv":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"shell":  map[string]any{"type": "string", "enum": []string{"auto", "cmd"}},
			"env":    map[string]any{"type": "object", "additionalProperties": map[string]any{"oneOf": []map[string]any{{"type": "string"}}}},
			"nested": map[string]any{"anyOf": []map[string]any{{"type": "null"}}, "allOf": []map[string]any{{"type": "string"}}},
		},
		"required": []string{"argv"},
	}
	out := sanitizeToolSchema(schema)
	raw, _ := json.Marshal(out)
	text := string(raw)
	for _, bad := range []string{"oneOf", "anyOf", "allOf"} {
		if strings.Contains(text, `"`+bad+`"`) {
			t.Fatalf("%s still present: %s", bad, text)
		}
	}
	props := out["properties"].(map[string]any)
	if _, ok := props["argv"]; !ok {
		t.Fatal("properties dropped")
	}
	if out["type"] != "object" || out["required"] == nil {
		t.Fatal("basic keys altered")
	}
	shell := props["shell"].(map[string]any)
	if shell["enum"] == nil {
		t.Fatal("enum dropped")
	}
}
