package server

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSlimReviewSnapshotDropsReportAndCapsEvidence(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"finding":     map[string]any{"id": 7, "vulnclass": "sqli", "name": "登录 SQL 注入", "summary": "id 参数布尔盲注", "report": strings.Repeat("R", 50000), "evidence": strings.Repeat("E", 20000)},
		"assets":      []any{map[string]any{"id": 1, "value": "https://a.example"}},
		"constraints": map[string]any{"scope": "a.example"},
	})
	out := slimReviewSnapshot(raw)
	if len(out) >= len(raw)/10 {
		t.Fatalf("snapshot not slimmed: %d -> %d", len(raw), len(out))
	}
	var snap struct {
		Finding     map[string]any   `json:"finding"`
		Assets      []map[string]any `json:"assets"`
		Constraints map[string]any   `json:"constraints"`
	}
	if err := json.Unmarshal(out, &snap); err != nil {
		t.Fatal(err)
	}
	if _, ok := snap.Finding["report"]; ok {
		t.Fatal("report must be dropped")
	}
	if snap.Finding["name"] != "登录 SQL 注入" || snap.Finding["summary"] != "id 参数布尔盲注" || snap.Finding["vulnclass"] != "sqli" {
		t.Fatalf("precise description lost: %v", snap.Finding)
	}
	if ev, _ := snap.Finding["evidence"].(string); !strings.Contains(ev, "read_finding_validation_evidence") {
		t.Fatal("evidence must be capped with pointer to authoritative read")
	}
	if len(snap.Assets) != 1 || snap.Constraints["scope"] != "a.example" {
		t.Fatal("assets/constraints must be preserved")
	}
	if string(slimReviewSnapshot(json.RawMessage("not json"))) != "not json" {
		t.Fatal("invalid snapshot must pass through")
	}
}
