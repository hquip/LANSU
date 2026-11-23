package agent

import (
	"context"
	"encoding/json"
	"testing"

	nativeTool "xbai/tool"
)

func callFingerprint(t *testing.T, ts *ToolSet, payload any) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(payload)
	tool := ts.fingerprintAssets()
	res, err := nativeTool.CallResult(context.Background(), tool, raw, nil)
	if err != nil {
		t.Fatalf("fingerprintAssets Call error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("unmarshal result: %v", err)
	}
	return out
}

func containsStr(ss []any, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}

// Deterministic engine path: no DB, no url -> tags + templates from signals only.
func TestFingerprintAssetsEngine(t *testing.T) {
	ts := NewToolSet(nil, "")
	out := callFingerprint(t, ts, map[string]any{
		"assets": []map[string]any{{
			"headers": map[string]string{"Server": "nginx", "X-Application-Context": "app"},
			"cookies": []string{"JSESSIONID=abc"},
		}},
	})
	tags, _ := out["memory_tags"].([]any)
	for _, want := range []string{"java", "nginx", "spring"} {
		if !containsStr(tags, want) {
			t.Fatalf("memory_tags %v missing %q", tags, want)
		}
	}
	if tpls, _ := out["suggested_templates"].([]any); len(tpls) == 0 {
		t.Fatalf("expected suggested_templates for nginx/spring fingerprints, got none")
	}
}

// Accept a single inline signal object (not wrapped in assets[]).
func TestFingerprintAssetsSingleObject(t *testing.T) {
	ts := NewToolSet(nil, "")
	out := callFingerprint(t, ts, map[string]any{"headers": map[string]string{"Server": "nginx"}})
	if tags, _ := out["memory_tags"].([]any); !containsStr(tags, "nginx") {
		t.Fatalf("expected nginx tag from single object, got %v", out["memory_tags"])
	}
}

func TestFingerprintAssetsEmpty(t *testing.T) {
	ts := NewToolSet(nil, "")
	raw, _ := json.Marshal(map[string]any{"assets": []map[string]any{}})
	res, err := nativeTool.CallResult(context.Background(), ts.fingerprintAssets(), raw, nil)
	if err != nil {
		t.Fatalf("Call error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected error result for empty assets, got %q", res.Flatten())
	}
}

// Write-back path: tags merged onto the task's HTTP service asset technologies.
func TestFingerprintAssetsWriteBack(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetTaskID(1)
	defer d.Exec(`DELETE FROM assets WHERE root_domain='fp-writeback.com' OR domain='fp-writeback.com'`)

	out := callFingerprint(t, ts, map[string]any{
		"assets": []map[string]any{{
			"url":     "https://fp-writeback.com",
			"headers": map[string]string{"Server": "nginx"},
		}},
	})
	assets, _ := out["assets"].([]any)
	if len(assets) != 1 {
		t.Fatalf("want 1 asset in result, got %v", out["assets"])
	}
	a0, _ := assets[0].(map[string]any)
	if note, ok := a0["note"]; ok {
		t.Fatalf("write-back reported note (expected success): %v", note)
	}
	if techs, _ := a0["techs"].([]any); !containsStr(techs, "nginx") {
		t.Fatalf("expected nginx tech on written-back asset, got %v", a0["techs"])
	}
}
