package agent

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"lansu/db"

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
	task, err := d.CreateTask("fingerprint provenance", "local fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetTaskID(task.ID)
	defer d.Exec(`DELETE FROM assets WHERE root_domain='fp-writeback.com' OR domain='fp-writeback.com'`)
	status := 200
	id, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: "https://fp-writeback.com", TaskID: task.ID, Technologies: []string{"existing"},
		StatusCode: &status, PageTitle: "Current response", FaviconMMH3: "fresh",
	})
	if err != nil {
		t.Fatal(err)
	}
	const note = "Approved fixture service"
	if err := d.Assets().SetTaskAssetSource(task.ID, id, "manual", note, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Assets().CreateTaskInterceptRule(task.ID, "allow", "exact_domain", "fp-writeback.com", "", true); err != nil {
		t.Fatal(err)
	}
	before, err := d.Assets().GetByIDs([]int64{id})
	if err != nil || len(before) != 1 {
		t.Fatalf("load service before fingerprint: %v (%v)", before, err)
	}

	out := callFingerprint(t, ts, map[string]any{
		"assets": []map[string]any{{
			"url":          "https://fp-writeback.com",
			"headers":      map[string]string{"Server": "nginx"},
			"status_code":  503,
			"title":        "Old response",
			"favicon_mmh3": "old",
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
	after, err := d.Assets().GetByIDs([]int64{id})
	if err != nil || len(after) != 1 {
		t.Fatalf("load service after fingerprint: %v (%v)", after, err)
	}
	got := after[0]
	if !slices.Equal(got.Technologies, []string{"existing", "nginx"}) || got.StatusCode == nil || *got.StatusCode != 200 ||
		got.PageTitle != "Current response" || got.FaviconMMH3 != "fresh" || got.LastSeen != before[0].LastSeen {
		t.Fatalf("expected only tags to change: before=%+v after=%+v", before[0], got)
	}
	var source, summary string
	if err := d.QueryRow(`SELECT source, source_summary FROM task_asset_links WHERE task_id=$1 AND asset_id=$2`, task.ID, id).Scan(&source, &summary); err != nil {
		t.Fatal(err)
	}
	if source != "manual" || summary != note {
		t.Fatalf("fingerprint changed provenance: %q %q", source, summary)
	}
}

func TestFingerprintAssetsDoesNotCreateIPServicesOrScope(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("fingerprint unassociated IPs", "local fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetTaskID(task.ID)
	for _, rawURL := range []string{"https://192.0.2.82:8443", "https://[2001:db8::82]:8443"} {
		out := callFingerprint(t, ts, map[string]any{"url": rawURL, "headers": map[string]string{"Server": "nginx"}})
		assets, _ := out["assets"].([]any)
		if len(assets) != 1 {
			t.Fatalf("want one fingerprint result: %v", out)
		}
		if got := assets[0].(map[string]any); got["note"] != "未写回：HTTP 服务未关联到本任务" {
			t.Fatalf("unexpected write status: %v", got)
		}
	}
	if assets, err := d.Assets().QueryByTask(task.ID, "", 0, 0); err != nil || len(assets) != 0 {
		t.Fatalf("fingerprinting unassociated URLs created assets: %v (%v)", assets, err)
	}
	if scope, err := d.Assets().ListTaskScope(task.ID); err != nil || len(scope) != 0 {
		t.Fatalf("fingerprinting unassociated URLs created scope: %v (%v)", scope, err)
	}
}

func TestFingerprintAssetsRespectsStoredServiceIPBlock(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("fingerprint blocked service", "local fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	const host = "fp-blocked-service.example.test"
	const ip = "198.51.100.77"
	const rawURL = "https://" + host
	defer d.Exec(`DELETE FROM assets WHERE domain=$1 OR ip=$2`, host, ip)
	id, err := d.Assets().UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL: rawURL, IP: ip, TaskID: task.ID, Technologies: []string{"existing"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []struct{ action, kind, pattern string }{
		{"allow", "exact_domain", host},
		{"block", "cidr", "198.51.100.0/24"},
	} {
		if _, err := d.Assets().CreateTaskInterceptRule(task.ID, rule.action, rule.kind, rule.pattern, "", true); err != nil {
			t.Fatal(err)
		}
	}
	ts := NewToolSet(nil, "")
	ts.SetAssetStore(d.Assets(), d.Companies())
	ts.SetTaskID(task.ID)
	out := callFingerprint(t, ts, map[string]any{"url": rawURL, "headers": map[string]string{"Server": "nginx"}})
	rows, _ := out["assets"].([]any)
	if len(rows) != 1 {
		t.Fatalf("want one passive fingerprint result: %v", out)
	}
	note, _ := rows[0].(map[string]any)["note"].(string)
	if !strings.Contains(note, "198.51.100.0/24") {
		t.Fatalf("expected stored IP block to deny write-back: %v", out)
	}
	assets, err := d.Assets().GetByIDs([]int64{id})
	if err != nil || len(assets) != 1 || !slices.Equal(assets[0].Technologies, []string{"existing"}) {
		t.Fatalf("blocked asset was not preserved: %v (%v)", assets, err)
	}
}
