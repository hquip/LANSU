package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestExtractJSAPISummaryFromDir(t *testing.T) {
	dir := t.TempDir()
	sampleJS := `
const API_BASE = "https://api.example-target.test/v2";
const WS_URL = "wss://stream.example-target.test/live";
function signRequest(payload, nonce) {
  return axios.post("/api/v2/admin/orders/export?tenant_id=1&format=csv", payload, {
    headers: { "X-Api-Key": key, "X-Signature": sig, "Authorization": "Bearer " + tok }
  });
}
fetch("/graphql?op=getUser");
const logo = "/api/logo.png";
const docs = "https://reactjs.org/docs/error-decoder.html";
`
	if err := os.WriteFile(filepath.Join(dir, "app.bundle.js"), []byte(sampleJS), 0o644); err != nil {
		t.Fatal(err)
	}

	rep, err := ExtractJSAPISummaryFromDir(dir, "app.bundle.js", 40)
	if err != nil {
		t.Fatalf("ExtractJSAPISummaryFromDir failed: %v", err)
	}
	if rep.FilesScanned != 1 || rep.BytesScanned == 0 {
		t.Fatalf("unexpected scan stats: %+v", rep)
	}
	if !slices.Contains(rep.APIRoutes, "/api/v2/admin/orders/export") {
		t.Fatalf("missing expected route in %+v", rep.APIRoutes)
	}
	if slices.Contains(rep.APIRoutes, "/api/logo.png") {
		t.Fatalf("static asset suffix should be filtered out: %+v", rep.APIRoutes)
	}
	if !slices.Contains(rep.MethodCalls, "POST /api/v2/admin/orders/export?tenant_id=1&format=csv") {
		t.Fatalf("missing expected method call in %+v", rep.MethodCalls)
	}
	if !slices.Contains(rep.AuthHeaders, "X-Signature") || !slices.Contains(rep.AuthHeaders, "X-Api-Key") {
		t.Fatalf("missing expected auth headers in %+v", rep.AuthHeaders)
	}
	if !slices.Contains(rep.WebSockets, "wss://stream.example-target.test/live") {
		t.Fatalf("missing expected websocket in %+v", rep.WebSockets)
	}
	if !slices.Contains(rep.QueryParams, "tenant_id") {
		t.Fatalf("missing expected query param in %+v", rep.QueryParams)
	}
	if !slices.Contains(rep.AuthSymbols, "signRequest") {
		t.Fatalf("missing expected auth symbol in %+v", rep.AuthSymbols)
	}
	for _, u := range rep.BackendURLs {
		if strings.Contains(u, "reactjs.org") {
			t.Fatalf("noisy doc URL leaked into BackendURLs: %q", u)
		}
	}

	// Path traversal must be rejected.
	if _, err := ExtractJSAPISummaryFromDir(dir, "../outside.js", 40); err == nil {
		t.Fatal("expected path traversal error")
	}
}

func TestCheckLeanIntentScopeFanout(t *testing.T) {
	// Over-packed asset_ids (>6) must be blocked in Lean Mode.
	if err := checkLeanIntentScopeFanout("检查多个主机", []int64{1, 2, 3, 4, 5, 6, 7}); err == nil {
		t.Fatal("expected >6 asset_ids to be blocked")
	}
	// Massive CT subdomain batch summary (>=15 hosts) must be blocked in Lean Mode.
	if err := checkLeanIntentScopeFanout("【CT 未测存活面·playtech.com 71 台 CT 主机应用层画像】", []int64{101, 102}); err == nil {
		t.Fatal("expected 71-host batch intent to be blocked")
	}
	// Focused 1-3 host deep intent must pass.
	if err := checkLeanIntentScopeFanout("聚焦 admin.example.com（2 台主机）后端管理接口权限与状态机核验", []int64{101, 102}); err != nil {
		t.Fatalf("expected focused 2-host intent to pass, got %v", err)
	}
}
