package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSyncAssetXStatusDatasourceAndIngest(t *testing.T) {
	s, _, _ := managedTaskFixture(t)
	s.jwtKey = []byte("test-assetx-sync-jwt-secret-32bytes")

	mockAX := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer xai_test_token_123" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/ai/v1/me":
			_, _ = w.Write([]byte(`{"api_version":"v1","read_only":true,"user":{"id":2,"username":"Badmin","role":"admin"},"token":{"id":5,"name":"s","scopes":["assets:read","metadata:read"]}}`))
		case "/api/ai/v1/vendors":
			_, _ = w.Write([]byte(`{"items":[{"id":111,"name":"TestCorp","note":"demo","assets":2,"scopes":1}],"total":1,"page":1,"size":50,"has_more":false}`))
		case "/api/ai/v1/scopes":
			_, _ = w.Write([]byte(`{"items":[{"id":88,"domain":"example-ax.test","vendor_id":111,"vendor_name":"TestCorp","assets":2}],"total":1,"page":1,"size":50,"has_more":false}`))
		case "/api/ai/v1/tasks":
			_, _ = w.Write([]byte(`{"items":[{"id":7,"name":"Daily Scan","source":"fofa","status":"done","progress":100,"found":2}],"total":1,"page":1,"size":50,"has_more":false}`))
		case "/api/ai/v1/assets":
			_, _ = w.Write([]byte(`{"items":[
				{"id":1,"type":"web","host":"app.example-ax.test","domain":"example-ax.test","ip":"203.0.113.10","port":443,"protocol":"https","url":"https://app.example-ax.test","title":"Admin Console","status_code":200,"server":"nginx","frameworks":["Vue","Spring"],"vendor_name":"TestCorp","scope_domain":"example-ax.test"},
				{"id":2,"type":"app","host":"com.example.ax","title":"Example MiniApp","source":"srcinfo","icp":"京ICP备000001号","vendor_name":"TestCorp"}
			],"total":2,"page":1,"size":200,"has_more":false}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockAX.Close()

	// 1. Save datasource config via API.
	saveRec := authedEvolutionRequest(t, s, "POST", "/api/sync/assetx/datasource", `{"url":"`+mockAX.URL+`","token":"xai_test_token_123"}`)
	if saveRec.Code != http.StatusOK {
		t.Fatalf("save assetx datasource failed: %d %s", saveRec.Code, saveRec.Body.String())
	}

	// 2. Status probes /api/ai/v1/me and reports reachable=true.
	stRec := authedEvolutionRequest(t, s, "GET", "/api/sync/assetx/status", "")
	if stRec.Code != http.StatusOK || !strings.Contains(stRec.Body.String(), `"reachable":true`) || !strings.Contains(stRec.Body.String(), `"Badmin"`) {
		t.Fatalf("unexpected assetx status: %d %s", stRec.Code, stRec.Body.String())
	}

	// 3. List vendors / scopes / tasks.
	for _, ep := range []string{"/api/sync/assetx/vendors", "/api/sync/assetx/scopes", "/api/sync/assetx/tasks"} {
		rec := authedEvolutionRequest(t, s, "GET", ep, "")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"items"`) {
			t.Fatalf("GET %s failed: %d %s", ep, rec.Code, rec.Body.String())
		}
	}

	// 4. Sync vendor assets into LANSU asset & company stores.
	syncRec := authedEvolutionRequest(t, s, "POST", "/api/sync/assetx/sync", `{"dimension":"vendor","targets":["111"],"target_names":{"111":"TestCorp"},"asset_types":["web","app"],"create_company":true}`)
	if syncRec.Code != http.StatusOK {
		t.Fatalf("POST /api/sync/assetx/sync failed: %d %s", syncRec.Code, syncRec.Body.String())
	}
	var syncOut struct {
		Synced    map[string]int `json:"synced"`
		Companies []string       `json:"companies"`
		Errors    []string       `json:"errors"`
	}
	if err := json.Unmarshal(syncRec.Body.Bytes(), &syncOut); err != nil {
		t.Fatal(err)
	}
	if syncOut.Synced["service"] < 1 || syncOut.Synced["app"] < 1 || len(syncOut.Companies) != 1 || len(syncOut.Errors) != 0 {
		t.Fatalf("unexpected sync output: %+v", syncOut)
	}
}
