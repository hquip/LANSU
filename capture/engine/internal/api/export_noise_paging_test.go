package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lansu/captureengine/internal/model"
	"lansu/captureengine/internal/proxy"
	"lansu/captureengine/internal/store"
)

func TestHideNoiseExportSaveAndShowAllPagination(t *testing.T) {
	t.Setenv("CAPX_AUTH", "0")
	exportDir := t.TempDir()
	t.Setenv("CAPX_EXPORT_DIR", exportDir)

	st := store.New(1000)
	if err := st.EnableHTTPDisk(filepath.Join(t.TempDir(), "http.sqlite")); err != nil {
		t.Fatalf("EnableHTTPDisk: %v", err)
	}
	defer st.CloseHTTPDisk()

	now := time.Now().UTC()
	// Add 250 target requests + 4 browser noise requests.
	for i := 1; i <= 250; i++ {
		st.AddHTTPTx(&model.HTTPTx{
			TS:     now.Add(time.Duration(i) * time.Millisecond),
			Scheme: "https",
			Method: "GET",
			Host:   "api.target.test",
			Path:   fmt.Sprintf("/v1/item/%d", i),
			URL:    fmt.Sprintf("https://api.target.test/v1/item/%d", i),
			Status: 200,
			ReqRaw: fmt.Sprintf("GET /v1/item/%d HTTP/1.1\r\nHost: api.target.test\r\n\r\n", i),
		})
	}
	for _, nh := range []string{
		"edge.microsoft.com",
		"optimizationguide-pa.googleapis.com",
		"safebrowsingohttpgateway.googleapis.com",
		"www.bing.com",
	} {
		st.AddHTTPTx(&model.HTTPTx{
			TS:     now.Add(time.Second),
			Scheme: "https",
			Method: "POST",
			Host:   nh,
			Path:   "/telemetry",
			URL:    "https://" + nh + "/telemetry",
			Status: 200,
			ReqRaw: "POST /telemetry HTTP/1.1\r\nHost: " + nh + "\r\n\r\n",
		})
	}

	srv := New(st, nil, nil, nil, nil, nil, nil, nil, nil)
	h := srv.Handler()

	// 1. Show all with hide_noise=1 must return all 250 target rows and 0 noise rows.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/http?limit=0&all=1&hide_noise=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("listHTTP status=%d body=%s", rec.Code, rec.Body.String())
	}
	var rows []httpTxSummary
	if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
		t.Fatalf("unmarshal rows: %v", err)
	}
	if len(rows) != 250 {
		t.Fatalf("expected all 250 target rows, got %d (X-Total-Count=%s)", len(rows), rec.Header().Get("X-Total-Count"))
	}
	for _, r := range rows {
		if r.Host != "api.target.test" {
			t.Fatalf("noise host leaked through hide_noise=1: %s", r.Host)
		}
	}

	// 2. Host tree with hide_noise=1 must only list api.target.test.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/http/hosts?hide_noise=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("listHTTPHosts status=%d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "edge.microsoft.com") || strings.Contains(rec.Body.String(), "googleapis.com") {
		t.Fatalf("noise hosts leaked in /api/http/hosts: %s", rec.Body.String())
	}

	// 3. Export HAR to disk with hide_noise=1 must save all 250 rows to CAPX_EXPORT_DIR and return exact path.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/export/save",
		bytes.NewBufferString(`{"kind":"har","query":"?hide_noise=1"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("exportSave har status=%d body=%s", rec.Code, rec.Body.String())
	}
	var saved struct {
		OK    bool   `json:"ok"`
		Path  string `json:"path"`
		Bytes int    `json:"bytes"`
		Count int    `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &saved); err != nil {
		t.Fatalf("unmarshal exportSave: %v", err)
	}
	if !saved.OK || saved.Count != 250 || saved.Bytes <= 0 || !strings.HasPrefix(saved.Path, exportDir) {
		t.Fatalf("unexpected exportSave response: %+v", saved)
	}
	harBytes, err := os.ReadFile(saved.Path)
	if err != nil {
		t.Fatalf("read exported har %s: %v", saved.Path, err)
	}
	if strings.Contains(string(harBytes), "edge.microsoft.com") || !strings.Contains(string(harBytes), "api.target.test") {
		t.Fatalf("exported har contents wrong")
	}

	// 4. Reveal rejects arbitrary paths outside export dir.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/export/reveal",
		bytes.NewBufferString(`{"path":"C:\\Windows\\System32\\cmd.exe"}`)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for reveal outside export dir, got %d", rec.Code)
	}

	// 5. Delete excluded with include_noise=1 removes the 4 noise rows cleanly.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "http://127.0.0.1/api/history/excluded?include_noise=1", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("deleteExcludedHistory status=%d body=%s", rec.Code, rec.Body.String())
	}
	var delResp struct {
		Deleted int64 `json:"deleted"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &delResp)
	if delResp.Deleted != 4 {
		t.Fatalf("expected 4 noise rows deleted, got %d", delResp.Deleted)
	}
}

func TestLiveScopeRegexBodyDeleteSafetyAndAllExportKinds(t *testing.T) {
	t.Setenv("CAPX_AUTH", "0")
	exportDir := t.TempDir()
	t.Setenv("CAPX_EXPORT_DIR", exportDir)

	st := store.New(200)
	if err := st.EnableHTTPDisk(filepath.Join(t.TempDir(), "http.sqlite")); err != nil {
		t.Fatalf("EnableHTTPDisk: %v", err)
	}
	defer st.CloseHTTPDisk()

	// Historical packets captured BEFORE scope was configured (OutOfScope=false on both!).
	st.AddHTTPTx(&model.HTTPTx{
		TS:      time.Now().UTC(),
		Scheme:  "https",
		Method:  "POST",
		Host:    "API.Target.TEST",
		Path:    "/v1/login",
		URL:     "https://API.Target.TEST/v1/login",
		Status:  200,
		ReqRaw:  "POST /v1/login HTTP/1.1\r\nHost: API.Target.TEST\r\n\r\n{\"secret_token\":\"TK-998877\"}",
		RespRaw: "HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}",
	})
	st.AddHTTPTx(&model.HTTPTx{
		TS:      time.Now().UTC(),
		Scheme:  "https",
		Method:  "GET",
		Host:    "other.unrelated.test",
		Path:    "/ping",
		URL:     "https://other.unrelated.test/ping",
		Status:  200,
		ReqRaw:  "GET /ping HTTP/1.1\r\nHost: other.unrelated.test\r\n\r\n",
		RespRaw: "HTTP/1.1 200 OK\r\n\r\npong",
	})

	px, err := proxy.New(st)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	// Set Scope AFTER packets were already stored, using lowercase host.
	px.Scope().SetRules([]proxy.ScopeRule{{Enabled: true, Host: "target.test", Subtree: true}}, nil)
	if !px.Scope().InScope("https", "API.Target.TEST", "/v1/login") {
		t.Fatalf("case-insensitive ScopeRule.match failed")
	}

	srv := New(st, nil, nil, px, nil, nil, nil, nil, nil)
	h := srv.Handler()

	// 1. scope=in must evaluate live Scope rules even on pre-existing historical rows!
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/http?scope=in", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("scope=in status=%d body=%s", rec.Code, rec.Body.String())
	}
	var inRows []httpTxSummary
	_ = json.Unmarshal(rec.Body.Bytes(), &inRows)
	if len(inRows) != 1 || !strings.EqualFold(inRows[0].Host, "API.Target.TEST") {
		t.Fatalf("expected only API.Target.TEST under live scope=in, got %+v", inRows)
	}

	// 2. regex=1 must match inside req_raw / resp_raw body!
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/http?regex=1&q=TK-9988%5Cd%2B", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("regex body search status=%d body=%s", rec.Code, rec.Body.String())
	}
	var rxRows []httpTxSummary
	_ = json.Unmarshal(rec.Body.Bytes(), &rxRows)
	if len(rxRows) != 1 || rxRows[0].Path != "/v1/login" {
		t.Fatalf("regex body search missed req_raw body match: %+v", rxRows)
	}

	// 3. DELETE /api/history/filtered with ONLY hide_excluded=1&hide_noise=1 must be rejected (400)!
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "http://127.0.0.1/api/history/filtered?hide_excluded=1&hide_noise=1", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 preventing accidental wipe on hide_noise-only filtered delete, got %d (%s)", rec.Code, rec.Body.String())
	}

	// 4. Export snapshot, project, keylog, csv all save to exportDir cleanly.
	for _, payload := range []string{
		`{"kind":"snapshot"}`,
		`{"kind":"project"}`,
		`{"kind":"keylog"}`,
		`{"kind":"csv","content":"a,b\n1,2\n"}`,
	} {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/export/save", bytes.NewBufferString(payload)))
		if rec.Code != http.StatusOK {
			t.Fatalf("exportSave %s failed: %d %s", payload, rec.Code, rec.Body.String())
		}
		var resp struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if _, err := os.Stat(resp.Path); err != nil {
			t.Fatalf("exported file missing for %s (%s): %v", payload, resp.Path, err)
		}
	}

	// 5. HAR import strips stale Content-Encoding/Content-Length and recomputes length;
	// DeleteHTTPByHost with bare hostname deletes both bare and host:port entries.
	harJSON := `{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://import.test:8443/a","httpVersion":"HTTP/1.1","headers":[]},"response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[{"name":"Content-Encoding","value":"gzip"},{"name":"Content-Length","value":"9999"}],"content":{"size":11,"mimeType":"text/plain","text":"hello world"}}}]}}`
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/http/import/har", bytes.NewBufferString(harJSON)))
	if rec.Code != http.StatusOK {
		t.Fatalf("importHTTPHar failed: %d %s", rec.Code, rec.Body.String())
	}
	txs := st.ListHTTPTx("")
	var importedTx *model.HTTPTx
	for _, tx := range txs {
		if tx.Host == "import.test:8443" {
			importedTx = tx
			break
		}
	}
	if importedTx == nil {
		t.Fatal("imported HAR tx not found")
	}
	if strings.Contains(strings.ToLower(importedTx.RespRaw), "content-encoding:") || !strings.Contains(importedTx.RespRaw, "Content-Length: 11") {
		t.Fatalf("imported HAR response kept stale compression/length headers: %q", importedTx.RespRaw)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "http://127.0.0.1/api/history/host?host=import.test", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("deleteHistoryByHost failed: %d %s", rec.Code, rec.Body.String())
	}
	var delHostResp struct {
		Deleted int `json:"deleted"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &delHostResp)
	if delHostResp.Deleted != 1 {
		t.Fatalf("expected bare host delete to remove import.test:8443, got deleted=%d", delHostResp.Deleted)
	}
}
