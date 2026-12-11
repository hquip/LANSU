package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lansu/captureengine/internal/model"
	"lansu/captureengine/internal/proxy"
	"lansu/captureengine/internal/store"
)

func TestHTTPPaginationAndFullTextMatchAcrossBackends(t *testing.T) {
	for _, disk := range []bool{false, true} {
		t.Run(fmt.Sprintf("sqlite=%v", disk), func(t *testing.T) {
			st := store.New(800)
			if disk {
				if err := st.EnableHTTPDisk(filepath.Join(t.TempDir(), "history.sqlite")); err != nil {
					t.Fatal(err)
				}
				defer st.CloseHTTPDisk()
			}
			srv := &Server{st: st}
			stamp := time.Now().UTC()
			for i := 0; i < 650; i++ {
				method, status := "GET", 200
				if i%2 == 0 {
					method, status = "POST", 201
				}
				st.AddHTTPTx(&model.HTTPTx{TS: stamp, Host: "example.test", Scheme: "https", Path: fmt.Sprintf("/item/%d", i), Method: method, Status: status, ReqRaw: "GET / HTTP/1.1\r\n\r\ncommon literal_%", RespRaw: "HTTP/1.1 200 OK\r\n\r\n正文 secret"})
			}
			query := url.Values{"q": {"正文 secret"}, "limit": {"100"}, "offset": {"500"}}
			w := httptest.NewRecorder()
			srv.listHTTP(w, httptest.NewRequest(http.MethodGet, "/api/http?"+query.Encode(), nil))
			if w.Code != 200 || w.Header().Get("X-Total-Count") != "650" {
				t.Fatalf("status=%d total=%q body=%s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
			}
			var rows []map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &rows); err != nil {
				t.Fatal(err)
			}
			if len(rows) != 100 || rows[0]["id"] != float64(150) || rows[99]["id"] != float64(51) {
				t.Fatalf("wrong page/tie sorting: len=%d first=%v", len(rows), rows[0])
			}
			if rows[0]["has_detail"] != true || rows[0]["req_raw_len"].(float64) <= 0 {
				t.Fatal("summary lost lazy detail metadata")
			}
			if _, exists := rows[0]["req_raw"]; exists {
				t.Fatal("list response exposed full body instead of summary")
			}
			query = url.Values{"q": {"literal_%"}, "method": {"POST"}, "status": {"2xx"}, "scheme": {"https"}, "limit": {"2"}, "offset": {"1"}, "filter": {"status == 201"}}
			w = httptest.NewRecorder()
			srv.listHTTP(w, httptest.NewRequest(http.MethodGet, "/api/http?"+query.Encode(), nil))
			if w.Code != 200 || w.Header().Get("X-Total-Count") != "325" {
				t.Fatalf("combined filter total=%q status=%d", w.Header().Get("X-Total-Count"), w.Code)
			}
			json.Unmarshal(w.Body.Bytes(), &rows)
			if len(rows) != 2 || rows[0]["id"] != float64(647) {
				t.Fatalf("display filter must precede paging: %+v", rows)
			}
			query.Set("offset", "10000")
			w = httptest.NewRecorder()
			srv.listHTTP(w, httptest.NewRequest(http.MethodGet, "/api/http?"+query.Encode(), nil))
			if w.Header().Get("X-Total-Count") != "325" || w.Body.String() != "[]\n" {
				t.Fatalf("out-of-range page lost total/array contract: %s", w.Body.String())
			}
		})
	}
}

func TestClearHistoryAPIUsesDurableClear(t *testing.T) {
	st := store.New(5)
	if err := st.EnableHTTPDisk(filepath.Join(t.TempDir(), "history.sqlite")); err != nil {
		t.Fatal(err)
	}
	defer st.CloseHTTPDisk()
	for i := 0; i < 12; i++ {
		st.AddHTTPTx(&model.HTTPTx{Host: "old.test"})
	}
	srv := &Server{st: st}
	w := httptest.NewRecorder()
	srv.clearHistory(w, httptest.NewRequest(http.MethodDelete, "/api/history", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("clear failed: %s", w.Body.String())
	}
	var result struct {
		Cleared store.HistoryCounts `json:"cleared"`
	}
	json.Unmarshal(w.Body.Bytes(), &result)
	if result.Cleared.HTTP != 12 {
		t.Fatalf("clear reports memory count rather than disk count: %+v", result)
	}
	w = httptest.NewRecorder()
	srv.listHTTP(w, httptest.NewRequest(http.MethodGet, "/api/http", nil))
	if w.Header().Get("X-Total-Count") != "0" || w.Body.String() != "[]\n" {
		t.Fatalf("clear left disk rows: %s", w.Body.String())
	}
	if recent := st.Recent(); len(recent) != 1 || recent[0].Kind != "history_cleared" {
		t.Fatalf("clear event missing/duplicated: %+v", recent)
	}
}

func TestDeleteHistoryByHost(t *testing.T) {
	st := store.New(16)
	if err := st.EnableHTTPDisk(filepath.Join(t.TempDir(), "history.sqlite")); err != nil {
		t.Fatal(err)
	}
	defer st.CloseHTTPDisk()
	st.AddHTTPTx(&model.HTTPTx{Host: "noise.test:443", Path: "/a"})
	st.AddHTTPTx(&model.HTTPTx{Host: "NOISE.TEST:443", Path: "/b"})
	st.AddHTTPTx(&model.HTTPTx{Host: "keep.test", Path: "/c"})
	srv := &Server{st: st}

	w := httptest.NewRecorder()
	srv.deleteHistoryByHost(w, httptest.NewRequest(http.MethodDelete, "/api/history/host?host=noise.test:443", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("delete host failed: %d %s", w.Code, w.Body.String())
	}
	var resp struct {
		OK      bool `json:"ok"`
		Deleted int  `json:"deleted"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || !resp.OK || resp.Deleted != 2 {
		t.Fatalf("unexpected response: %s", w.Body.String())
	}
	w = httptest.NewRecorder()
	srv.listHTTP(w, httptest.NewRequest(http.MethodGet, "/api/http", nil))
	if w.Header().Get("X-Total-Count") != "1" || !strings.Contains(w.Body.String(), "keep.test") {
		t.Fatalf("expected only keep.test to remain, got: %s", w.Body.String())
	}
}

func TestHideExcludedServerSidePagination(t *testing.T) {
	t.Setenv("CAPX_DATA_DIR", t.TempDir())
	st := store.New(32)
	if err := st.EnableHTTPDisk(filepath.Join(t.TempDir(), "history.sqlite")); err != nil {
		t.Fatal(err)
	}
	defer st.CloseHTTPDisk()
	px, err := proxy.New(st)
	if err != nil {
		t.Fatal(err)
	}
	px.Scope().SetRules(nil, []proxy.ScopeRule{
		{Enabled: true, Host: "noise.test", Subtree: true},
	})
	st.AddHTTPTx(&model.HTTPTx{Scheme: "https", Host: "api.noise.test:443", Path: "/1", URL: "https://api.noise.test:443/1"})
	st.AddHTTPTx(&model.HTTPTx{Scheme: "https", Host: "noise.test", Path: "/2", URL: "https://noise.test/2"})
	st.AddHTTPTx(&model.HTTPTx{Scheme: "https", Host: "real.target:8443", Path: "/ok", URL: "https://real.target:8443/ok"})
	srv := &Server{st: st, proxy: px}

	w := httptest.NewRecorder()
	srv.listHTTP(w, httptest.NewRequest(http.MethodGet, "/api/http?limit=10&hide_excluded=1", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("listHTTP failed: %d %s", w.Code, w.Body.String())
	}
	if w.Header().Get("X-Total-Count") != "1" || !strings.Contains(w.Body.String(), "real.target:8443") || strings.Contains(w.Body.String(), "noise.test") {
		t.Fatalf("server-side exclude failed: total=%s body=%s", w.Header().Get("X-Total-Count"), w.Body.String())
	}
}

func TestHTTPExtrasMetaHostsStaticParamsImportAndDeleteExcluded(t *testing.T) {
	t.Setenv("CAPX_DATA_DIR", t.TempDir())
	st := store.New(64)
	if err := st.EnableHTTPDisk(filepath.Join(t.TempDir(), "history.sqlite")); err != nil {
		t.Fatal(err)
	}
	defer st.CloseHTTPDisk()
	px, err := proxy.New(st)
	if err != nil {
		t.Fatal(err)
	}
	px.Scope().SetRules(nil, []proxy.ScopeRule{{Enabled: true, Host: "noise.test", Subtree: true}})
	srv := &Server{st: st, proxy: px}

	// 1. HAR Import
	har := `{"log":{"entries":[
		{"startedDateTime":"2026-11-26T10:00:00Z","request":{"method":"GET","url":"https://app.test/api/v1/user?id=1","httpVersion":"HTTP/1.1","headers":[{"name":"Host","value":"app.test"}]},"response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[{"name":"Content-Type","value":"application/json"}],"content":{"size":12,"mimeType":"application/json","text":"{\"ok\":true}"}}},
		{"startedDateTime":"2026-11-26T10:00:01Z","request":{"method":"GET","url":"https://app.test/static/logo.png","httpVersion":"HTTP/1.1","headers":[{"name":"Host","value":"app.test"}]},"response":{"status":200,"statusText":"OK","httpVersion":"HTTP/1.1","headers":[{"name":"Content-Type","value":"image/png"}],"content":{"size":4,"mimeType":"image/png","text":"PNG!"}}},
		{"startedDateTime":"2026-11-26T10:00:02Z","request":{"method":"GET","url":"https://ads.noise.test/ping","httpVersion":"HTTP/1.1","headers":[{"name":"Host","value":"ads.noise.test"}]},"response":{"status":204,"statusText":"No Content","httpVersion":"HTTP/1.1","headers":[],"content":{"size":0,"mimeType":"","text":""}}}
	]}}`
	w := httptest.NewRecorder()
	srv.importHTTPHar(w, httptest.NewRequest(http.MethodPost, "/api/http/import/har", strings.NewReader(har)))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"imported":3`) {
		t.Fatalf("import har failed: %d %s", w.Code, w.Body.String())
	}

	// 2. Meta color & note update
	reqMeta := httptest.NewRequest(http.MethodPost, "/api/http/1/meta", strings.NewReader(`{"color":"red","note":"login api"}`))
	reqMeta.SetPathValue("id", "1")
	w = httptest.NewRecorder()
	srv.updateHTTPMeta(w, reqMeta)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"color":"red"`) || !strings.Contains(w.Body.String(), `"note":"login api"`) {
		t.Fatalf("update meta failed: %d %s", w.Code, w.Body.String())
	}

	// 3. hide_static + has_params + color + regex filter
	w = httptest.NewRecorder()
	srv.listHTTP(w, httptest.NewRequest(http.MethodGet, "/api/http?hide_static=1&has_params=1&color=red&regex=1&q=api/v[0-9]/user", nil))
	if w.Code != http.StatusOK || w.Header().Get("X-Total-Count") != "1" || !strings.Contains(w.Body.String(), "login api") {
		t.Fatalf("filtered query failed: %d total=%s body=%s", w.Code, w.Header().Get("X-Total-Count"), w.Body.String())
	}

	// 4. Full-DB host aggregation (with hide_excluded=1)
	w = httptest.NewRecorder()
	srv.listHTTPHosts(w, httptest.NewRequest(http.MethodGet, "/api/http/hosts?hide_excluded=1", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"host":"app.test"`) || strings.Contains(w.Body.String(), "noise.test") {
		t.Fatalf("list hosts failed: %d %s", w.Code, w.Body.String())
	}

	// 5. Delete excluded history
	w = httptest.NewRecorder()
	srv.deleteExcludedHistory(w, httptest.NewRequest(http.MethodDelete, "/api/history/excluded", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"deleted":1`) {
		t.Fatalf("delete excluded failed: %d %s", w.Code, w.Body.String())
	}
}

func TestMapRulesProjectSnapshotAndSM4AESCrypto(t *testing.T) {
	t.Setenv("CAPX_DATA_DIR", t.TempDir())
	st := store.New(64)
	px, err := proxy.New(st)
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{st: st, proxy: px}

	// 1. Add Map Local rule & verify CRUD
	w := httptest.NewRecorder()
	srv.mapRulesAdd(w, httptest.NewRequest(http.MethodPost, "/api/maprules", strings.NewReader(`{"enabled":true,"kind":"local","match_host":"mock.test","match_path":"/v1/cfg","status":200,"body":"{\"mock\":true}"}`)))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"kind":"local"`) {
		t.Fatalf("mapRulesAdd failed: %d %s", w.Code, w.Body.String())
	}

	// 2. AES-CBC & SM4-CBC round-trip crypto
	for _, algo := range []string{"aes-cbc", "aes-ecb", "aes-gcm", "sm4-cbc", "sm4-ecb"} {
		encBody := fmt.Sprintf(`{"op":"encrypt","algo":%q,"input":"hello-capx-123","key":"0123456789abcdef","iv":"abcdef0123456789","key_encoding":"utf8","input_encoding":"base64"}`, algo)
		if algo == "aes-gcm" {
			encBody = `{"op":"encrypt","algo":"aes-gcm","input":"hello-capx-123","key":"0123456789abcdef","iv":"123456789012","key_encoding":"utf8","input_encoding":"base64"}`
		}
		w = httptest.NewRecorder()
		srv.cryptoTransform(w, httptest.NewRequest(http.MethodPost, "/api/crypto/transform", strings.NewReader(encBody)))
		if w.Code != http.StatusOK {
			t.Fatalf("%s encrypt failed: %d %s", algo, w.Code, w.Body.String())
		}
		var er struct{ Output string `json:"output"` }
		_ = json.Unmarshal(w.Body.Bytes(), &er)
		iv := "abcdef0123456789"
		if algo == "aes-gcm" {
			iv = "123456789012"
		}
		decBody := fmt.Sprintf(`{"op":"decrypt","algo":%q,"input":%q,"key":"0123456789abcdef","iv":%q,"key_encoding":"utf8","input_encoding":"base64"}`, algo, er.Output, iv)
		w = httptest.NewRecorder()
		srv.cryptoTransform(w, httptest.NewRequest(http.MethodPost, "/api/crypto/transform", strings.NewReader(decBody)))
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "hello-capx-123") {
			t.Fatalf("%s decrypt roundtrip failed: %d %s", algo, w.Code, w.Body.String())
		}
	}
	// 2b. Uppercase Hex with embedded line-breaks and surrounding quotes (AES-CBC)
	w = httptest.NewRecorder()
	srv.cryptoTransform(w, httptest.NewRequest(http.MethodPost, "/api/crypto/transform", strings.NewReader(`{"op":"encrypt","algo":"aes-cbc","input":"{\"ok\":true}","key":"1234123412ABCDEF","iv":"ABCDEF1234123412","key_encoding":"utf8","input_encoding":"hex"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("aes-cbc hex encrypt failed: %d %s", w.Code, w.Body.String())
	}
	var hexRes struct{ Output string `json:"output"` }
	_ = json.Unmarshal(w.Body.Bytes(), &hexRes)
	wrappedHex := "\"" + strings.ToUpper(hexRes.Output[:16]) + "\r\n" + strings.ToUpper(hexRes.Output[16:]) + " \""
	w = httptest.NewRecorder()
	decHexReq, _ := json.Marshal(map[string]string{
		"op": "decrypt", "algo": "aes-cbc", "input": wrappedHex,
		"key": "1234123412ABCDEF", "iv": "ABCDEF1234123412",
		"key_encoding": "utf8", "input_encoding": "hex",
	})
	srv.cryptoTransform(w, httptest.NewRequest(http.MethodPost, "/api/crypto/transform", strings.NewReader(string(decHexReq))))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `\"ok\":true`) {
		t.Fatalf("aes-cbc wrapped uppercase hex decrypt failed: %d %s", w.Code, w.Body.String())
	}

	// 3. Project snapshot export + re-import into fresh store
	st.AddHTTPTx(&model.HTTPTx{Scheme: "https", Method: "GET", Host: "snap.test", Path: "/x", URL: "https://snap.test/x", Status: 200, Color: "green", Note: "saved"})
	w = httptest.NewRecorder()
	srv.exportProjectSnapshot(w, httptest.NewRequest(http.MethodGet, "/api/project/snapshot", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "snap.test") || !strings.Contains(w.Body.String(), "mock.test") {
		t.Fatalf("export snapshot failed: %d %s", w.Code, w.Body.String())
	}
	snapBytes := w.Body.Bytes()

	st2 := store.New(64)
	px2, err := proxy.New(st2)
	if err != nil {
		t.Fatal(err)
	}
	srv2 := &Server{st: st2, proxy: px2}
	w = httptest.NewRecorder()
	srv2.importProjectSnapshot(w, httptest.NewRequest(http.MethodPost, "/api/project/snapshot?clear=1", strings.NewReader(string(snapBytes))))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"imported_http":1`) || len(px2.MapRules().List()) != 1 {
		t.Fatalf("import snapshot failed: %d %s maps=%d", w.Code, w.Body.String(), len(px2.MapRules().List()))
	}
}
