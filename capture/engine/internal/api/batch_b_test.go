package api

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"lansu/captureengine/internal/hae"
	"lansu/captureengine/internal/model"
	"lansu/captureengine/internal/proxy"
	"lansu/captureengine/internal/store"
)

func TestDiskBackedSiteMapPassiveScanHaEAndCollector(t *testing.T) {
	// Ring buffer holds only 1 item so older transactions live exclusively in SQLite.
	st := store.New(1)
	if err := st.EnableHTTPDisk(filepath.Join(t.TempDir(), "disk_tools.sqlite")); err != nil {
		t.Fatal(err)
	}
	defer st.CloseHTTPDisk()

	// Evicted transaction (ID 1): lives only on disk.
	st.AddHTTPTx(&model.HTTPTx{
		Scheme:  "https",
		Method:  "POST",
		Host:    "disk-only.test",
		Path:    "/v1/secret?token=abc123",
		URL:     "https://disk-only.test/v1/secret?token=abc123",
		Status:  200,
		MIME:    "application/json",
		ReqHdr:  map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Cookie": "sid=diskcookie"},
		RespHdr: map[string]string{"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"},
		ReqRaw:  "POST /v1/secret?token=abc123 HTTP/1.1\r\nHost: disk-only.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\ndisk_param=disk_val",
		RespRaw: "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\nAccess-Control-Allow-Credentials: true\r\n\r\n{\"marker\":\"HAE_DISK_SECRET_999\"}",
	})
	// Newer transaction (ID 2): pushes ID 1 out of memory ring buffer.
	st.AddHTTPTx(&model.HTTPTx{
		Scheme:  "https",
		Method:  "GET",
		Host:    "recent.test",
		Path:    "/ping",
		URL:     "https://recent.test/ping",
		Status:  200,
		MIME:    "text/plain",
		ReqRaw:  "GET /ping HTTP/1.1\r\nHost: recent.test\r\n\r\n",
		RespRaw: "HTTP/1.1 200 OK\r\n\r\npong",
	})

	if len(st.ListHTTPTx("")) != 1 {
		t.Fatalf("expected ring buffer to hold only 1 tx, got %d", len(st.ListHTTPTx("")))
	}

	s := &Server{st: st, hae: hae.New()}

	// 1. SiteMap must include evicted disk-only.test host.
	w := httptest.NewRecorder()
	s.siteMap(w, httptest.NewRequest(http.MethodGet, "/api/sitemap", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "disk-only.test") || !strings.Contains(w.Body.String(), "recent.test") {
		t.Fatalf("siteMap missed disk history: %d %s", w.Code, w.Body.String())
	}

	// 2. Passive Scan must scan both transactions (including evicted ID 1).
	w = httptest.NewRecorder()
	s.scanPassive(w, httptest.NewRequest(http.MethodGet, "/api/scan/passive", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("scanPassive failed: %d %s", w.Code, w.Body.String())
	}
	var scanOut struct {
		Scanned int `json:"scanned"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &scanOut)
	if scanOut.Scanned != 2 || !strings.Contains(w.Body.String(), "disk-only.test") {
		t.Fatalf("scanPassive missed disk history: %s", w.Body.String())
	}

	// 3. HaE Scan must match evicted disk-only response body.
	yml := `rules:
  - group: TestGroup
    rule:
      - name: DiskMarker
        loaded: true
        f_regex: "HAE_DISK_SECRET_[0-9]+"
        s_regex: ""
        format: "{0}"
        color: red
        scope: response body
        engine: nfa
        sensitive: true
`
	if n, _, err := s.hae.Load([]byte(yml)); err != nil || n == 0 {
		t.Fatalf("load HaE rule failed: n=%d err=%v", n, err)
	}
	w = httptest.NewRecorder()
	s.haeScan(w, httptest.NewRequest(http.MethodGet, "/api/hae/scan", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "HAE_DISK_SECRET_999") {
		t.Fatalf("haeScan missed disk history: %d %s", w.Code, w.Body.String())
	}

	// 4. Collector must extract params from evicted disk-only request.
	w = httptest.NewRecorder()
	s.collectScan(w, httptest.NewRequest(http.MethodGet, "/api/collect", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "disk_param") {
		t.Fatalf("collectScan missed disk history: %d %s", w.Code, w.Body.String())
	}
}

func TestDeleteFilteredHistorySupportsFilterExprAndRegex(t *testing.T) {
	st := store.New(2)
	if err := st.EnableHTTPDisk(filepath.Join(t.TempDir(), "del_filtered.sqlite")); err != nil {
		t.Fatal(err)
	}
	defer st.CloseHTTPDisk()

	st.AddHTTPTx(&model.HTTPTx{Scheme: "https", Method: "GET", Host: "ok.test", Path: "/good", URL: "https://ok.test/good", Status: 200, RespRaw: "HTTP/1.1 200 OK\r\n\r\nhello"})
	st.AddHTTPTx(&model.HTTPTx{Scheme: "https", Method: "GET", Host: "err.test", Path: "/bad", URL: "https://err.test/bad", Status: 502, RespRaw: "HTTP/1.1 502 Bad Gateway\r\n\r\nfail"})
	st.AddHTTPTx(&model.HTTPTx{Scheme: "https", Method: "POST", Host: "api.test", Path: "/rx", URL: "https://api.test/rx", Status: 200, RespRaw: "HTTP/1.1 200 OK\r\n\r\ntoken_98765"})

	s := &Server{st: st}

	// Empty filter must still be rejected.
	w := httptest.NewRecorder()
	s.deleteFilteredHistory(w, httptest.NewRequest(http.MethodDelete, "/api/history/filtered", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on empty filter, got %d", w.Code)
	}

	// filter= expression alone must be recognized as a valid positive filter.
	w = httptest.NewRecorder()
	s.deleteFilteredHistory(w, httptest.NewRequest(http.MethodDelete, "/api/history/filtered?filter=status>=400", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("delete with filter= failed: %d %s", w.Code, w.Body.String())
	}
	var res struct {
		Deleted int `json:"deleted"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if res.Deleted != 1 {
		t.Fatalf("filter=status>=400 deleted %d, want 1", res.Deleted)
	}

	// regex=1 must evaluate regex against raw bodies and delete matching row.
	w = httptest.NewRecorder()
	s.deleteFilteredHistory(w, httptest.NewRequest(http.MethodDelete, "/api/history/filtered?q=token_[0-9]{5}&regex=1", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("delete with regex=1 failed: %d %s", w.Code, w.Body.String())
	}
	res.Deleted = 0
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if res.Deleted != 1 {
		t.Fatalf("regex=1 deleted %d, want 1", res.Deleted)
	}

	// Only /good should remain on disk.
	rows, total, _, err := st.QueryHTTPPage(store.HTTPQuery{Summary: true})
	if err != nil || total != 1 || len(rows) != 1 || rows[0].Path != "/good" {
		t.Fatalf("unexpected remaining rows: total=%d rows=%+v err=%v", total, rows, err)
	}
}

func TestCryptoTransformUTF8EncryptOutputsBase64OrExplicitHex(t *testing.T) {
	s := &Server{}

	// UTF-8 input_encoding on encrypt must output valid base64, not raw binary.
	w := httptest.NewRecorder()
	s.cryptoTransform(w, httptest.NewRequest(http.MethodPost, "/api/crypto/transform",
		strings.NewReader(`{"op":"encrypt","algo":"aes-cbc","input":"hello utf8 encrypt","key":"0123456789abcdef","iv":"abcdef0123456789","key_encoding":"utf8","input_encoding":"utf8"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("utf8 encrypt failed: %d %s", w.Code, w.Body.String())
	}
	var encOut struct {
		Output string `json:"output"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &encOut)
	if _, err := base64.StdEncoding.DecodeString(encOut.Output); err != nil {
		t.Fatalf("expected valid base64 ciphertext, got %q (err=%v)", encOut.Output, err)
	}
	// Verify round-trip decrypt with base64.
	decReq, _ := json.Marshal(map[string]string{
		"op": "decrypt", "algo": "aes-cbc", "input": encOut.Output,
		"key": "0123456789abcdef", "iv": "abcdef0123456789",
		"key_encoding": "utf8", "input_encoding": "base64",
	})
	w = httptest.NewRecorder()
	s.cryptoTransform(w, httptest.NewRequest(http.MethodPost, "/api/crypto/transform", strings.NewReader(string(decReq))))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "hello utf8 encrypt") {
		t.Fatalf("round-trip decrypt failed: %d %s", w.Code, w.Body.String())
	}

	// Explicit output_encoding=hex with input_encoding=utf8 must output hex.
	w = httptest.NewRecorder()
	s.cryptoTransform(w, httptest.NewRequest(http.MethodPost, "/api/crypto/transform",
		strings.NewReader(`{"op":"encrypt","algo":"aes-cbc","input":"hex out","key":"0123456789abcdef","iv":"abcdef0123456789","key_encoding":"utf8","input_encoding":"utf8","output_encoding":"hex"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("explicit hex encrypt failed: %d %s", w.Code, w.Body.String())
	}
	encOut.Output = ""
	_ = json.Unmarshal(w.Body.Bytes(), &encOut)
	if _, err := hex.DecodeString(encOut.Output); err != nil {
		t.Fatalf("expected valid hex ciphertext, got %q (err=%v)", encOut.Output, err)
	}
}

func TestOOBCatcherBindErrorAndClose(t *testing.T) {
	// Occupy a loopback port first.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	s := &Server{oob: newOOBCatcher()}

	// Starting OOB on an already-bound port must synchronously fail with 409 (not false 200).
	body, _ := json.Marshal(map[string]string{"addr": ln.Addr().String()})
	w := httptest.NewRecorder()
	s.oobStart(w, httptest.NewRequest(http.MethodPost, "/api/oob/start", strings.NewReader(string(body))))
	if w.Code != http.StatusConflict {
		t.Fatalf("expected 409 on port conflict, got %d: %s", w.Code, w.Body.String())
	}
	if s.oob.running {
		t.Fatal("oob should not be marked running after bind failure")
	}

	// Starting on an ephemeral port succeeds, and CloseOOB stops it cleanly.
	w = httptest.NewRecorder()
	s.oobStart(w, httptest.NewRequest(http.MethodPost, "/api/oob/start", strings.NewReader(`{"addr":"127.0.0.1:0"}`)))
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 on ephemeral bind, got %d: %s", w.Code, w.Body.String())
	}
	s.CloseOOB()
	if s.oob.running {
		t.Fatal("CloseOOB did not stop oobCatcher")
	}
}

func TestProxyStopSucceedsAndReleasesLease(t *testing.T) {
	st := store.New(10)
	px, err := proxy.New(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := px.Start("127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	s := &Server{st: st, proxy: px}
	w := httptest.NewRecorder()
	s.proxyStop(w, httptest.NewRequest(http.MethodPost, "/api/proxy/stop", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("proxyStop failed: %d %s", w.Code, w.Body.String())
	}
	if running, _ := px.Status(); running {
		t.Fatal("proxy still running after proxyStop")
	}
}
