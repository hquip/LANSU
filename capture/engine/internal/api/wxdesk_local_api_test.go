package api

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type rootConfigFixture struct {
	appFixture
	root string
}

func (f *rootConfigFixture) DataRoot() string { return f.root }
func (f *rootConfigFixture) SetDataRoot(dir string) error {
	f.root = dir
	return nil
}

func buildTestWxapkg(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	type item struct {
		name string
		data []byte
	}
	var items []item
	for k, v := range files {
		items = append(items, item{name: k, data: v})
	}
	var idx bytes.Buffer
	_ = binary.Write(&idx, binary.BigEndian, uint32(len(items)))
	headerSize := 14
	// First compute index length.
	indexSize := 4
	for _, it := range items {
		indexSize += 4 + len(it.name) + 4 + 4
	}
	offset := uint32(headerSize + indexSize)
	var body bytes.Buffer
	for _, it := range items {
		_ = binary.Write(&idx, binary.BigEndian, uint32(len(it.name)))
		idx.WriteString(it.name)
		_ = binary.Write(&idx, binary.BigEndian, offset)
		_ = binary.Write(&idx, binary.BigEndian, uint32(len(it.data)))
		body.Write(it.data)
		offset += uint32(len(it.data))
	}
	var out bytes.Buffer
	out.WriteByte(0xBE)
	_ = binary.Write(&out, binary.BigEndian, uint32(0))
	_ = binary.Write(&out, binary.BigEndian, uint32(idx.Len()))
	_ = binary.Write(&out, binary.BigEndian, uint32(body.Len()))
	out.WriteByte(0xED)
	out.Write(idx.Bytes())
	out.Write(body.Bytes())
	return out.Bytes()
}

func TestWxDeskConfigAndLocalScanRead(t *testing.T) {
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "users", "abc", "applet", "packages", "wx068f5f3aec8ed833", "12")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	pkgPath := filepath.Join(pkgDir, "__APP__.wxapkg")
	pkgBytes := buildTestWxapkg(t, map[string][]byte{
		"/app-config.json": []byte(`{"pages":["pages/index/index","pages/detail/index"],"global":{"window":{"navigationBarTitleText":"本地测试小程序"}}}`),
		"/app-service.js":  []byte(`console.log("hello local miniapp");`),
	})
	if err := os.WriteFile(pkgPath, pkgBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	fx := &rootConfigFixture{appFixture: appFixture{available: true}, root: tmp}
	s := &Server{wxdesk: fx}

	// Config GET & POST
	w := httptest.NewRecorder()
	s.wxdeskConfigGet(w, httptest.NewRequest(http.MethodGet, "/api/wxdesk/config", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"root_dir"`) || !strings.Contains(w.Body.String(), `"scan_presets"`) {
		t.Fatalf("config get: %d %s", w.Code, w.Body.String())
	}
	var cfgResp struct {
		Presets []map[string]string `json:"presets"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &cfgResp); err != nil {
		t.Fatalf("decode config: %v", err)
	}
	for _, p := range cfgResp.Presets {
		if strings.Contains(strings.ToLower(p["path"]), `xwechat\radium`) {
			t.Fatalf("official xwechat radium must not appear in runtime root_dir presets: %+v", p)
		}
	}

	newDir := filepath.Join(tmp, "custom-load")
	body, _ := json.Marshal(map[string]string{"root_dir": newDir})
	w = httptest.NewRecorder()
	s.wxdeskConfigSet(w, httptest.NewRequest(http.MethodPost, "/api/wxdesk/config", bytes.NewReader(body)))
	if w.Code != http.StatusOK || fx.root != newDir {
		t.Fatalf("config set: %d %s root=%q", w.Code, w.Body.String(), fx.root)
	}

	// Local scan
	w = httptest.NewRecorder()
	s.wxdeskLocalScan(w, httptest.NewRequest(http.MethodGet, "/api/wxdesk/local/scan?dir="+tmp, nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "wx068f5f3aec8ed833") || !strings.Contains(w.Body.String(), "本地测试小程序") {
		t.Fatalf("local scan: %d %s", w.Code, w.Body.String())
	}

	// Local files list
	fb, _ := json.Marshal(map[string]string{"path": pkgPath})
	w = httptest.NewRecorder()
	s.wxdeskLocalFiles(w, httptest.NewRequest(http.MethodPost, "/api/wxdesk/local/files", bytes.NewReader(fb)))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "pages/index/index") || !strings.Contains(w.Body.String(), "app-service.js") {
		t.Fatalf("local files: %d %s", w.Code, w.Body.String())
	}

	// Local file read
	rb, _ := json.Marshal(map[string]string{"path": pkgPath, "file": "app-service.js"})
	w = httptest.NewRecorder()
	s.wxdeskLocalRead(w, httptest.NewRequest(http.MethodPost, "/api/wxdesk/local/read", bytes.NewReader(rb)))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "hello local miniapp") {
		t.Fatalf("local read: %d %s", w.Code, w.Body.String())
	}
	if isActiveOp(http.MethodPost, "/api/wxdesk/local/read") {
		t.Fatal("read-only local file endpoint should not require active mode")
	}
}
