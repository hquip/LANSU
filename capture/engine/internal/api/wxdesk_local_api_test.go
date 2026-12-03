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

	"lansu/captureengine/internal/wxapp"
)

type rootConfigFixture struct {
	appFixture
	root        string
	displayMode string
	lastWinID   string
	shownID     string
}

func (f *rootConfigFixture) DataRoot() string { return f.root }
func (f *rootConfigFixture) SetDataRoot(dir string) error {
	f.root = dir
	return nil
}
func (f *rootConfigFixture) DisplayMode() string {
	if f.displayMode == "" {
		return wxapp.DisplayEmbedded
	}
	return f.displayMode
}
func (f *rootConfigFixture) SetDisplayMode(mode, windowID string) (int, error) {
	norm, err := wxapp.NormalizeDisplayMode(mode)
	if err != nil {
		return 0, err
	}
	f.displayMode = norm
	f.lastWinID = windowID
	return 1, nil
}
func (f *rootConfigFixture) Show(id string) (map[string]any, error) {
	f.shownID = id
	return map[string]any{"ok": true, "window_id": id, "display_mode": f.DisplayMode(), "focused": f.DisplayMode() == wxapp.DisplayExternal, "native_windows": 1}, nil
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

	// Display mode switch via /api/wxdesk/display-mode & /api/wxdesk/config
	w = httptest.NewRecorder()
	s.wxdeskDisplayModeSet(w, httptest.NewRequest(http.MethodPost, "/api/wxdesk/display-mode", strings.NewReader(`{"display_mode":"external","window_id":"boot0"}`)))
	if w.Code != http.StatusOK || fx.displayMode != wxapp.DisplayExternal || fx.lastWinID != "boot0" || !strings.Contains(w.Body.String(), `"applied_windows":1`) {
		t.Fatalf("display-mode set external: %d %s", w.Code, w.Body.String())
	}

	// Updating display_mode via /api/wxdesk/config must not clobber root_dir.
	w = httptest.NewRecorder()
	s.wxdeskConfigSet(w, httptest.NewRequest(http.MethodPost, "/api/wxdesk/config", strings.NewReader(`{"display_mode":"embedded"}`)))
	if w.Code != http.StatusOK || fx.displayMode != wxapp.DisplayEmbedded || fx.root != newDir {
		t.Fatalf("config set display_mode: %d %s mode=%q root=%q", w.Code, w.Body.String(), fx.displayMode, fx.root)
	}

	// Invalid display_mode returns 400.
	w = httptest.NewRecorder()
	s.wxdeskDisplayModeSet(w, httptest.NewRequest(http.MethodPost, "/api/wxdesk/display-mode", strings.NewReader(`{"display_mode":"bad"}`)))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid display_mode status=%d body=%s", w.Code, w.Body.String())
	}

	w = httptest.NewRecorder()
	s.wxdeskConfigSet(w, httptest.NewRequest(http.MethodPost, "/api/wxdesk/config", strings.NewReader(`{"root_dir":"must-not-be-saved","display_mode":"bad"}`)))
	if w.Code != http.StatusBadRequest || fx.root != newDir {
		t.Fatalf("invalid mode changed root: %d root=%q body=%s", w.Code, fx.root, w.Body.String())
	}

	// Show action delegates to wxAppWindowShower when available.
	fx.displayMode = wxapp.DisplayExternal
	w = httptest.NewRecorder()
	showReq := httptest.NewRequest(http.MethodPost, "/api/wxdesk/show", strings.NewReader(`{"window_id":"boot0"}`))
	showReq.SetPathValue("action", "show")
	s.wxdeskAction(w, showReq)
	if w.Code != http.StatusOK || fx.shownID != "boot0" || !strings.Contains(w.Body.String(), `"focused":true`) {
		t.Fatalf("show external: %d %s shown=%q", w.Code, w.Body.String(), fx.shownID)
	}
}

func TestWxdeskDisplayModeRequiresActiveAndSupportedSurface(t *testing.T) {
	const path = "/api/wxdesk/display-mode"
	if !isActiveOp(http.MethodPost, path) {
		t.Fatal("display mode writes must require active mode")
	}
	s := &Server{wxdesk: &appFixture{available: true}}
	w := httptest.NewRecorder()
	s.wxdeskDisplayModeSet(w, httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"display_mode":"external"}`)))
	if w.Code != http.StatusNotImplemented {
		t.Fatalf("unsupported surface: %d %s", w.Code, w.Body.String())
	}
}
