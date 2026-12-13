package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"lansu/captureengine/internal/wxapkg"
	"lansu/captureengine/internal/wxapp"
)

type wxAppRootConfig interface {
	DataRoot() string
	SetDataRoot(string) error
}

type wxAppDisplayConfig interface {
	DisplayMode() string
	SetDisplayMode(mode, windowID string) (int, error)
}

func setWxdeskDisplayMode(surface wxAppSurface, mode, id string) (int, error) {
	cfg, ok := surface.(wxAppDisplayConfig)
	if !ok {
		return 0, wxapp.ErrUnsupported
	}
	return cfg.SetDisplayMode(mode, id)
}

func writeWxdeskDisplayModeError(w http.ResponseWriter, err error) {
	if errors.Is(err, wxapp.ErrUnsupported) {
		writeErr(w, http.StatusNotImplemented, err.Error())
		return
	}
	writeErr(w, http.StatusBadRequest, err.Error())
}

func wxdeskDisplayModeChoices() []map[string]string {
	return []map[string]string{
		{"value": wxapp.DisplayEmbedded, "label": "内置（Capx 页面内显示操作）"},
		{"value": wxapp.DisplayExternal, "label": "外部（弹出独立原生窗口运行）"},
	}
}

// wxdeskConfigGet returns the configured WMPF load directory (root_dir),
// display mode (embedded vs external), and suggested preset paths.
func (s *Server) wxdeskConfigGet(w http.ResponseWriter, r *http.Request) {
	if s.wxdesk == nil {
		writeErr(w, http.StatusNotImplemented, "自研小程序宿主未启用")
		return
	}
	root := ""
	if cfg, ok := s.wxdesk.(wxAppRootConfig); ok {
		root = cfg.DataRoot()
	}
	displayMode := wxapp.DisplayEmbedded
	if dc, ok := s.wxdesk.(wxAppDisplayConfig); ok {
		displayMode = dc.DisplayMode()
	}
	presets := wxdeskRootPresets(root)
	writeJSON(w, http.StatusOK, map[string]any{
		"root_dir":      root,
		"display_mode":  displayMode,
		"display_modes": wxdeskDisplayModeChoices(),
		"presets":       presets,
		"scan_presets":  wxdeskScanPresets(root),
	})
}

func (s *Server) wxdeskConfigSet(w http.ResponseWriter, r *http.Request) {
	if s.wxdesk == nil {
		writeErr(w, http.StatusNotImplemented, "自研小程序宿主未启用")
		return
	}
	var req struct {
		RootDir     *string `json:"root_dir"`
		DisplayMode *string `json:"display_mode"`
		WindowID    string  `json:"window_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	if req.DisplayMode != nil {
		if _, err := wxapp.NormalizeDisplayMode(*req.DisplayMode); err != nil {
			writeWxdeskDisplayModeError(w, err)
			return
		}
	}
	root := ""
	if req.RootDir != nil {
		cfg, ok := s.wxdesk.(wxAppRootConfig)
		if !ok {
			writeErr(w, http.StatusNotImplemented, "当前平台不支持设置小程序加载目录")
			return
		}
		if err := cfg.SetDataRoot(*req.RootDir); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		root = cfg.DataRoot()
	} else if cfg, ok := s.wxdesk.(wxAppRootConfig); ok {
		root = cfg.DataRoot()
	}

	displayMode := wxapp.DisplayEmbedded
	appliedWindows := 0
	if req.DisplayMode != nil {
		n, err := setWxdeskDisplayMode(s.wxdesk, *req.DisplayMode, strings.TrimSpace(req.WindowID))
		if err != nil {
			writeWxdeskDisplayModeError(w, err)
			return
		}
		appliedWindows = n
	}
	if dc, ok := s.wxdesk.(wxAppDisplayConfig); ok {
		displayMode = dc.DisplayMode()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"root_dir":        root,
		"display_mode":    displayMode,
		"display_modes":   wxdeskDisplayModeChoices(),
		"applied_windows": appliedWindows,
		"presets":         wxdeskRootPresets(root),
		"scan_presets":    wxdeskScanPresets(root),
	})
}

func (s *Server) wxdeskDisplayModeSet(w http.ResponseWriter, r *http.Request) {
	if s.wxdesk == nil {
		writeErr(w, http.StatusNotImplemented, "自研小程序宿主未启用")
		return
	}
	var req struct {
		DisplayMode string `json:"display_mode"`
		Mode        string `json:"mode"`
		WindowID    string `json:"window_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	mode := strings.TrimSpace(req.DisplayMode)
	if mode == "" {
		mode = strings.TrimSpace(req.Mode)
	}
	if mode == "" {
		writeErr(w, http.StatusBadRequest, "缺少 display_mode")
		return
	}
	normalized, err := wxapp.NormalizeDisplayMode(mode)
	if err != nil {
		writeWxdeskDisplayModeError(w, err)
		return
	}
	applied, err := setWxdeskDisplayMode(s.wxdesk, normalized, strings.TrimSpace(req.WindowID))
	if err != nil {
		writeWxdeskDisplayModeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"display_mode":    normalized,
		"applied_windows": applied,
		"window_id":       strings.TrimSpace(req.WindowID),
	})
}

func wxdeskRootPresets(current string) []map[string]string {
	seen := map[string]bool{}
	out := []map[string]string{}
	add := func(label, dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		clean := filepath.Clean(dir)
		key := strings.ToLower(clean)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, map[string]string{"label": label, "path": clean})
	}
	if current != "" {
		add("当前加载位置", current)
	}
	if cacheDir, err := os.UserCacheDir(); err == nil && cacheDir != "" {
		add("默认自研隔离目录 (LocalAppData)", filepath.Join(cacheDir, "capx", "wmpf-root"))
	}
	add("便携隔离目录 (D:\\wmpf_portable\\data)", `D:\wmpf_portable\data`)
	add("临时隔离目录 (Temp)", filepath.Join(os.TempDir(), "capx-wmpf-brokers", "custom"))
	return out
}

func wxdeskScanPresets(current string) []map[string]string {
	seen := map[string]bool{}
	out := []map[string]string{}
	add := func(label, dir string) {
		dir = strings.TrimSpace(dir)
		if dir == "" {
			return
		}
		clean := filepath.Clean(dir)
		key := strings.ToLower(clean)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, map[string]string{"label": label, "path": clean})
	}
	if appData := os.Getenv("APPDATA"); appData != "" {
		radium := filepath.Join(appData, "Tencent", "xwechat", "radium")
		if st, err := os.Stat(radium); err == nil && st.IsDir() {
			add("本机官方微信 xwechat radium 缓存（只读扫描）", radium)
		}
	}
	if current != "" {
		add("当前自研宿主目录", current)
	}
	if cacheDir, err := os.UserCacheDir(); err == nil && cacheDir != "" {
		add("默认自研目录 (LocalAppData)", filepath.Join(cacheDir, "capx", "wmpf-root"))
	}
	return out
}

type localAppletPkg struct {
	AppID     string `json:"app_id"`
	Name      string `json:"name,omitempty"`
	Version   string `json:"version,omitempty"`
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	Mtime     string `json:"mtime"`
	Encrypted bool   `json:"encrypted"`
	Source    string `json:"source,omitempty"`
}

// wxdeskLocalScan recursively scans a local directory or single .wxapkg file
// (defaulting to the configured self-hosted data root) and lists all discovered
// mini-program packages with app_id, title, encryption status, and size.
func (s *Server) wxdeskLocalScan(w http.ResponseWriter, r *http.Request) {
	dir := strings.TrimSpace(r.URL.Query().Get("dir"))
	if dir == "" {
		if s.wxdesk != nil {
			if cfg, ok := s.wxdesk.(wxAppRootConfig); ok {
				dir = cfg.DataRoot()
			}
		}
	}
	if dir == "" {
		dir = wxDetectRoot()
	}
	if dir == "" {
		writeErr(w, http.StatusBadRequest, "请指定要扫描的本地目录或 .wxapkg 文件路径")
		return
	}
	info, err := os.Stat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			writeJSON(w, http.StatusOK, map[string]any{"dir": dir, "count": 0, "packages": []localAppletPkg{}})
			return
		}
		writeErr(w, http.StatusBadRequest, "无法访问路径: "+err.Error())
		return
	}

	pkgs := []localAppletPkg{}
	inspectFile := func(full string, d fs.FileInfo) {
		if !strings.HasSuffix(strings.ToLower(full), ".wxapkg") {
			return
		}
		if d == nil || d.IsDir() || d.Size() <= 0 {
			return
		}
		appID := extractAppIDFromPath(full)
		ver := extractVersionFromPath(full, appID)
		encrypted := false
		name := ""
		if d.Size() < 24<<20 {
			if raw, err := os.ReadFile(full); err == nil {
				encrypted = bytes.HasPrefix(raw, []byte("V1MMWX"))
				if appID != "" && (strings.Contains(strings.ToUpper(filepath.Base(full)), "APP") || !encrypted) {
					if files, _, err := wxapkg.Process(appID, raw); err == nil {
						name = wxDeriveName(files)
					}
				}
			}
		}
		pkgs = append(pkgs, localAppletPkg{
			AppID:     appID,
			Name:      name,
			Version:   ver,
			Path:      full,
			Size:      d.Size(),
			Mtime:     d.ModTime().Format("2006-01-02 15:04:05"),
			Encrypted: encrypted,
		})
	}

	if !info.IsDir() {
		inspectFile(dir, info)
	} else {
		const maxPackages = 200
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if d.IsDir() {
				low := strings.ToLower(d.Name())
				if low == "cache" || low == "code cache" || low == "gpucache" || low == "publiclib" || low == "publiclibtmp" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(strings.ToLower(d.Name()), ".wxapkg") {
				return nil
			}
			if len(pkgs) >= maxPackages {
				return fs.SkipAll
			}
			if fi, err := d.Info(); err == nil {
				inspectFile(path, fi)
			}
			return nil
		})
	}

	sort.Slice(pkgs, func(i, j int) bool {
		if pkgs[i].Mtime != pkgs[j].Mtime {
			return pkgs[i].Mtime > pkgs[j].Mtime
		}
		return pkgs[i].Path < pkgs[j].Path
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"dir":      dir,
		"count":    len(pkgs),
		"packages": pkgs,
	})
}

func extractAppIDFromPath(path string) string {
	matches := reAppID.FindAllString(path, -1)
	if len(matches) == 0 {
		return ""
	}
	return matches[len(matches)-1]
}

func extractVersionFromPath(path, appID string) string {
	if appID == "" {
		return ""
	}
	parts := strings.Split(filepath.ToSlash(path), "/")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], appID) && !strings.HasSuffix(strings.ToLower(parts[i+1]), ".wxapkg") {
			return parts[i+1]
		}
	}
	return ""
}

func loadLocalWxapkg(path, appID string) ([]wxapkg.File, bool, string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, false, "", fmt.Errorf("path 不能为空")
	}
	if !strings.EqualFold(filepath.Ext(path), ".wxapkg") {
		return nil, false, "", fmt.Errorf("仅允许读取 .wxapkg 文件")
	}
	st, err := os.Stat(path)
	if err != nil {
		return nil, false, "", fmt.Errorf("读取本地文件失败: %w", err)
	}
	if !st.Mode().IsRegular() {
		return nil, false, "", fmt.Errorf("目标不是常规文件")
	}
	if st.Size() > 128<<20 {
		return nil, false, "", fmt.Errorf("wxapkg 文件过大（超过 128 MiB 上限）")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, "", fmt.Errorf("读取本地文件失败: %w", err)
	}
	if strings.TrimSpace(appID) == "" {
		appID = extractAppIDFromPath(path)
	}
	files, encrypted, err := wxapkg.Process(strings.TrimSpace(appID), raw)
	if err != nil {
		return nil, encrypted, appID, fmt.Errorf("解包失败（如为加密包请确认 app_id 正确）: %w", err)
	}
	return files, encrypted, appID, nil
}

// wxdeskLocalFiles decrypts and lists all member files inside a local .wxapkg
// package, along with derived title and page routes from app-config.json.
func (s *Server) wxdeskLocalFiles(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path  string `json:"path"`
		AppID string `json:"app_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil || strings.TrimSpace(req.Path) == "" {
		writeErr(w, http.StatusBadRequest, "path required")
		return
	}
	files, encrypted, appID, err := loadLocalWxapkg(req.Path, req.AppID)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	type entry struct {
		Name   string `json:"name"`
		Size   int    `json:"size"`
		IsText bool   `json:"is_text"`
	}
	list := make([]entry, 0, len(files))
	pages := []string{}
	for _, f := range files {
		cleanName := strings.TrimLeft(filepath.ToSlash(f.Name), "/")
		list = append(list, entry{
			Name:   cleanName,
			Size:   len(f.Data),
			IsText: wxIsTextName(cleanName),
		})
		if cleanName == "app-config.json" {
			var cfg struct {
				Pages []string `json:"pages"`
			}
			if json.Unmarshal(f.Data, &cfg) == nil && len(cfg.Pages) > 0 {
				pages = cfg.Pages
			}
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	writeJSON(w, http.StatusOK, map[string]any{
		"path":      req.Path,
		"app_id":    appID,
		"name":      wxDeriveName(files),
		"encrypted": encrypted,
		"pages":     pages,
		"count":     len(list),
		"files":     list,
	})
}

// wxdeskLocalRead returns the decrypted text content of a single file inside
// a local .wxapkg bundle.
func (s *Server) wxdeskLocalRead(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path  string `json:"path"`
		AppID string `json:"app_id"`
		File  string `json:"file"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req); err != nil || strings.TrimSpace(req.Path) == "" || strings.TrimSpace(req.File) == "" {
		writeErr(w, http.StatusBadRequest, "path and file required")
		return
	}
	files, encrypted, appID, err := loadLocalWxapkg(req.Path, req.AppID)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	want := strings.TrimLeft(filepath.ToSlash(strings.TrimSpace(req.File)), "/")
	for _, f := range files {
		name := strings.TrimLeft(filepath.ToSlash(f.Name), "/")
		if name != want {
			continue
		}
		const maxRead = 512 << 10
		truncated := false
		data := f.Data
		if len(data) > maxRead {
			data = data[:maxRead]
			truncated = true
		}
		isText := utf8.Valid(data) || wxIsTextName(name)
		content := ""
		if isText {
			content = string(data)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"path":      req.Path,
			"app_id":    appID,
			"file":      name,
			"size":      len(f.Data),
			"encrypted": encrypted,
			"is_text":   isText,
			"truncated": truncated,
			"content":   content,
		})
		return
	}
	writeErr(w, http.StatusNotFound, "包内未找到文件: "+want)
}
