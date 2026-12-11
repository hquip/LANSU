package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"lansu/captureengine/internal/export"
	"lansu/captureengine/internal/model"
	"lansu/captureengine/internal/proxy"
	"lansu/captureengine/internal/store"
)

func (s *Server) filteredHTTPForExport(r *http.Request) ([]*model.HTTPTx, error) {
	f := s.httpFilterFromRequest(r)
	q := r.URL.Query()
	regexMode := strings.ToLower(strings.TrimSpace(q.Get("regex")))
	useRegex := (regexMode == "1" || regexMode == "true") && f.Query != ""
	rawRegex := ""
	if useRegex {
		rawRegex = f.Query
		f.Query = ""
	}
	txs, _, disk, err := s.st.QueryHTTPPage(store.HTTPQuery{
		Filter:  f,
		Limit:   0,
		Offset:  0,
		Summary: false,
	})
	if err != nil {
		return nil, err
	}
	if !disk {
		txs = s.st.FilterHTTPTx(f)
	}
	if useRegex {
		re, err := regexp.Compile("(?i)" + rawRegex)
		if err != nil {
			return nil, fmt.Errorf("bad regex: %w", err)
		}
		out := txs[:0]
		for _, tx := range txs {
			if re.MatchString(tx.URL) || re.MatchString(tx.Host) || re.MatchString(tx.Path) ||
				re.MatchString(tx.Method) || re.MatchString(tx.MIME) || re.MatchString(tx.Note) ||
				re.MatchString(tx.ReqRaw) || re.MatchString(tx.RespRaw) {
				out = append(out, tx)
			}
		}
		txs = out
	}
	return txs, nil
}

// exportHTTPHar streams the captured HTTP history as a HAR 1.2 document. It
// honours the full set of filter query params from GET /api/http and reads the
// complete matching set from SQLite disk history when enabled.
func (s *Server) exportHTTPHar(w http.ResponseWriter, r *http.Request) {
	txs, err := s.filteredHTTPForExport(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	b, err := export.HAR(txs)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="capx-history.har"`)
	_, _ = w.Write(b)
}

// exportHTTPCurl returns a "Copy as curl" command line for a single captured
// transaction identified by its numeric id.
func (s *Server) exportHTTPCurl(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad tx id")
		return
	}
	tx, ok := s.st.GetHTTPTx(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "transaction not found")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(export.Curl(tx)))
}

// exportPCAP streams retained raw packets as a libpcap (.pcap) or pcapng
// (.pcapng) file. Query params: capture (filter to one capture id; empty =
// all) and format ("pcap"|"pcapng", default pcap). The link type is taken from
// the capture so Wireshark parses frames correctly.
func (s *Server) exportPCAP(w http.ResponseWriter, r *http.Request) {
	captureID := r.URL.Query().Get("capture")
	packets := s.st.ListPackets(captureID)
	if len(packets) == 0 {
		writeErr(w, http.StatusNotFound, "no packets retained (capture with -tags pcap, or wrong capture id)")
		return
	}
	linkType := s.st.CaptureLinkTypeForExport(captureID)
	if linkType == 0 {
		linkType = export.LinkEthernet
	}

	if r.URL.Query().Get("format") == "pcapng" {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="capx.pcapng"`)
		if err := export.WritePCAPNG(w, packets, linkType); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", `attachment; filename="capx.pcap"`)
	if err := export.WritePCAP(w, packets, linkType); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

type intruderExportReq struct {
	Results []proxy.IntruderResult `json:"results"`
}

// exportIntruderCSV renders posted Intruder results as a downloadable CSV. The
// client posts the results it already received from /api/intruder/run, so the
// attack is not re-executed.
func (s *Server) exportIntruderCSV(w http.ResponseWriter, r *http.Request) {
	var req intruderExportReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	b, err := export.IntruderCSV(req.Results)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="capx-intruder.csv"`)
	_, _ = w.Write(b)
}

func defaultExportDir() (string, error) {
	if custom := strings.TrimSpace(os.Getenv("CAPX_EXPORT_DIR")); custom != "" {
		if err := os.MkdirAll(custom, 0o755); err != nil {
			return "", err
		}
		return filepath.Clean(custom), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		dir := filepath.Join(os.TempDir(), "capx-exports")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", err
		}
		return dir, nil
	}
	downloads := filepath.Join(home, "Downloads")
	base := home
	if st, err := os.Stat(downloads); err == nil && st.IsDir() {
		base = downloads
	}
	dir := filepath.Join(base, "capx-exports")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	return dir, nil
}

func sanitizeExportFilename(name, fallbackExt string) string {
	base := filepath.Base(strings.TrimSpace(name))
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		base = "capx-export-" + time.Now().Format("20060102-150405") + fallbackExt
	}
	var b strings.Builder
	for _, r := range base {
		if strings.ContainsRune(`<>:"/\|?*`, r) || r < 0x20 {
			b.WriteByte('_')
		} else {
			b.WriteRune(r)
		}
	}
	out := strings.TrimSpace(b.String())
	if out == "" || out == "." || out == ".." {
		out = "capx-export-" + time.Now().Format("20060102-150405") + fallbackExt
	}
	if fallbackExt != "" && filepath.Ext(out) == "" {
		out += fallbackExt
	}
	return out
}

func (s *Server) recordExportedFile(path string) {
	clean := filepath.Clean(path)
	s.exportMu.Lock()
	if s.exportedFiles == nil {
		s.exportedFiles = make(map[string]struct{})
	}
	s.exportedFiles[clean] = struct{}{}
	s.exportMu.Unlock()
}

func (s *Server) canRevealExportPath(path string) (string, bool) {
	clean := filepath.Clean(strings.TrimSpace(path))
	if clean == "" || !filepath.IsAbs(clean) {
		return "", false
	}
	s.exportMu.Lock()
	_, known := s.exportedFiles[clean]
	s.exportMu.Unlock()
	if known {
		if _, err := os.Stat(clean); err == nil {
			return clean, true
		}
		return "", false
	}
	dir, err := defaultExportDir()
	if err != nil {
		return "", false
	}
	rel, err := filepath.Rel(dir, clean)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "", false
	}
	if _, err := os.Stat(clean); err != nil {
		return "", false
	}
	return clean, true
}

// exportSave writes an exported artifact directly into <Downloads>/capx-exports
// and returns the exact path, byte size, and record count so chromeless desktop
// windows can display where the file landed and open it in Explorer.
func (s *Server) exportSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind      string                 `json:"kind"` // har | pcap | pcapng | markdown | raw | snapshot | project | keylog | csv
		Filename  string                 `json:"filename"`
		Query     string                 `json:"query"`
		CaptureID string                 `json:"capture_id"`
		Content   string                 `json:"content"`
		Results   []proxy.IntruderResult `json:"results,omitempty"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	dir, err := defaultExportDir()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "prepare export dir: "+err.Error())
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	stamp := time.Now().Format("20060102-150405")

	var data []byte
	var count int
	var filename string

	switch kind {
	case "har":
		qs := strings.TrimPrefix(strings.TrimSpace(req.Query), "?")
		synReq := r.Clone(r.Context())
		u := *r.URL
		u.RawQuery = qs
		synReq.URL = &u
		txs, err := s.filteredHTTPForExport(synReq)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		data, err = export.HAR(txs)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		count = len(txs)
		if strings.TrimSpace(req.Filename) == "" {
			filename = fmt.Sprintf("capx-history-%s.har", stamp)
		} else {
			filename = sanitizeExportFilename(req.Filename, ".har")
		}
	case "pcap", "pcapng":
		captureID := strings.TrimSpace(req.CaptureID)
		if captureID == "" && req.Query != "" {
			if vals, err := url.ParseQuery(strings.TrimPrefix(req.Query, "?")); err == nil {
				captureID = vals.Get("capture")
			}
		}
		packets := s.st.ListPackets(captureID)
		if len(packets) == 0 {
			writeErr(w, http.StatusNotFound, "没有可导出的底层抓包数据（请先在「客户端抓包」启动网卡抓包）")
			return
		}
		linkType := s.st.CaptureLinkTypeForExport(captureID)
		if linkType == 0 {
			linkType = export.LinkEthernet
		}
		var buf bytes.Buffer
		if kind == "pcapng" {
			err = export.WritePCAPNG(&buf, packets, linkType)
		} else {
			err = export.WritePCAP(&buf, packets, linkType)
		}
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		data = buf.Bytes()
		count = len(packets)
		ext := "." + kind
		if strings.TrimSpace(req.Filename) == "" {
			filename = fmt.Sprintf("capx-%s%s", stamp, ext)
		} else {
			filename = sanitizeExportFilename(req.Filename, ext)
		}
	case "snapshot":
		snap := projectSnapshot{
			Version:    1,
			ExportedAt: time.Now().UTC(),
			UIState:    s.exportUIState(),
		}
		if s.proxy != nil {
			cfg := s.proxy.ExportConfig()
			snap.Config = &cfg
		}
		txs, _, disk, err := s.st.QueryHTTPPage(store.HTTPQuery{Limit: 0, Offset: 0, Summary: false})
		if err != nil || !disk {
			txs = s.st.ListHTTPTx("")
		}
		snap.HTTP = txs
		count = len(txs)
		data, err = json.MarshalIndent(snap, "", "  ")
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if strings.TrimSpace(req.Filename) == "" {
			filename = fmt.Sprintf("capx-snapshot-%s.capx.json", stamp)
		} else {
			filename = sanitizeExportFilename(req.Filename, ".json")
		}
	case "project":
		b := projectBundle{Version: projectBundleVersion, UIState: s.exportUIState()}
		if s.proxy != nil {
			cfg := s.proxy.ExportConfig()
			b.Proxy = &cfg
		}
		if s.inline != nil {
			b.Inline = s.inline.Engine().List()
		}
		if s.script != nil {
			b.Scripts = s.script.Export()
		}
		s.addrs.mu.Lock()
		b.AddrList = s.addrs.sorted()
		s.addrs.mu.Unlock()
		data, err = json.MarshalIndent(b, "", "  ")
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if strings.TrimSpace(req.Filename) == "" {
			filename = fmt.Sprintf("capx-project-%s.json", stamp)
		} else {
			filename = sanitizeExportFilename(req.Filename, ".json")
		}
	case "keylog":
		lines := s.st.Keylog()
		count = len(lines)
		data = []byte(strings.Join(lines, "\n") + "\n")
		if strings.TrimSpace(req.Filename) == "" {
			filename = fmt.Sprintf("capx-sslkeylog-%s.log", stamp)
		} else {
			filename = sanitizeExportFilename(req.Filename, ".log")
		}
	case "csv":
		if len(req.Results) > 0 {
			data, err = export.IntruderCSV(req.Results)
			if err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			count = len(req.Results)
		} else {
			data = []byte(req.Content)
		}
		if strings.TrimSpace(req.Filename) == "" {
			filename = fmt.Sprintf("capx-intruder-%s.csv", stamp)
		} else {
			filename = sanitizeExportFilename(req.Filename, ".csv")
		}
	case "markdown", "md":
		data = []byte(req.Content)
		if strings.TrimSpace(req.Filename) == "" {
			filename = fmt.Sprintf("capx-evidence-%s.md", stamp)
		} else {
			filename = sanitizeExportFilename(req.Filename, ".md")
		}
	case "raw", "http", "txt":
		data = []byte(req.Content)
		if strings.TrimSpace(req.Filename) == "" {
			filename = fmt.Sprintf("capx-export-%s.txt", stamp)
		} else {
			filename = sanitizeExportFilename(req.Filename, ".txt")
		}
	default:
		writeErr(w, http.StatusBadRequest, "unsupported export kind: "+kind)
		return
	}

	target := filepath.Join(dir, filename)
	if _, err := os.Stat(target); err == nil {
		ext := filepath.Ext(filename)
		stem := strings.TrimSuffix(filename, ext)
		target = filepath.Join(dir, fmt.Sprintf("%s-%d%s", stem, time.Now().UnixMilli()%100000, ext))
		filename = filepath.Base(target)
	}
	if err := os.WriteFile(target, data, 0o644); err != nil {
		writeErr(w, http.StatusInternalServerError, "write export file: "+err.Error())
		return
	}
	s.recordExportedFile(target)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"path":     target,
		"dir":      dir,
		"filename": filename,
		"bytes":    len(data),
		"count":    count,
	})
}

// exportReveal opens the OS file manager highlighting a file previously saved
// by Capx exportSave (or residing inside the capx-exports directory).
func (s *Server) exportReveal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	target, ok := s.canRevealExportPath(req.Path)
	if !ok {
		writeErr(w, http.StatusForbidden, "只能打开 Capx 导出目录中的文件")
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("explorer.exe", "/select,"+target)
	case "darwin":
		cmd = exec.Command("open", "-R", target)
	default:
		cmd = exec.Command("xdg-open", filepath.Dir(target))
	}
	if err := cmd.Start(); err != nil {
		writeErr(w, http.StatusInternalServerError, "打开文件位置失败: "+err.Error())
		return
	}
	go func() { _ = cmd.Wait() }()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": target})
}
