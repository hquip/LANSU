//go:build windows

package api

// Account (公众号) shell endpoints.
//
// The account side does not use WMPF at all: mp.weixin.qq.com is a normal HTTPS
// site, so a Chromium shell with its own profile is enough. These endpoints start
// and observe that shell.

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"lansu/captureengine/internal/mp"
	"lansu/captureengine/internal/setup"
)

// SetMPHost wires the account shell manager.
func (s *Server) SetMPHost(m *mp.Manager) {
	s.mpHost = m
}

func (s *Server) mpReady(w http.ResponseWriter) bool {
	if s.mpHost == nil {
		writeErr(w, http.StatusNotImplemented, "公众号壳未启用")
		return false
	}
	return true
}

// mpShels lists the Chromium hosts available on this machine.
func (s *Server) mpShells(w http.ResponseWriter, r *http.Request) {
	shells := mp.FindShells()
	writeJSON(w, http.StatusOK, map[string]any{
		"shells":      shells,
		"count":       len(shells),
		"user_agent":  mp.IPhoneUA,
		"home":        mp.HomeURL,
		"note":        "公众号不需要 WMPF：mp.weixin.qq.com 是普通 HTTPS 站点，自建 Chromium 壳 + 独立 profile 即可",
	})
}

type mpOpenReq struct {
	ID          string   `json:"id"`
	ShellExe    string   `json:"shell_exe"`
	UserDataDir string   `json:"user_data_dir"`
	URL         string   `json:"url"`
	UserAgent   string   `json:"user_agent"`
	ExtraArgs   []string `json:"extra_args"`
	Visible     bool     `json:"visible"`
	Capture     bool     `json:"capture"`
	ProxyAddr   string   `json:"proxy_addr"`
	DevTools    bool     `json:"devtools"`
	Restart     bool     `json:"restart"`
}

// mpOpen starts one account shell.
func (s *Server) mpOpen(w http.ResponseWriter, r *http.Request) {
	if !s.mpReady(w) {
		return
	}
	var req mpOpenReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		id = "mp1"
	}
	if req.Restart {
		if cur, ok := s.mpHost.Get(id); ok && cur.Running {
			_ = s.mpHost.Stop(id)
		}
	}
	extra := append([]string(nil), req.ExtraArgs...)
	proxyAddr := strings.TrimSpace(req.ProxyAddr)
	if req.Capture && proxyAddr == "" && s.proxy != nil {
		running, addr := s.proxy.Status()
		if !running {
			if err := s.proxy.Start("127.0.0.1:18080"); err != nil {
				_ = s.proxy.Start("127.0.0.1:0")
			}
			running, addr = s.proxy.Status()
		}
		if running && addr != "" {
			proxyAddr = addr
		}
	}
	if proxyAddr != "" {
		p := proxyAddr
		if !strings.Contains(p, "://") {
			p = "http://" + p
		}
		extra = append(extra,
			"--proxy-server="+p,
			"--proxy-bypass-list=<-loopback>",
		)
		pem, _ := s.setupCABytes()
		if len(pem) == 0 || !setup.Snapshot(pem, proxyAddr).CAInstalled {
			extra = append(extra, "--ignore-certificate-errors")
		}
	}
	if req.DevTools {
		extra = append(extra, "--auto-open-devtools-for-tabs")
	}
	opts := mp.Options{
		ShellExe:    req.ShellExe,
		UserDataDir: req.UserDataDir,
		URL:         req.URL,
		UserAgent:   req.UserAgent,
		ExtraArgs:   extra,
		Visible:     req.Visible,
	}
	if opts.UserDataDir == "" {
		opts.UserDataDir = filepath.Join(os.Getenv("LOCALAPPDATA"), "capx", "mp", id)
	}
	st, err := s.mpHost.Launch(id, opts)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"instance": st, "proxy_addr": proxyAddr})
}

// mpList returns every shell.
func (s *Server) mpList(w http.ResponseWriter, r *http.Request) {
	if !s.mpReady(w) {
		return
	}
	list := s.mpHost.List()
	writeJSON(w, http.StatusOK, map[string]any{"instances": list, "count": len(list)})
}

// mpStatus returns one shell.
func (s *Server) mpStatus(w http.ResponseWriter, r *http.Request) {
	if !s.mpReady(w) {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id == "" {
		writeErr(w, http.StatusBadRequest, "id required")
		return
	}
	st, ok := s.mpHost.Get(id)
	if !ok {
		writeErr(w, http.StatusNotFound, "unknown instance: "+id)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// mpStop closes one shell.
func (s *Server) mpStop(w http.ResponseWriter, r *http.Request) {
	if !s.mpReady(w) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	if req.ID == "" {
		req.ID = r.URL.Query().Get("id")
	}
	if req.ID == "" {
		writeErr(w, http.StatusBadRequest, "id required")
		return
	}
	if err := s.mpHost.Stop(req.ID); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stopped": req.ID})
}

// mpStopAll closes every shell.
func (s *Server) mpStopAll(w http.ResponseWriter, r *http.Request) {
	if !s.mpReady(w) {
		return
	}
	s.mpHost.StopAll()
	writeJSON(w, http.StatusOK, map[string]any{"stopped": "all"})
}
