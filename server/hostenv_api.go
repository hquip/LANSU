package server

import (
	"net/http"
	"runtime"
	"strings"

	"lansu/hosttools"
	"lansu/proxyprobe"
)

const settingHostInstallProxy = "hostenv_install_proxy"

func (s *Server) hostenvStatus(w http.ResponseWriter, r *http.Request) {
	tools := hosttools.Inspect(r.Context())
	canInstall, reason := hosttools.CanSelfInstall()
	installedCount := 0
	for _, t := range tools {
		if t.Installed {
			installedCount++
		}
	}
	categories := make([]map[string]string, 0, len(hosttools.CategoryOrder))
	for _, c := range hosttools.CategoryOrder {
		categories = append(categories, map[string]string{
			"key":   string(c),
			"label": hosttools.CategoryLabel(c),
		})
	}
	writeJSON(w, 200, map[string]any{
		"os":              runtime.GOOS,
		"arch":            runtime.GOARCH,
		"pkg_mgr":         hosttools.DetectPkgMgr(),
		"can_install":     canInstall,
		"install_reason":  reason,
		"install_proxy":   s.settingValueOr(settingHostInstallProxy, ""),
		"installed_count": installedCount,
		"total_count":     len(tools),
		"categories":      categories,
		"tools":           tools,
	})
}

func (s *Server) hostenvInstall(w http.ResponseWriter, r *http.Request) {
	if s.hostRunner == nil {
		writeErr(w, 503, "宿主安装器未初始化")
		return
	}
	var req struct {
		ID    string `json:"id"`
		Proxy string `json:"proxy"`
	}
	if err := decode(r, &req); err != nil || strings.TrimSpace(req.ID) == "" {
		writeErr(w, 400, "缺少工具 id")
		return
	}
	proxy := strings.TrimSpace(req.Proxy)
	if proxy == "" {
		proxy = s.settingValueOr(settingHostInstallProxy, "")
	}
	job, err := s.hostRunner.Start(r.Context(), []string{req.ID}, proxy)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"job": job})
}

func (s *Server) hostenvInstallBatch(w http.ResponseWriter, r *http.Request) {
	if s.hostRunner == nil {
		writeErr(w, 503, "宿主安装器未初始化")
		return
	}
	var req struct {
		IDs   []string `json:"ids"`
		Proxy string   `json:"proxy"`
	}
	if err := decode(r, &req); err != nil || len(req.IDs) == 0 {
		writeErr(w, 400, "缺少待安装工具列表 ids")
		return
	}
	proxy := strings.TrimSpace(req.Proxy)
	if proxy == "" {
		proxy = s.settingValueOr(settingHostInstallProxy, "")
	}
	job, err := s.hostRunner.Start(r.Context(), req.IDs, proxy)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"job": job})
}

func (s *Server) hostenvJob(w http.ResponseWriter, r *http.Request) {
	if s.hostRunner == nil {
		writeErr(w, 503, "宿主安装器未初始化")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	job, ok := s.hostRunner.Get(id)
	if !ok {
		writeErr(w, 404, "安装任务不存在")
		return
	}
	writeJSON(w, 200, map[string]any{"job": job})
}

func (s *Server) hostenvCancel(w http.ResponseWriter, r *http.Request) {
	if s.hostRunner == nil {
		writeErr(w, 503, "宿主安装器未初始化")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	cancelled := s.hostRunner.Cancel(id)
	writeJSON(w, 200, map[string]any{"cancelled": cancelled})
}

func (s *Server) hostenvProxyCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Proxy string `json:"proxy"`
	}
	_ = decode(r, &req)
	res := hosttools.CheckInstallProxy(r.Context(), req.Proxy)
	writeJSON(w, 200, res)
}

func (s *Server) hostenvSaveInstallProxy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Proxy string `json:"proxy"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	norm := proxyprobe.Normalize(req.Proxy)
	validated, err := proxyprobe.Validate(norm)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := pg.SetSetting(settingHostInstallProxy, validated); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "install_proxy": validated})
}
