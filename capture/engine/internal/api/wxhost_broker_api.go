//go:build windows

package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"lansu/captureengine/internal/wxhost"
)

type wxhostBrokerStartReq struct {
	ID         string `json:"id"`
	Binary     string `json:"binary"`
	RuntimeDir string `json:"runtime_dir"`
	RootDir    string `json:"root_dir"`
	ProductID  int    `json:"product_id"`
	LoginUin   string `json:"login_uin"`
	LoginUser  string `json:"login_user"`
}

func (s *Server) wxhostBrokerStart(w http.ResponseWriter, r *http.Request) {
	if !s.wxhostReady(w) {
		return
	}
	var req wxhostBrokerStartReq
	if r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid body")
			return
		}
	}
	st, err := s.wxhost.BrokerStart(req.ID, wxhost.BrokerOptions{
		Binary:     req.Binary,
		RuntimeDir: req.RuntimeDir,
		RootDir:    req.RootDir,
		ProductID:  req.ProductID,
		LoginUin:   req.LoginUin,
		LoginUser:  req.LoginUser,
	})
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"broker": st})
}

func (s *Server) wxhostBrokerStatus(w http.ResponseWriter, r *http.Request) {
	if !s.wxhostReady(w) {
		return
	}
	id := strings.TrimSpace(r.URL.Query().Get("id"))
	if id != "" {
		st, ok := s.wxhost.BrokerGet(id)
		if !ok {
			writeErr(w, http.StatusNotFound, "unknown broker: "+id)
			return
		}
		writeJSON(w, http.StatusOK, st)
		return
	}
	list := s.wxhost.BrokerList()
	writeJSON(w, http.StatusOK, map[string]any{"brokers": list, "count": len(list)})
}

func (s *Server) wxhostBrokerLaunchApplet(w http.ResponseWriter, r *http.Request) {
	if !s.wxhostReady(w) {
		return
	}
	var req struct {
		ID          string `json:"id"`
		AppID       string `json:"app_id"`
		EntryPath   string `json:"entry_path"`
		ConfigB64   string `json:"config_b64"`
		UseEnvelope bool   `json:"use_envelope"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	if strings.TrimSpace(req.AppID) == "" {
		writeErr(w, http.StatusBadRequest, "app_id required")
		return
	}
	cfgB64 := strings.TrimSpace(req.ConfigB64)
	if cfgB64 == "" && req.UseEnvelope {
		if s.wxauth == nil {
			writeErr(w, http.StatusConflict, "独立微信扫码认证未启用，无法签发启动信封")
			return
		}
		env, err := s.wxauth.MintLaunchConfig(r.Context(), req.AppID, req.EntryPath)
		if err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		cfgB64 = env.ConfigB64
	}
	res, err := s.wxhost.BrokerLaunchApplet(req.ID, req.AppID, req.EntryPath, cfgB64)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) wxhostBrokerLogin(w http.ResponseWriter, r *http.Request) {
	if !s.wxhostReady(w) {
		return
	}
	var req struct {
		ID          string `json:"id"`
		Mode        string `json:"mode"`
		Uin         string `json:"uin"`
		Username    string `json:"username"`
		LoginBuffer string `json:"login_buffer"`
		Refresh     bool   `json:"refresh"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	loginBuf := strings.TrimSpace(req.LoginBuffer)
	if strings.EqualFold(strings.TrimSpace(req.Mode), "third_app_login") && loginBuf == "" {
		if s.wxauth == nil {
			writeErr(w, http.StatusConflict, "未提供 login_buffer 且独立微信扫码认证未启用")
			return
		}
		lb, _, err := s.wxauth.EnsureLoginBuffer(r.Context(), req.Refresh)
		if err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		loginBuf = lb
	}
	res, err := s.wxhost.BrokerLogin(req.ID, wxhost.BrokerLoginReq{
		Mode:        req.Mode,
		Uin:         req.Uin,
		Username:    req.Username,
		LoginBuffer: loginBuf,
	})
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) wxhostBrokerCommand(w http.ResponseWriter, r *http.Request) {
	if !s.wxhostReady(w) {
		return
	}
	var req struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		TaskID  uint32 `json:"task_id"`
		Payload string `json:"payload"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid body")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeErr(w, http.StatusBadRequest, "name required")
		return
	}
	res, err := s.wxhost.BrokerCommand(req.ID, req.Name, req.TaskID, req.Payload)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) wxhostBrokerStop(w http.ResponseWriter, r *http.Request) {
	if !s.wxhostReady(w) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	if req.ID == "" {
		req.ID = r.URL.Query().Get("id")
	}
	if strings.TrimSpace(req.ID) == "" {
		s.wxhost.BrokerStopAll()
		writeJSON(w, http.StatusOK, map[string]any{"stopped": "all"})
		return
	}
	if err := s.wxhost.BrokerStop(req.ID); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"stopped": req.ID})
}
