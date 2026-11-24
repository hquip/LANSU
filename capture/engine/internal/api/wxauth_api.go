package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"lansu/captureengine/internal/wxauth"
)

// SetWxAuth attaches the standalone WeChat PCSDK QR authentication manager.
func (s *Server) SetWxAuth(auth *wxauth.Manager) {
	s.wxauth = auth
}

func (s *Server) wxauthReady(w http.ResponseWriter) bool {
	if s.wxauth == nil {
		writeErr(w, http.StatusNotImplemented, "独立微信扫码认证未启用")
		return false
	}
	return true
}

func (s *Server) wxhostAuthStatus(w http.ResponseWriter, r *http.Request) {
	if !s.wxauthReady(w) {
		return
	}
	writeJSON(w, http.StatusOK, s.wxauth.Status())
}

func (s *Server) wxhostAuthQR(w http.ResponseWriter, r *http.Request) {
	if !s.wxauthReady(w) {
		return
	}
	res, err := s.wxauth.StartQR(r.Context())
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) wxhostAuthQRImage(w http.ResponseWriter, r *http.Request) {
	if !s.wxauthReady(w) {
		return
	}
	sessionID := strings.TrimSpace(r.URL.Query().Get("session_id"))
	if sessionID == "" {
		writeErr(w, http.StatusBadRequest, "session_id required")
		return
	}
	data, err := s.wxauth.QRImage(sessionID)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	w.Header().Set("Content-Type", http.DetectContentType(data))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(data)
}

func (s *Server) wxhostAuthPoll(w http.ResponseWriter, r *http.Request) {
	if !s.wxauthReady(w) {
		return
	}
	var req struct {
		SessionID string `json:"session_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || strings.TrimSpace(req.SessionID) == "" {
		writeErr(w, http.StatusBadRequest, "session_id required")
		return
	}
	res, err := s.wxauth.PollQR(r.Context(), req.SessionID)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) wxhostAuthLogout(w http.ResponseWriter, r *http.Request) {
	if !s.wxauthReady(w) {
		return
	}
	if err := s.wxauth.Logout(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logged_out": true})
}

func (s *Server) wxhostAuthMint(w http.ResponseWriter, r *http.Request) {
	if !s.wxauthReady(w) {
		return
	}
	var req struct {
		AppID     string `json:"app_id"`
		EntryPath string `json:"entry_path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req); err != nil || strings.TrimSpace(req.AppID) == "" {
		writeErr(w, http.StatusBadRequest, "app_id required")
		return
	}
	res, err := s.wxauth.MintLaunchConfig(r.Context(), req.AppID, req.EntryPath)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
