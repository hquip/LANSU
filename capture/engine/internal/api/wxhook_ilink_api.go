package api

import (
	"encoding/json"
	"net/http"
)

// wxhookILinkEnable starts the iLink bring-up inside a self-hosted WMPF host.
//
// Body: {"pid":0,"app_id":"wx...","runtime_dir":"..."}
//
// pid 0 targets the instance this daemon launched, so a request never silently
// patches the official WeChat client by accident.
func (s *Server) wxhookILinkEnable(w http.ResponseWriter, r *http.Request) {
	if s.wxhook == nil {
		writeErr(w, http.StatusNotImplemented, "wxhook disabled")
		return
	}
	var req struct {
		PID        uint32 `json:"pid"`
		AppID      string `json:"app_id"`
		RuntimeDir string `json:"runtime_dir"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid JSON body")
			return
		}
	}
	if req.PID == 0 {
		req.PID = s.selfHostedHostPID()
	}
	res, err := s.wxhook.ILinkEnable(req.PID, req.AppID, req.RuntimeDir)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// wxhookILinkStatus reports the per-session bring-up phase.
func (s *Server) wxhookILinkStatus(w http.ResponseWriter, r *http.Request) {
	if s.wxhook == nil {
		writeJSON(w, http.StatusOK, map[string]any{"available": false, "sessions": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, s.wxhook.ILinkStatus())
}
