package api

import (
	"encoding/json"
	"net/http"

	"lansu/captureengine/internal/wxhost"
)

// wxhookGateStatus reports the offline encrypt-gate scan of every discovered
// runtime plus which pids currently carry the live patch.
func (s *Server) wxhookGateStatus(w http.ResponseWriter, r *http.Request) {
	if s.wxhook == nil {
		writeJSON(w, http.StatusOK, map[string]any{"available": false, "runtimes": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, s.wxhook.GateStatus())
}

// wxhookGateScan re-scans one runtime binary on demand.
// Query: runtime_dir (defaults to the best discovered runtime).
func (s *Server) wxhookGateScan(w http.ResponseWriter, r *http.Request) {
	dir := r.URL.Query().Get("runtime_dir")
	if dir == "" {
		runtimes := wxhost.Discover()
		if len(runtimes) == 0 {
			writeErr(w, http.StatusNotFound, "未找到 WMPF 运行时")
			return
		}
		dir = runtimes[0].RuntimeDir
	}
	rep, err := wxhost.ScanEncryptGate(dir + `\flue.dll`)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// wxhookGateEnable injects the encrypt-gate bypass into a WMPF process.
// Body: {"pid": 0} (0 targets this daemon's own host instance when one is
// running, so a request never silently patches the official WeChat client).
func (s *Server) wxhookGateEnable(w http.ResponseWriter, r *http.Request) {
	if s.wxhook == nil {
		writeErr(w, http.StatusNotImplemented, "wxhook disabled")
		return
	}
	var req struct {
		PID uint32 `json:"pid"`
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
	res, err := s.wxhook.GateEnable(req.PID)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// selfHostedHostPID returns the pid of a live instance this daemon launched, or
// 0 when none is running. Falling back to 0 keeps the legacy behaviour of
// letting wxhook pick the main WMPF host, but only when nothing of ours exists.
func (s *Server) selfHostedHostPID() uint32 {
	if s.wxdesk == nil {
		return 0
	}
	windows, err := s.wxdesk.Windows()
	if err != nil {
		return 0
	}
	for _, window := range windows {
		if window.Running && window.PID != 0 {
			return window.PID
		}
	}
	return 0
}

// wxhookGateDisable detaches every gate session.
func (s *Server) wxhookGateDisable(w http.ResponseWriter, r *http.Request) {
	if s.wxhook == nil {
		writeErr(w, http.StatusNotImplemented, "wxhook disabled")
		return
	}
	res, err := s.wxhook.GateDisable()
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
