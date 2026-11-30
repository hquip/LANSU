//go:build !windows

package api

import (
	"net/http"

	"lansu/captureengine/internal/mp"
)

func (s *Server) SetMPHost(m *mp.Manager) {
	s.mpHost = m
}

func (s *Server) mpShells(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"shells":     []mp.Shell{},
		"count":      0,
		"user_agent": mp.IPhoneUA,
		"home":       mp.HomeURL,
		"note":       "公众号独立壳仅支持 Windows 环境",
	})
}

func (s *Server) mpOpen(w http.ResponseWriter, _ *http.Request) {
	writeErr(w, http.StatusNotImplemented, "公众号壳仅支持 Windows")
}

func (s *Server) mpList(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"instances": []mp.InstanceStatus{}, "count": 0})
}

func (s *Server) mpStatus(w http.ResponseWriter, _ *http.Request) {
	writeErr(w, http.StatusNotImplemented, "公众号壳仅支持 Windows")
}

func (s *Server) mpStop(w http.ResponseWriter, _ *http.Request) {
	writeErr(w, http.StatusNotImplemented, "公众号壳仅支持 Windows")
}

func (s *Server) mpStopAll(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"stopped": "all"})
}
