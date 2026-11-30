//go:build !windows

package api

import (
	"net/http"

	"lansu/captureengine/internal/wxhost"
)

func (s *Server) SetWxHost(m *wxhost.Manager) {
	s.wxhost = m
}

func wxhostUnsupported(w http.ResponseWriter, _ *http.Request) {
	writeErr(w, http.StatusNotImplemented, "WMPF 独立宿主仅支持 Windows")
}

func (s *Server) wxhostEnvironment(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"supported": false,
		"note":      "WMPF 独立宿主仅支持 Windows",
	})
}

func (s *Server) wxhostRuntimes(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"runtimes": []any{}})
}

func (s *Server) wxhostMarkers(w http.ResponseWriter, r *http.Request)     { wxhostUnsupported(w, r) }
func (s *Server) wxhostShim(w http.ResponseWriter, r *http.Request)        { wxhostUnsupported(w, r) }
func (s *Server) wxshimProbe(w http.ResponseWriter, r *http.Request)       { wxhostUnsupported(w, r) }
func (s *Server) wxshimRun(w http.ResponseWriter, r *http.Request)         { wxhostUnsupported(w, r) }
func (s *Server) wxhostLaunch(w http.ResponseWriter, r *http.Request)      { wxhostUnsupported(w, r) }
func (s *Server) wxhostList(w http.ResponseWriter, _ *http.Request)        { writeJSON(w, http.StatusOK, map[string]any{"instances": []any{}, "count": 0}) }
func (s *Server) wxhostStatus(w http.ResponseWriter, r *http.Request)      { wxhostUnsupported(w, r) }
func (s *Server) wxhostStop(w http.ResponseWriter, r *http.Request)        { wxhostUnsupported(w, r) }
func (s *Server) wxhostStopAll(w http.ResponseWriter, _ *http.Request)     { writeJSON(w, http.StatusOK, map[string]any{"stopped": "all"}) }
func (s *Server) wxhostReap(w http.ResponseWriter, _ *http.Request)        { writeJSON(w, http.StatusOK, map[string]any{"reaped": 0}) }
func (s *Server) wxhostProcesses(w http.ResponseWriter, _ *http.Request)   { writeJSON(w, http.StatusOK, map[string]any{"processes": []any{}, "count": 0}) }
func (s *Server) wxhostPorts(w http.ResponseWriter, _ *http.Request)       { writeJSON(w, http.StatusOK, map[string]any{"ports": []any{}, "count": 0}) }
func (s *Server) wxhostChannel(w http.ResponseWriter, r *http.Request)     { wxhostUnsupported(w, r) }
func (s *Server) wxhostSend(w http.ResponseWriter, r *http.Request)        { wxhostUnsupported(w, r) }
func (s *Server) wxhostChannels(w http.ResponseWriter, r *http.Request)    { wxhostUnsupported(w, r) }
func (s *Server) wxhostFrames(w http.ResponseWriter, r *http.Request)      { wxhostUnsupported(w, r) }
func (s *Server) wxhostBrokerStart(w http.ResponseWriter, r *http.Request) { wxhostUnsupported(w, r) }
func (s *Server) wxhostBrokerStatus(w http.ResponseWriter, r *http.Request) { wxhostUnsupported(w, r) }
func (s *Server) wxhostBrokerLaunchApplet(w http.ResponseWriter, r *http.Request) { wxhostUnsupported(w, r) }
func (s *Server) wxhostBrokerLogin(w http.ResponseWriter, r *http.Request)   { wxhostUnsupported(w, r) }
func (s *Server) wxhostBrokerCommand(w http.ResponseWriter, r *http.Request) { wxhostUnsupported(w, r) }
func (s *Server) wxhostBrokerStop(w http.ResponseWriter, r *http.Request)    { wxhostUnsupported(w, r) }
