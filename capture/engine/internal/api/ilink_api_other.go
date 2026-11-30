//go:build !windows

package api

import "net/http"

func ilinkUnsupported(w http.ResponseWriter, _ *http.Request) {
	writeErr(w, http.StatusNotImplemented, "iLink 仅支持 Windows")
}

func (s *Server) ilinkStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"supported": false, "note": "iLink 仅支持 Windows"})
}

func (s *Server) ilinkProbe(w http.ResponseWriter, r *http.Request)       { ilinkUnsupported(w, r) }
func (s *Server) ilinkWrapper(w http.ResponseWriter, r *http.Request)     { ilinkUnsupported(w, r) }
func (s *Server) ilinkStartConfig(w http.ResponseWriter, r *http.Request) { ilinkUnsupported(w, r) }
func (s *Server) ilinkReuse(w http.ResponseWriter, r *http.Request)       { ilinkUnsupported(w, r) }
func (s *Server) ilinkAuthInfo(w http.ResponseWriter, r *http.Request)    { ilinkUnsupported(w, r) }
