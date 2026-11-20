package server

import (
	"log"
	"net/http"
	"net/url"
	"strings"
)

func (s *Server) captureSession(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeErr(w, 405, "POST required")
		return
	}
	token := extractToken(r)
	if !s.verifySessionJWT(r.Context(), token) {
		writeErr(w, 401, "unauthorized")
		return
	}

	writeJSON(w, 200, map[string]any{"url": "/capture/"})
}
func (s *Server) captureConsole(w http.ResponseWriter, r *http.Request) {
	token := extractToken(r)

	if !s.verifySessionJWT(r.Context(), token) {
		writeErr(w, 401, "capture login required")
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" {
		u, err := url.Parse(origin)
		if err != nil || !strings.EqualFold(u.Host, r.Host) {
			writeErr(w, 403, "foreign capture origin")
			return
		}
	}
	if s.m == nil || s.m.traffic == nil {
		writeErr(w, 503, "capture store unavailable")
		return
	}
	core, err := s.m.traffic.CaptureService()
	if err != nil {
		writeErr(w, 503, err.Error())
		return
	}
	core.Handler("/capture").ServeHTTP(w, r)
	if r.Method == "POST" && (r.URL.Path == "/capture/api/proxy/start" || r.URL.Path == "/capture/api/proxy/stop" || r.URL.Path == "/capture/api/setup/prepare") {
		running, _ := core.ProxyStatus()
		running = running || s.m.traffic.HasActiveChannels()
		if err := s.m.SetTrafficEnabled(running); err != nil {
			log.Printf("[capture] sync capture switch: %v", err)
		}
	}
}
