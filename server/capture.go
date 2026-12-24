package server

import (
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
)

func isAllowedCaptureOrigin(origin, reqHost string) bool {
	u, err := url.Parse(strings.TrimSpace(origin))
	if err != nil {
		return false
	}
	if (u.Scheme == "http" || u.Scheme == "https") && strings.EqualFold(u.Host, reqHost) {
		return true
	}
	if (u.Scheme == "tauri" && strings.EqualFold(u.Hostname(), "localhost")) ||
		((u.Scheme == "http" || u.Scheme == "https") && strings.EqualFold(u.Hostname(), "tauri.localhost")) {
		return true
	}
	host, _, hostErr := net.SplitHostPort(reqHost)
	if hostErr != nil {
		host = reqHost
	}
	if (u.Scheme == "http" || u.Scheme == "https") && strings.EqualFold(u.Hostname(), host) &&
		(host == "localhost" || host == "127.0.0.1" || host == "::1") {
		return true
	}
	allowAll, allowList := parseAllowedCORSOrigins()
	return allowAll || allowList[strings.ToLower(strings.TrimSpace(origin))]
}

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
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		if !isAllowedCaptureOrigin(origin, r.Host) {
			writeErr(w, 403, "foreign capture origin")
			return
		}
		w.Header().Add("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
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
