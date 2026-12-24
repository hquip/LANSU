// Package capture hosts the complete capture engine inside LANSU.
package capture

import (
	"context"
	"encoding/json"
	"lansu/captureengine/embed"
	"net/http"
	"net/url"
	"strings"
	"xbai/tool"
)

type Transaction = embed.Transaction
type HookRecord = embed.HookRecord
type LinkedIngress = embed.LinkedIngress
type Service struct{ engine *embed.Embedded }

func Open(dir string, onHTTP func(*Transaction)) (*Service, error) {
	engine, err := embed.NewEmbedded(embed.EmbeddedOptions{StateDir: dir, OnHTTP: onHTTP})
	if err != nil {
		return nil, err
	}
	return &Service{engine}, nil
}
func (s *Service) Close() {
	if s != nil {
		s.engine.Close()
	}
}
func (s *Service) StartProxy(addr string) error { return s.engine.StartProxy(addr) }
func (s *Service) ProxyStatus() (bool, string)  { return s.engine.ProxyStatus() }
func (s *Service) CAPath() string               { return s.engine.CAPath() }
func (s *Service) SetUpstream(raw string) error { return s.engine.SetUpstream(raw) }

func isAllowedCaptureServiceOrigin(origin, reqHost string) bool {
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
	host := reqHost
	if idx := strings.LastIndex(reqHost, ":"); idx > 0 && !strings.Contains(reqHost[idx:], "]") {
		host = reqHost[:idx]
	}
	host = strings.Trim(host, "[]")
	if (u.Scheme == "http" || u.Scheme == "https") && strings.EqualFold(u.Hostname(), host) &&
		(host == "localhost" || host == "127.0.0.1" || host == "::1") {
		return true
	}
	return false
}

// Handler expects the platform to authenticate the request first. Capx's token
// remains server-side and browser origin is checked before forwarding it.
func (s *Service) Handler(prefix string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			if !isAllowedCaptureServiceOrigin(origin, r.Host) {
				http.Error(w, "foreign capture origin", http.StatusForbidden)
				return
			}
		}
		clone := r.Clone(r.Context())
		clone.URL.Path = strings.TrimPrefix(r.URL.Path, prefix)
		if clone.URL.Path == "" {
			clone.URL.Path = "/"
		}
		if clone.URL.Path == "/api/export/save" || clone.URL.Path == "/api/export/reveal" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"server-side host disk export/reveal is disabled in web mode; use browser download endpoints"}`))
			return
		}
		clone.URL.RawPath = ""
		clone.Host = "127.0.0.1"
		clone.Header = clone.Header.Clone()
		clone.Header.Del("Cookie")
		clone.Header.Set("Authorization", "Bearer "+s.engine.Token())
		clone.Header.Set("X-Lansu-Capture-Mount", prefix)
		if clone.Header.Get("Origin") != "" {
			clone.Header.Set("Origin", "http://127.0.0.1")
		}
		s.engine.Handler().ServeHTTP(&privateResponse{ResponseWriter: w}, clone)
	})
}

type privateResponse struct {
	http.ResponseWriter
	written bool
}

func (w *privateResponse) WriteHeader(status int) {
	if w.written {
		return
	}
	w.written = true
	cookies := w.Header().Values("Set-Cookie")
	w.Header().Del("Set-Cookie")
	for _, cookie := range cookies {
		if !strings.HasPrefix(cookie, "capx_token") {
			w.Header().Add("Set-Cookie", cookie)
		}
	}
	w.ResponseWriter.WriteHeader(status)
}
func (w *privateResponse) Write(p []byte) (int, error) {
	if !w.written {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}
func (w *privateResponse) Flush() {
	if !w.written {
		w.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}
func (w *privateResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (s *Service) SetFailureObserver(fn func(error)) { s.engine.SetFailureObserver(fn) }

func (s *Service) RecoverHTTP(accept func(*Transaction) bool, consume func(*Transaction) error) error {
	return s.engine.RecoverHTTP(accept, consume)
}

func (s *Service) OpenLinkedIngress(id string) (*LinkedIngress, error) {
	return s.engine.OpenLinkedIngress(id)
}
func (s *Service) SetHookObserver(fn func(*HookRecord)) { s.engine.SetHookObserver(fn) }

func (s *Service) StartLinkedAndroid(serial string, port int, installCA bool) (any, error) {
	return s.engine.StartLinkedAndroid(serial, port, installCA)
}
func (s *Service) StopLinkedAndroid(port int) error { return s.engine.StopLinkedAndroid(port) }

type VPNOptions = embed.VPNOptions

func (s *Service) StartLinkedWechat(binding string, pids []uint32) (any, error) {
	return s.engine.StartLinkedWechat(binding, pids)
}
func (s *Service) StartLinkedVPN(binding string, options VPNOptions) (any, error) {
	return s.engine.StartLinkedVPN(binding, options)
}
func (s *Service) LinkedVPNConfig(binding string) (string, error) {
	return s.engine.LinkedVPNConfig(binding)
}
func (s *Service) StopLinkedDevice(binding string) error { return s.engine.StopLinkedDevice(binding) }
func (s *Service) LinkedDeviceStatus(binding string) any { return s.engine.LinkedDeviceStatus(binding) }
func (s *Service) RecoverDevices() error                 { return s.engine.RecoverDevices() }
func (s *Service) DeviceRecoveryStatus() any             { return s.engine.DeviceRecoveryStatus() }
func (s *Service) CallTool(ctx context.Context, name string, args json.RawMessage) (any, error) {
	return s.engine.CallTool(ctx, name, args)
}
func ToolResult(value any) (tool.Result, error) { return capturedToolResult(value) }

func (s *Service) AttachLinkedTLS(binding string, pid uint32) (string, error) {
	return s.engine.AttachLinkedTLS(binding, pid)
}
func (s *Service) CallLinkedAction(ctx context.Context, binding, platform, serial, name string, args json.RawMessage) (any, error) {
	return s.engine.CallLinkedAction(ctx, binding, platform, serial, name, args)
}
func (s *Service) RuntimeInfo(probe bool) map[string]any { return s.engine.RuntimeInfo(probe) }

func (s *Service) ConnectLinkedIOS(binding, endpoint, session string) (any, error) {
	return s.engine.ConnectLinkedIOS(binding, endpoint, session)
}
