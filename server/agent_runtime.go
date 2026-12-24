package server

import (
	"context"
	"encoding/json"
	"fmt"
	"lansu/config"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	"xbai/dispatch"
	"xbai/sandbox"
	session "xbai/session"
)

const nativeRuntimeSetting = "xbai.runtime.v1"

type nativeSessionReference struct {
	runtime *dispatch.Runtime
	seen    time.Time
}

func (s *Server) loadAgentRuntime() (session.RuntimeOptions, error) {
	cfg := session.DefaultRuntimeOptions()
	cfg.Sandbox.Worker = filepath.Join(config.BaseDir(), "xbai-worker-linux")
	if s.m != nil && s.m.pg != nil {
		raw, ok, err := s.m.pg.GetSetting(nativeRuntimeSetting)
		if err != nil {
			return cfg, err
		}
		if ok {
			if err = json.Unmarshal([]byte(raw), &cfg); err != nil {
				return cfg, fmt.Errorf("invalid persisted agent runtime: %w", err)
			}
		}
	}
	cfg.Sandbox.Worker = preferBundledWorker(cfg.Sandbox.Worker, filepath.Join(config.BaseDir(), "xbai-worker-linux"))
	return cfg, cfg.Validate()
}

// A side-by-side build can ship its own worker while the old executable keeps
// its worker unchanged. Only the known sibling default is relocated; explicit
// custom worker paths are preserved and no persisted settings are changed.
func preferBundledWorker(current, bundled string) string {
	legacy := filepath.Join(filepath.Dir(filepath.Dir(bundled)), "xbai-worker-linux")
	same := func(a, b string) bool {
		a = filepath.Clean(a)
		b = filepath.Clean(b)
		if runtime.GOOS == "windows" {
			return strings.EqualFold(a, b)
		}
		return a == b
	}
	if !same(current, legacy) || same(current, bundled) {
		return current
	}
	if info, err := os.Stat(bundled); err == nil && info.Mode().IsRegular() {
		return bundled
	}
	return current
}
func (s *Server) resolveAgentRuntime(context.Context) (session.RuntimeOptions, error) {
	cfg, err := s.loadAgentRuntime()
	cfg.Observe = func(_ context.Context, id string, runtime *dispatch.Runtime) {
		now := time.Now()
		s.nativeSessions.Store(id, nativeSessionReference{runtime: runtime, seen: now})
		// Keep a bounded diagnostic index. Active sessions are never evicted.
		count := 0
		s.nativeSessions.Range(func(_, _ any) bool { count++; return true })
		if count > 512 {
			s.nativeSessions.Range(func(key, value any) bool {
				ref := value.(nativeSessionReference)
				record, e := ref.runtime.Registry.Get(key.(string))
				if e != nil || (now.Sub(ref.seen) > time.Hour && record.State != "running" && record.State != "queued") {
					s.nativeSessions.Delete(key)
				}
				return true
			})
		}
	}
	return cfg, err
}
func (s *Server) cleanupOrphanSandboxContainers() {
	if s == nil {
		return
	}
	cfg, err := s.loadAgentRuntime()
	if err != nil || !sandbox.Enabled(cfg.Sandbox) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if n := sandbox.CleanupOrphanContainers(ctx, cfg.Sandbox.Backend); n > 0 {
		fmt.Printf("[sandbox] 已清理 %d 个残留隔离容器\n", n)
	}
}

func (s *Server) withAgentRuntime(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(session.WithRuntimeResolver(r.Context(), s.resolveAgentRuntime)))
	})
}
func (s *Server) getAgentRuntimeSettings(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.loadAgentRuntime()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, cfg)
}
func (s *Server) putAgentRuntimeSettings(w http.ResponseWriter, r *http.Request) {
	cfg := session.DefaultRuntimeOptions()
	if err := decode(r, &cfg); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := cfg.Validate(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "runtime settings require database")
		return
	}
	if sandbox.Enabled(cfg.Sandbox) {
		workspace, err := os.MkdirTemp("", "xbai-runtime-probe-")
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		defer os.RemoveAll(workspace)
		if err = os.Chmod(workspace, 0755); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if _, err = sandbox.New(r.Context(), cfg.Sandbox, workspace); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	raw, err := json.Marshal(cfg)
	if err == nil {
		err = s.m.pg.SetSettingContext(r.Context(), nativeRuntimeSetting, string(raw))
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.syncSandboxFirewall(r.Context())
	writeJSON(w, 200, cfg)
}
func (s *Server) listNativeSessions(w http.ResponseWriter, r *http.Request) {
	byID := map[string]dispatch.Record{}
	seen := map[*dispatch.Runtime]bool{}
	s.nativeSessions.Range(func(_, value any) bool {
		runtime := value.(nativeSessionReference).runtime
		if seen[runtime] {
			return true
		}
		seen[runtime] = true
		for _, record := range runtime.Registry.Memory() {
			old, exists := byID[record.ID]
			if !exists || record.Created.After(old.Created) {
				byID[record.ID] = record
			}
		}
		return true
	})
	records := make([]dispatch.Record, 0, len(byID))
	for _, record := range byID {
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Created.After(records[j].Created) })
	if len(records) > 200 {
		records = records[:200]
	}
	writeJSON(w, 200, records)
}
func (s *Server) nativeRuntimeForSession(id string) (*dispatch.Runtime, bool) {
	if value, ok := s.nativeSessions.Load(id); ok {
		return value.(nativeSessionReference).runtime, true
	}
	var found *dispatch.Runtime
	s.nativeSessions.Range(func(_, value any) bool {
		runtime := value.(nativeSessionReference).runtime
		for _, record := range runtime.Registry.Memory() {
			if record.ID == id {
				found = runtime
				return false
			}
		}
		return true
	})
	return found, found != nil
}

func (s *Server) cancelNativeSession(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	runtime, ok := s.nativeRuntimeForSession(id)
	if !ok {
		writeErr(w, 404, "session not found")
		return
	}
	var body struct {
		Generation string `json:"generation"`
	}
	if err := decode(r, &body); err != nil || body.Generation == "" {
		writeErr(w, 400, "session generation is required")
		return
	}
	if err := runtime.Registry.CancelGeneration(id, body.Generation); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"cancel_requested": true})
}
