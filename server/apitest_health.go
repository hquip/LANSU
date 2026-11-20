package server

import (
	"context"
	"encoding/json"
	"lansu/apitest"
	"net/http"
	"os"
	"sync"
	"time"
)

type apiRuntimeHealth struct {
	State            string                     `json:"state"`
	Reason           string                     `json:"reason,omitempty"`
	CheckedAt        time.Time                  `json:"checked_at"`
	EffectiveEnabled bool                       `json:"effective_enabled"`
	Dependencies     []apitest.DependencyStatus `json:"dependencies,omitempty"`
}
type apiRuntimeMonitor struct {
	sync.RWMutex
	health  apiRuntimeHealth
	probing bool
}

func (s *Server) startAPITestHealthCheck() {
	cfg, err := apitest.LoadConfig(s.m.dir)
	if err != nil || !cfg.Enabled {
		return
	}
	s.apiRuntime.Lock()
	if s.apiRuntime.probing {
		s.apiRuntime.Unlock()
		return
	}
	s.apiRuntime.probing = true
	s.apiRuntime.health = apiRuntimeHealth{State: "checking"}
	s.apiRuntime.Unlock()
	parent := s.ctx
	if parent == nil {
		parent = context.Background()
	}
	go func() {
		ctx, cancel := context.WithTimeout(parent, 15*time.Second)
		defer cancel()
		executable, _ := os.Executable()
		_, err := ProbeAPITest(ctx, s.m.dir, executable)
		value := apiRuntimeHealth{State: "ready", CheckedAt: time.Now().UTC()}
		if err == nil {
			value.Dependencies = apitest.DependencyInventory(ctx, s.m.dir)
		}
		if err != nil {
			value.State = "unavailable"
			value.Reason = "初始化失败或超时，请检查 Node/Python、依赖与运行配置"
		}
		s.apiRuntime.Lock()
		s.apiRuntime.probing = false
		s.apiRuntime.health = value
		s.apiRuntime.Unlock()
	}()
}
func (s *Server) apiRuntimeStatus() apiRuntimeHealth {
	s.apiRuntime.RLock()
	value := s.apiRuntime.health
	s.apiRuntime.RUnlock()
	cfg, err := apitest.LoadConfig(s.m.dir)
	if err != nil {
		return apiRuntimeHealth{State: "unconfigured", Reason: "尚未准备 APITest 运行依赖"}
	}
	if !cfg.Enabled {
		return apiRuntimeHealth{State: "disabled", Reason: "APITest 运行配置已关闭"}
	}
	if value.State == "" {
		value.State = "checking"
	}
	value.EffectiveEnabled = value.State == "ready"
	rows, err := s.m.pg.ListMCP()
	if err != nil {
		value.EffectiveEnabled = false
		return value
	}
	for _, row := range rows {
		if row.Name == "apitest" {
			value.EffectiveEnabled = value.EffectiveEnabled && row.Enabled
			return value
		}
	}
	value.EffectiveEnabled = false
	return value
}
func (s *Server) apitestHealthAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == "PATCH" {
		var input struct{ Enabled *bool }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&input) != nil || input.Enabled == nil {
			writeErr(w, 400, "enabled required")
			return
		}
		cfg, err := apitest.LoadConfig(s.m.dir)
		if err != nil {
			writeErr(w, 409, "运行配置未准备")
			return
		}
		cfg.Enabled = *input.Enabled
		if err = apitest.SaveConfig(s.m.dir, cfg); err != nil {
			writeErr(w, 500, "运行配置保存失败")
			return
		}
		if cfg.Enabled {
			s.startAPITestHealthCheck()
		}
	} else if r.Method == "POST" {
		s.startAPITestHealthCheck()
	}
	writeJSON(w, 200, s.apiRuntimeStatus())
}
