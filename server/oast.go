package server

import (
	"encoding/json"
	"log"

	"lansu/db"
	"lansu/oast"
)

// oastSettingKey is the settings row holding the native OAST receiver config.
const oastSettingKey = "oast.service.v1"

// loadOASTConfig reads the stored receiver config, falling back to a disabled
// default when unset or malformed.
func loadOASTConfig(pg *db.DB) oast.Config {
	var cfg oast.Config
	if pg == nil {
		return cfg.Normalize()
	}
	raw, ok, err := pg.GetSetting(oastSettingKey)
	if err == nil && ok {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	cfg = cfg.Normalize()
	if verr := cfg.Validate(); verr != nil && cfg.Enabled {
		log.Printf("[oast] 配置无效，已禁用接收器: %v", verr)
		cfg.Enabled = false
	}
	return cfg
}

// startOAST builds and starts the native OAST receiver from stored settings. A
// disabled config starts nothing; a bind failure is logged but never fatal so
// the main backend still comes up.
func (s *Server) startOAST() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	cfg := loadOASTConfig(s.m.pg)
	svc := oast.New(cfg, s.m.pg)
	s.oast = svc
	if err := svc.Start(s.ctx); err != nil {
		log.Printf("[oast] 启动失败: %v", err)
	}
}
