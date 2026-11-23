package server

import (
	"context"
	"encoding/json"
	"log"
	"strings"
	"time"

	"lansu/db"
	"lansu/oast"

	actool "xbai/tool"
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

// oastTools exposes native OOB/OAST callback issuance and polling to agents.
// They sit alongside dnslog_observe in auxiliaryTools so the blind-vuln
// specialists already see them. Issuance is inbound-only: it mints a token and
// returns the addresses to plant in a payload; it never contacts a target.
func (s *Server) oastTools() []actool.Tool {
	return []actool.Tool{
		wrTool("oast_register",
			"为当前任务+意图签发唯一的原生 OOB/OAST 回连标识(本机自建 HTTP+DNS 接收器)，把返回的 domain/http_url/dns_name 植入盲打 payload(Blind SSRF/XXE/RCE/SQLi OOB、Stored XSS、JNDI/模板注入)。只签发标识、不向任何目标发请求；收到回连会自动留痕。回连本身不等于漏洞已确认，仍需结合注入点与证据判断。",
			objSchema(map[string]any{
				"intent_id":   intParam("本次盲打所属的意图节点 id(本任务的 intent，用于把回连归因到该意图)"),
				"vuln_class":  strParam("盲打类别，如 blind_ssrf/blind_xxe/blind_rce/blind_sqli/stored_xss/jndi"),
				"note":        strParam("可选：注入点/载荷位置备注，便于回连后对账"),
				"ttl_minutes": intParam("可选：标识有效期(分钟)，省略则长期有效"),
			}),
			func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
				taskID, err := s.researchTask(ctx)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if s.oast == nil || s.m == nil || s.m.pg == nil {
					return actool.Errorf("原生 OAST 服务不可用"), nil
				}
				var args struct {
					IntentID   int64  `json:"intent_id"`
					VulnClass  string `json:"vuln_class"`
					Note       string `json:"note"`
					TTLMinutes int    `json:"ttl_minutes"`
				}
				if json.Unmarshal(raw, &args) != nil {
					return actool.Errorf("参数无效"), nil
				}
				task, err := s.m.pg.GetTask(taskID)
				if err != nil || task == nil {
					return actool.Errorf("任务不存在"), nil
				}
				if args.IntentID <= 0 {
					return actool.Errorf("intent_id 必须为本任务的正整数意图 ID"), nil
				}
				ok, err := s.m.pg.OASTIntentValid(ctx, taskID, args.IntentID)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if !ok {
					return actool.Errorf("intent_id 必须是本任务的意图"), nil
				}
				req := oast.IssueRequest{
					TaskID: taskID, ExplorationID: task.ExplorationID, IntentID: args.IntentID,
					VulnClass: args.VulnClass, Note: args.Note,
				}
				if args.TTLMinutes > 0 {
					req.TTL = time.Duration(args.TTLMinutes) * time.Minute
				}
				rec, cb, err := s.oast.Issue(ctx, req)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				cfg := s.oast.Config()
				return jsonResult(map[string]any{
					"token":            rec.Token,
					"callback":         cb,
					"receiver_enabled": cfg.Enabled,
					"vuln_class":       rec.VulnClass,
					"intent_id":        args.IntentID,
					"hint":             "把 callback.domain / http_url / dns_name 放进盲打载荷；随后用 oast_poll 查回连。",
				})
			}),
		roTool("oast_poll",
			"查询某个 oast_register 标识收到的真实回连(DNS/HTTP)。只返回属于当前任务的标识的回连记录。空结果是正常情况(目标未触发或尚未回连)；有回连也仅是旁证，确认漏洞仍需结合注入点与证据。",
			objSchema(map[string]any{
				"token": strParam("oast_register 返回的 token"),
				"limit": intParam("可选：最多返回多少条，默认 100"),
			}, "token"),
			func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
				taskID, err := s.researchTask(ctx)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if s.m == nil || s.m.pg == nil {
					return actool.Errorf("任务存储不可用"), nil
				}
				var args struct {
					Token string `json:"token"`
					Limit int    `json:"limit"`
				}
				if json.Unmarshal(raw, &args) != nil || strings.TrimSpace(args.Token) == "" {
					return actool.Errorf("需要 token"), nil
				}
				tok, err := s.m.pg.OASTTokenByToken(ctx, strings.TrimSpace(args.Token))
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if tok == nil || tok.TaskID != taskID {
					return actool.Errorf("token 不属于当前任务"), nil
				}
				list, err := s.m.pg.ListOASTInteractions(ctx, tok.ID, args.Limit)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				items := make([]map[string]any, 0, len(list))
				for _, it := range list {
					items = append(items, map[string]any{
						"id": it.ID, "protocol": it.Protocol, "query_type": it.QueryType,
						"host": it.Host, "path": it.Path, "remote_addr": it.RemoteAddr,
						"raw": it.Raw, "received_at": it.ReceivedAt,
					})
				}
				return jsonResult(map[string]any{
					"token": tok.Token, "vuln_class": tok.VulnClass, "intent_id": tok.IntentID,
					"count": len(items), "interactions": items,
				})
			}),
	}
}
