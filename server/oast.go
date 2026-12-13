package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"lansu/db"
	"lansu/evidence"
	"lansu/oast"

	actool "xbai/tool"
)

// oastSettingKey is the settings row holding the native OAST receiver config.
const oastSettingKey = "oast.service.v1"

// oastWritebackMu serializes callback writeback so two callbacks for the same
// token cannot both pass the idempotency check and create duplicate findings.
var oastWritebackMu sync.Mutex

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
	svc.SetSink(s.oastWriteback) // 收到回连即反写探索图+流量证据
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
					item := map[string]any{
						"id": it.ID, "protocol": it.Protocol, "query_type": it.QueryType,
						"host": it.Host, "path": it.Path, "remote_addr": it.RemoteAddr,
						"raw": it.Raw, "received_at": it.ReceivedAt,
					}
					if len(it.Meta) > 0 {
						item["meta"] = it.Meta
					}
					items = append(items, item)
				}
				return jsonResult(map[string]any{
					"token": tok.Token, "vuln_class": tok.VulnClass, "intent_id": tok.IntentID,
					"count": len(items), "interactions": items,
				})
			}),
	}
}

// oastWriteback reflects a received OOB/OAST callback into the exploration
// graph and preserves it as evidence. It is the closing half of the blind-vuln
// loop: a token bound to an intent produces a candidate finding with the
// callback bound as retained traffic evidence (confirmation still goes through
// the normal verification flow); a token without an intent produces a confirmed
// fact node. It is idempotent per token so repeated callbacks do not duplicate.
func (s *Server) oastWriteback(_ context.Context, tok oast.TokenRecord, rec oast.InteractionRecord) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	oastWritebackMu.Lock()
	defer oastWritebackMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	pg := s.m.pg
	if err := s.captureTaskWritable(tok.TaskID); err != nil {
		log.Printf("[oast] 任务不可写(已归档/缺失)，跳过回连反写: %v", err)
		return
	}

	if node, err := pg.OASTWritebackNode(ctx, tok.ID); err != nil {
		log.Printf("[oast] 反写检查失败: %v", err)
		return
	} else if node != 0 {
		// Loop already closed for this token; keep a timeline trail and link this
		// interaction to the same node without creating a second finding. Still
		// bind THIS callback's synthetic exchange to the existing finding, so a
		// later callback of a different protocol (DNS first, then HTTP) keeps its
		// head/body as proof instead of being dropped.
		s.oastAppendActivity(tok, rec, node)
		if tok.IntentID > 0 {
			if fid, ferr := pg.FindingIDByNodeID(node); ferr == nil && fid > 0 {
				if err := s.evidenceStore().AddSyntheticToFinding(ctx, tok.TaskID, fid, oastSyntheticExchange(tok, rec), "proof", "原生 OAST 回连"); err != nil {
					log.Printf("[oast] 追加回连证据失败: %v", err)
				}
			}
		}
		if err := pg.SetOASTInteractionWriteback(ctx, rec.ID, node); err != nil {
			log.Printf("[oast] 回连关联失败: %v", err)
		}
		return
	}

	var nodeID int64
	if tok.IntentID > 0 {
		in := db.RecordFindingInput{
			TaskID: tok.TaskID, ExplorationID: tok.ExplorationID, IntentID: tok.IntentID,
			VulnClass: tok.VulnClass, Name: oastFindingName(tok.VulnClass), Severity: oastSeverity(tok.VulnClass),
			Summary:  fmt.Sprintf("收到原生 OOB/OAST %s 回连，坐实盲打触发点", strings.ToUpper(rec.Protocol)),
			Evidence: oastEvidenceText(tok, rec), Worker: "oast",
		}
		out, err := s.evidenceStore().RecordSynthetic(ctx, in, oastSyntheticExchange(tok, rec), "proof", "原生 OAST 回连")
		if err != nil {
			log.Printf("[oast] 反写 finding 失败: %v", err)
			return
		}
		nodeID = out.NodeID
	} else {
		es := pg.Exploration(tok.ExplorationID)
		id, err := es.AddNode("fact", map[string]any{
			"kind": "oast_callback", "protocol": rec.Protocol, "host": rec.Host, "path": rec.Path,
			"remote_addr": rec.RemoteAddr, "query_type": rec.QueryType, "token": tok.Token,
			"vuln_class": tok.VulnClass, "summary": "收到原生 OOB/OAST 回连（未绑定具体意图）",
		}, 7, "confirmed", "oast", nil)
		if err != nil {
			log.Printf("[oast] 反写 fact 节点失败: %v", err)
			return
		}
		nodeID = id
	}

	s.oastAppendActivity(tok, rec, nodeID)
	if err := pg.SetOASTInteractionWriteback(ctx, rec.ID, nodeID); err != nil {
		log.Printf("[oast] 回连关联失败: %v", err)
	}
	if t, ok := s.m.Task(strconv.FormatInt(tok.TaskID, 10)); ok && t != nil {
		t.Notify()
	}
}

func (s *Server) oastAppendActivity(tok oast.TokenRecord, rec oast.InteractionRecord, nodeID int64) {
	meta, _ := json.Marshal(map[string]any{
		"protocol": rec.Protocol, "host": rec.Host, "path": rec.Path, "remote_addr": rec.RemoteAddr,
		"query_type": rec.QueryType, "token": tok.Token, "vuln_class": tok.VulnClass, "interaction_id": rec.ID,
	})
	node := nodeID
	if _, err := s.m.pg.Exploration(tok.ExplorationID).AppendActivity(db.Activity{
		NodeID: &node, Worker: "oast", Kind: "oast_callback", Tool: "oast",
		Summary:  fmt.Sprintf("OOB 回连 %s %s 来自 %s", strings.ToUpper(rec.Protocol), rec.Host, rec.RemoteAddr),
		Metadata: meta,
	}); err != nil {
		log.Printf("[oast] 记录回连活动失败: %v", err)
	}
}

// oastSyntheticExchange renders the callback as an HTTP(ish) exchange for the
// evidence store. A DNS query has no HTTP body; its details live in the head.
func oastSyntheticExchange(tok oast.TokenRecord, rec oast.InteractionRecord) evidence.SyntheticExchange {
	ex := evidence.SyntheticExchange{
		SourceID:   fmt.Sprintf("oast:%s:%d", tok.Token, rec.ID),
		Method:     strings.ToUpper(rec.QueryType),
		CapturedAt: rec.ReceivedAt.Unix(),
	}
	if rec.Protocol == "http" {
		authority := rec.Host
		if a, ok := rec.Meta["authority"].(string); ok && strings.TrimSpace(a) != "" {
			authority = a
		}
		ex.URL = "http://" + authority + rec.Path
		ex.Status = 200
		ex.ReqHead = fmt.Sprintf("%s %s HTTP/1.1", rec.QueryType, rec.Path)
		if hs, ok := rec.Meta["headers"].([]string); ok {
			ex.ReqHead += "\r\n" + strings.Join(hs, "\r\n")
		}
		if bp, ok := rec.Meta["body_preview"].(string); ok {
			ex.ReqBody = []byte(bp)
		}
		if tr, _ := rec.Meta["body_truncated"].(bool); tr {
			// Only the head carries the notice: ReqBody must stay byte-for-byte
			// what the receiver retained, since it is hashed as proof.
			ex.ReqHead += "\r\nX-OAST-Body-Truncated: true"
		}
		ex.RespHead = "HTTP/1.1 200 OK\r\nServer: lansu-oast"
		ex.RespBody = []byte("ok\n")
	} else {
		ex.URL = "dns://" + rec.Host
		ex.Method = "DNS"
		ex.ReqHead = rec.Raw
		ex.ReqBody = []byte(rec.Raw)
	}
	return ex
}

func oastEvidenceText(tok oast.TokenRecord, rec oast.InteractionRecord) string {
	return fmt.Sprintf(
		"原生 OOB/OAST 回连(自建接收器，非外置平台)。\n协议: %s  类型: %s\n主机: %s\n路径: %s\n来源: %s\ntoken: %s  意图: %d  类别: %s\n原始: %s\n收到时间: %s",
		rec.Protocol, rec.QueryType, rec.Host, rec.Path, rec.RemoteAddr, tok.Token, tok.IntentID, tok.VulnClass, rec.Raw, rec.ReceivedAt.UTC().Format(time.RFC3339))
}

// oastSeverity maps a blind-vuln class to a conservative candidate severity.
func oastSeverity(vc string) string {
	switch strings.ToLower(strings.TrimSpace(vc)) {
	case "blind_rce", "rce", "jndi", "ssti", "template_injection":
		return "critical"
	case "blind_ssrf", "ssrf", "blind_xxe", "xxe", "blind_sqli", "sqli", "blind_sqli_oob":
		return "high"
	case "stored_xss", "xss":
		return "medium"
	default:
		return "high"
	}
}

func oastFindingName(vc string) string {
	if strings.TrimSpace(vc) == "" {
		return "盲打 OOB/OAST 回连确认"
	}
	return vc + " 盲打 OOB/OAST 回连确认"
}
