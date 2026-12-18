package agent

import (
	"context"
	"encoding/json"
	"fmt"

	"lansu/db"
	actool "xbai/tool"
)

// Missing host/setting means off. Rechecked on every write for running sessions.
var IntelligenceEnabled func() bool
var IntelligenceRecord func(context.Context, int64, int64, string, db.IntelligenceInput) (int64, error)
var IntelligenceUpdateStatus func(context.Context, int64, int64, string) error
var CredentialRecorded func()

func intelligenceEnabled() bool { return IntelligenceEnabled != nil && IntelligenceEnabled() }
func intelligenceSchema() map[string]any {
	return obj(map[string]any{
		"kind":       map[string]any{"type": "string", "enum": []string{"credential", "lead", "sensitive_data"}},
		"title":      str("简短标题（<=60字），禁止包含密码、Token 或敏感数据原文"),
		"content":    str("实际获取的信息。凭据用 JSON 字符串保存真实账号/密码/Token 等（严禁为核实无效的占位串新建凭据）；线索只写有待后续利用/跟进的新攻击面（已穷尽/阴性结论只记 fact/reflection，勿当 lead）；敏感数据仅少量样例、数量和文件位置，禁止整库粘贴"),
		"evidence":   str("真实来源：命令/请求/响应/文件位置及关键观察，禁止编造"),
		"confidence": map[string]any{"type": "string", "enum": []string{"observed", "inferred"}},
		"status":     str("凭据 unverified/verified（禁止新建 invalid 凭据，失效用 update_intelligence/update_loot）；线索 pending/in_progress/dismissed（仅当本意图已通过 report_finding 实际报出漏洞时才可 converted，公开 sourcemap/侦察线索绝不标 converted）；敏感数据 suspected/confirmed/dismissed。省略时保守默认"),
		"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
	}, "kind", "title", "content", "evidence", "confidence")
}
func (t *ToolSet) saveIntelligence(ctx context.Context, nodeID int64, in db.IntelligenceInput) (int64, error) {
	if !intelligenceEnabled() || IntelligenceRecord == nil {
		return 0, fmt.Errorf("任务情报自动记录已关闭")
	}
	taskID := t.taskID
	if taskID <= 0 {
		taskID = RunInfoFrom(ctx).TaskID
	}
	if taskID <= 0 {
		return 0, fmt.Errorf("任务情报需要当前任务上下文")
	}
	if nodeID <= 0 {
		nodeID = t.ownerNode
	}
	if nodeID <= 0 {
		nodeID = RunInfoFrom(ctx).IntentID
	}
	id, err := IntelligenceRecord(ctx, taskID, nodeID, t.worker, in)
	if err == nil {
		t.writes.Intelligence++
	}
	return id, err
}
func (t *ToolSet) recordIntelligence() actool.Tool {
	return writeTool("record_intelligence", "记录当前任务实际获取的凭据、重要线索或敏感数据。任务和执行来源由系统绑定；凭据发现不等于验证成功。重复记录会去重。已有 insert_assets.auth 自动登记凭据，无需重复调用。", intelligenceSchema(), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var in db.IntelligenceInput
		if err := json.Unmarshal(raw, &in); err != nil {
			return actool.Errorf("无效情报参数"), nil
		}
		id, err := t.saveIntelligence(ctx, 0, in)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		t.mirrorCredentialLoot(ctx, 0, in)
		return actool.Text(fmt.Sprintf("intelligence recorded: %d", id)), nil
	})
}
func (t *ToolSet) updateIntelligence() actool.Tool {
	return writeTool("update_intelligence", "更新当前任务已有情报条目（凭据/线索/敏感数据）的状态。核实既有线索已排除、已跟进或既有凭据已失效时直接更新原记录，不要新建重复或 invalid 记录。", obj(map[string]any{
		"id":     idp("要更新的情报 ID"),
		"status": str("目标状态：credential 可选 unverified/verified/invalid；lead 可选 pending/in_progress/dismissed/converted（仅存在对应真实漏洞时可用 converted）；sensitive_data 可选 suspected/confirmed/dismissed"),
	}, "id", "status"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		if !intelligenceEnabled() || IntelligenceUpdateStatus == nil {
			return actool.Errorf("任务情报记录未开启或不支持更新"), nil
		}
		var in struct {
			ID     json.RawMessage `json:"id"`
			Status string          `json:"status"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return actool.Errorf("无效情报更新参数"), nil
		}
		id := pid(in.ID)
		if id <= 0 {
			return actool.Errorf("id 必须为正整数"), nil
		}
		taskID := t.taskID
		if taskID <= 0 {
			taskID = RunInfoFrom(ctx).TaskID
		}
		if taskID <= 0 {
			return actool.Errorf("任务情报需要当前任务上下文"), nil
		}
		if err := IntelligenceUpdateStatus(ctx, taskID, id, in.Status); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return actool.Text(fmt.Sprintf("intelligence #%d status updated to %s", id, in.Status)), nil
	})
}
func intelligenceWorkflow(ctx context.Context, tools []actool.Tool) ([]actool.Tool, string) {
	enabled := intelligenceEnabled() && RunInfoFrom(ctx).TaskID > 0
	out := make([]actool.Tool, 0, len(tools))
	hasRecord := false
	hasFact := false
	for _, tool := range tools {
		if tool.Spec().Name == "record_intelligence" {
			if !enabled {
				continue
			}
			hasRecord = true
		}
		if (tool.Spec().Name == "record_loot" || tool.Spec().Name == "update_intelligence" || tool.Spec().Name == "update_loot") && !enabled {
			continue
		}
		if tool.Spec().Name == "record_fact" {
			raw, _ := json.Marshal(tool.Spec().Parameters)
			var schema map[string]any
			if json.Unmarshal(raw, &schema) == nil {
				props, _ := schema["properties"].(map[string]any)
				if props != nil {
					delete(props, "intelligence")
					delete(props, "loot")
					if enabled {
						props["intelligence"] = map[string]any{"type": "array", "maxItems": 20, "description": "随事实一次写回情报，字段与 record_intelligence 相同；无需再单独调用该工具", "items": intelligenceSchema()}
						hasFact = true
					}
					if enabled && lootEnabled() {
						props["loot"] = map[string]any{"type": "array", "maxItems": 20, "description": "随事实一次结构化写回战利品（可复用的登录态 Cookie/Token、AK/SK、口令、HMAC/JWT 签名密钥、内网段、SSRF 入口等），字段与 record_loot 相同；省略 asset_ids 则默认用本事实的 asset_ids。填了即落入受资产门禁的 task_loot 供并发 Worker 复用，无需再单独调用 record_loot", "items": lootSchema()}
					}
				}
				tool = DecorateTool(tool, tool.Spec().Description, schema)
			}
		}
		out = append(out, tool)
	}
	guide := ""
	if enabled && (hasRecord || hasFact) {
		guide = "\n\n**任务情报记录已开启**：发现真实凭据、值得后续深挖的新线索或真实敏感数据时立即结构化写回，不等用户追问；结束前检查遗漏。record_fact 可附 intelligence 数组一起写回，每条事实/批量 facts 的元素均支持；单独记录用 record_intelligence；取得的登录态 Cookie/Token、AK/SK、数据库口令、HMAC/JWT 签名密钥等可直接复用的秘密，务必在拿到当下结构化写回，不要只在本地 Bash 里临时使用：首选 record_loot，也可用 record_intelligence(kind=credential)/record_fact 附 intelligence/loot 或 insert_assets.auth 登记——后端会把结构化凭据自动沉淀进 task_loot，供同任务并发 Worker 复用。⚠️严禁将已穷尽/阴性/无果的死胡同结论记为 pending 线索（那属于 fact/reflection）；严禁为核实无效的占位串新建 credential 情报（请用 update_loot / update_intelligence 更新原条目状态为 invalid/dismissed）；严禁在未实际 report_finding 产出对应漏洞时将 lead 标为 converted。title/label 禁止包含秘密原文；凭据默认未验证，只有真实认证成功才标 verified；推断必须 inferred；敏感数据写类型、数量、少量样例、文件位置，勿粘整库。"
	}
	return out, guide
}
