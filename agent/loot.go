package agent

import (
	"context"
	"encoding/json"
	"fmt"

	"lansu/db"
	actool "xbai/tool"
)

var LootEnabled func() bool
var LootRecord func(context.Context, int64, int64, string, db.LootInput) (int64, error)

func lootEnabled() bool { return LootEnabled != nil && LootEnabled() }

func lootSchema() map[string]any {
	return obj(map[string]any{
		"loot_type":  map[string]any{"type": "string", "enum": []string{"access_key", "db_credential", "jwt_secret", "service_credential", "session_token", "internal_cidr", "ssrf_entry"}},
		"label":      str("简短用途标签，禁止放入密钥、口令或令牌原文"),
		"secret":     map[string]any{"type": "object", "description": "按类型填写真实取得的字段：access_key 用 access_key_id/secret_access_key（可选 provider/region/endpoint）；db_credential 用 password（可选 driver/host/port/username/database）；jwt_secret 用 secret（可选 alg）；service_credential 至少 password/token/cookie 之一（可选 username/endpoint/protocol）；session_token 用 token 或 cookie；internal_cidr 用 cidr；ssrf_entry 用 http/https 的 url（可选 param/method）"},
		"evidence":   str("真实来源：请求/响应、JS、错误页、配置或命令输出及位置，禁止编造"),
		"confidence": map[string]any{"type": "string", "enum": []string{"observed", "inferred"}},
		"status":     str("unverified/verified/invalid/exhausted；省略时默认 unverified，推断不得标 verified"),
		"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "仅填写本任务已授权且已关联的资产 ID"},
		"finding_id": map[string]any{"type": "integer", "description": "可选：本任务内对应的 finding ID"},
	}, "loot_type", "label", "secret", "evidence", "confidence")
}

func (t *ToolSet) saveLoot(ctx context.Context, nodeID int64, in db.LootInput) (int64, error) {
	if !lootEnabled() || LootRecord == nil {
		return 0, fmt.Errorf("任务战利品自动记录已关闭")
	}
	taskID := t.taskID
	if taskID <= 0 {
		taskID = RunInfoFrom(ctx).TaskID
	}
	if taskID <= 0 {
		return 0, fmt.Errorf("任务战利品需要当前任务上下文")
	}
	if nodeID <= 0 {
		nodeID = t.ownerNode
	}
	if nodeID <= 0 {
		nodeID = RunInfoFrom(ctx).IntentID
	}
	id, err := LootRecord(ctx, taskID, nodeID, t.worker, in)
	if err == nil {
		t.writes.Loot++
	}
	return id, err
}

func (t *ToolSet) recordLoot() actool.Tool {
	return writeTool("record_loot", "记录当前任务实际取得的结构化战利品（AK/SK、数据库口令、JWT 密钥、会话令牌、内网段、SSRF 入口等）。发现不等于验证成功；任务和来源由系统绑定，重复记录自动去重。", lootSchema(), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var in db.LootInput
		if err := json.Unmarshal(raw, &in); err != nil {
			return actool.Errorf("无效战利品参数"), nil
		}
		id, err := t.saveLoot(ctx, 0, in)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return actool.Text(fmt.Sprintf("loot recorded: %d", id)), nil
	})
}
