package agent

import (
	"context"
	"encoding/json"
	"fmt"

	"lansu/db"
	actool "xbai/tool"
)

var SourceSinkEnabled func() bool
var SourceSinkRecord func(context.Context, int64, int64, string, db.SourceSinkInput) (int64, error)

func sourceSinkEnabled() bool { return SourceSinkEnabled != nil && SourceSinkEnabled() }

func sourceSinkSchema() map[string]any {
	return obj(map[string]any{
		"sink_type":       map[string]any{"type": "string", "enum": []string{"sql_injection", "command_exec", "ssrf", "path_traversal", "file_upload", "deserialization", "ssti", "xxe", "open_redirect", "auth_bypass", "idor", "other"}},
		"route_path":      str("源码中定位到的路由/接口路径，如 /api/v1/orders/{id}"),
		"http_method":     str("可选：GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS"),
		"param_spec":      map[string]any{"type": "array", "description": "进入该 sink 的参数构造元数据（非现成 payload）", "items": obj(map[string]any{"name": str("参数名"), "in": map[string]any{"type": "string", "enum": []string{"query", "path", "body", "header", "cookie"}}, "shape": str("形态/类型提示，如 int id、json {role}"), "required": map[string]any{"type": "boolean"}, "note": str("可选说明")}, "name")},
		"auth_gap":        map[string]any{"type": "string", "enum": []string{"none", "partial", "missing", "unknown"}, "description": "鉴权拦截器对该路由的覆盖情况"},
		"auth_gap_note":   str("鉴权盲区依据：哪个拦截器/中间件未覆盖、在哪个源码位置判断"),
		"source_ref":      str("源码位置，如 src/api/order.go:L128 或类/方法名，禁止编造"),
		"basis":           str("静态依据：数据流如何从入口到达该 sink，鉴权如何缺失"),
		"confidence":      map[string]any{"type": "string", "enum": []string{"observed", "inferred", "unknown"}},
		"status":          str("unverified/confirmed/refuted/ignored；省略默认 unverified，未实证不得标 confirmed"),
		"target_asset_id": map[string]any{"type": "integer", "description": "可选：本任务已授权且已关联的目标资产 ID"},
		"finding_id":      map[string]any{"type": "integer", "description": "可选：本任务内对应的 finding ID"},
	}, "sink_type", "route_path", "source_ref", "basis", "confidence")
}

func (t *ToolSet) saveSourceSink(ctx context.Context, nodeID int64, in db.SourceSinkInput) (int64, error) {
	if !sourceSinkEnabled() || SourceSinkRecord == nil {
		return 0, fmt.Errorf("源码审计台账自动记录已关闭")
	}
	taskID := t.taskID
	if taskID <= 0 {
		taskID = RunInfoFrom(ctx).TaskID
	}
	if taskID <= 0 {
		return 0, fmt.Errorf("源码审计台账需要当前任务上下文")
	}
	if nodeID <= 0 {
		nodeID = t.ownerNode
	}
	if nodeID <= 0 {
		nodeID = RunInfoFrom(ctx).IntentID
	}
	id, err := SourceSinkRecord(ctx, taskID, nodeID, t.worker, in)
	if err == nil {
		t.writes.SourceSinks++
	}
	return id, err
}

func (t *ToolSet) recordSourceSink() actool.Tool {
	return writeTool("record_source_sink", "记录灰盒/白盒源码审计里静态定位到的危险 sink（路由 + 鉴权拦截盲区 + 参数构造元数据 + 源码位置）。这是静态假设台账，发现不等于确认漏洞；任务与来源由系统绑定，按 (sink 类型, 路由, 源码位置) 去重。不保存可直接重放的完整请求，动态验证仍走不变的资产授权边界。", sourceSinkSchema(), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var in db.SourceSinkInput
		if err := json.Unmarshal(raw, &in); err != nil {
			return actool.Errorf("无效源码审计参数"), nil
		}
		id, err := t.saveSourceSink(ctx, 0, in)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return actool.Text(fmt.Sprintf("source sink recorded: %d", id)), nil
	})
}
