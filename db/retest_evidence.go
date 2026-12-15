package db

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// IsLiveExecutionTool reports whether toolName produces real live network or
// command execution output acceptable as mode=live baseline/proof evidence.
func IsLiveExecutionTool(name string) bool {
	return liveExecutionTool(name)
}

func liveExecutionTool(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "bash", "webfetch", "auth_request", "auth_diff_readonly", "auth_browser",
		"traffic_get", "batch_probe", "oast_poll", "reprobe_finding_readonly",
		"browser_get", "http_get", "send_http_request":
		return true
	}
	if strings.HasPrefix(name, "shell_") || strings.HasPrefix(name, "capture_task_") || strings.HasPrefix(name, "mcp__browser__browser_") {
		return true
	}
	if strings.HasPrefix(name, "mcp__apitest__") {
		switch strings.TrimPrefix(name, "mcp__apitest__") {
		case "httpraw", "authmatrixtest", "idorprobe", "sqliautoprobe", "sqliprovepoc", "fuzzapiendpoints", "probeendpoints", "graphqlintrospect", "executeworkflow", "executeservicechange", "querypostgres", "querymysql", "querymssql", "mongofind", "essearch", "grpccall", "websocket_receive":
			return true
		}
	}
	return false
}

// Resolves current retest references against actual successful execution rows
// or task-owned traffic snapshots. Text supplied by a model is never evidence.
func (d *DB) RetestExecutionEvidence(ctx context.Context, r *FindingRetest, refs []ValidationRef, traffic []ValidationSnapshot) ([]ValidationSnapshot, error) {
	if len(refs) < 2 || len(refs) > 8 {
		return nil, errors.New("需要2..8条本轮真实证据")
	}
	var exp int64
	if err := d.QueryRowContext(ctx, `SELECT t.exploration_id FROM findings f JOIN tasks t ON t.id=f.task_id WHERE f.id=$1`, r.FindingID).Scan(&exp); err != nil {
		return nil, err
	}
	result := []ValidationSnapshot{}
	seen := map[string]bool{}
	baseline, proof := false, false
	for _, ref := range refs {
		key := ref.Kind + ":" + ref.ID
		if seen[key] {
			return nil, errors.New("正常对照和证明必须是独立记录")
		}
		seen[key] = true
		var value ValidationSnapshot
		value.Ref = ref
		switch ref.Kind {
		case "command", "conversation_command":
			id, err := strconv.ParseInt(ref.ID, 10, 64)
			if err != nil {
				return nil, errors.New("执行记录ID无效")
			}
			var input, output string
			var observed time.Time
			if ref.Kind == "command" {
				err = d.QueryRowContext(ctx, `SELECT COALESCE(u.tool,''),COALESCE(u.detail,''),COALESCE(v.detail,''),u.created_at FROM activity u JOIN activity v ON v.exploration_id=u.exploration_id AND v.worker IS NOT DISTINCT FROM u.worker AND v.tool_use_id=u.tool_use_id AND v.kind='tool_result' WHERE u.id=$1 AND u.exploration_id=$2 AND u.kind='tool_use' AND u.tool_use_id<>'' AND v.id>u.id AND NOT v.is_error ORDER BY v.id DESC LIMIT 1`, id, exp).Scan(&value.Tool, &input, &output, &observed)
			} else {
				if r.ConversationID == nil {
					return nil, errors.New("复测会话缺失")
				}
				err = d.QueryRowContext(ctx, `SELECT COALESCE(u.tool,''),COALESCE(u.detail,''),COALESCE(v.detail,''),u.created_at FROM conversation_activities u JOIN conversation_activities v ON v.conversation_id=u.conversation_id AND v.worker IS NOT DISTINCT FROM u.worker AND v.tool_use_id=u.tool_use_id AND v.kind='tool_result' WHERE u.id=$1 AND u.conversation_id=$2 AND u.kind='tool_use' AND u.tool_use_id<>'' AND v.id>u.id AND NOT v.is_error ORDER BY v.id DESC LIMIT 1`, id, *r.ConversationID).Scan(&value.Tool, &input, &output, &observed)
			}
			if err != nil {
				return nil, errors.New("没有本任务成功执行的原始记录")
			}
			if !liveExecutionTool(value.Tool) {
				return nil, errors.New("静态索引或写入工具不是实际验证")
			}
			if len(input)+len(output) > 256<<10 {
				return nil, errors.New("验证记录过大，请引用聚焦输出")
			}
			value.Content = "INPUT\n" + input + "\nOUTPUT\n" + output
			value.ObservedAt = observed
		case "traffic":
			found := false
			for _, snapshot := range traffic {
				if snapshot.Ref.ID == ref.ID {
					value = snapshot
					value.Ref = ref
					found = true
					break
				}
			}
			if !found {
				return nil, errors.New("流量未绑定到本漏洞")
			}
		default:
			return nil, errors.New("证据类型无效")
		}
		if value.Static || value.ObservedAt.Before(r.CreatedAt) {
			return nil, fmt.Errorf("证据 %s 不是本轮产生的实际观察", key)
		}
		if ref.Role == "baseline" {
			baseline = true
		}
		if ref.Role == "proof" {
			proof = true
		}
		result = append(result, value)
	}
	if !baseline || !proof {
		return nil, errors.New("需要本轮正常对照baseline与证明proof")
	}
	return result, nil
}
