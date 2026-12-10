package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"lansu/db"
	actool "xbai/tool"
)

const maxReadNodesBatch = 32

func (t *ToolSet) readNodes() actool.Tool {
	return t.readExpTool("read_nodes",
		"一次批量读取 1–32 个本任务或直接关联任务的探索图节点详情（省去多次 node_detail 往返）。支持传入 known_versions（{\"节点ID\": 版本号}）做条件读取：若节点 content_version 未变且未传 force_full=true，则仅返回 unchanged=true，大幅减少重复输入 Token。",
		obj(map[string]any{
			"ids":            map[string]any{"type": "array", "minItems": 1, "maxItems": maxReadNodesBatch, "items": idp("探索图节点 id"), "description": "要批量读取的探索图节点 id 列表（1–32 个）"},
			"known_versions": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "integer"}, "description": "可选：已留在当前上下文里的节点版本号映射（如 {\"42\": 3}）；版本一致时返回 unchanged=true"},
			"force_full":     map[string]any{"type": "boolean", "description": "true 时忽略 known_versions 始终返回完整节点内容"},
		}, "ids"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IDs           []json.RawMessage `json:"ids"`
				KnownVersions map[string]int    `json:"known_versions"`
				ForceFull     bool              `json:"force_full"`
			}
			_ = json.Unmarshal(in, &a)
			ids := parseNodeIDs(a.IDs)
			if len(ids) == 0 {
				return actool.Errorf("ids 必填，至少 1 个节点 id"), nil
			}
			if len(ids) > maxReadNodesBatch {
				ids = ids[:maxReadNodesBatch]
			}
			seen := make(map[int64]bool, len(ids))
			items := make([]map[string]any, 0, len(ids))
			var missing []int64
			var fullNodes []*db.Node
			fullIdx := map[int64]int{}

			for _, id := range ids {
				if id <= 0 || seen[id] {
					continue
				}
				seen[id] = true
				n, err := t.ts.GetNodeWithSources(id)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if n == nil {
					missing = append(missing, id)
					continue
				}
				if !a.ForceFull && a.KnownVersions != nil {
					if known, ok := a.KnownVersions[strconv.FormatInt(id, 10)]; ok && known == n.ContentVersion {
						items = append(items, map[string]any{
							"id":              n.ID,
							"kind":            n.Kind,
							"state":           n.State,
							"content_version": n.ContentVersion,
							"unchanged":       true,
						})
						continue
					}
				}
				fullIdx[n.ID] = len(items)
				fullNodes = append(fullNodes, n)
				items = append(items, map[string]any{"id": n.ID})
			}
			if len(fullNodes) > 0 {
				if err := t.ts.PopulateFindingTrafficIDs(fullNodes); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				for _, n := range fullNodes {
					items[fullIdx[n.ID]] = map[string]any{
						"id":              n.ID,
						"kind":            n.Kind,
						"state":           n.State,
						"content_version": n.ContentVersion,
						"unchanged":       false,
						"node":            n,
					}
				}
			}
			return jsonResult(map[string]any{
				"items":   items,
				"missing": missing,
			})
		})
}

func (t *ToolSet) orchestrationState() actool.Tool {
	return t.readExpTool("orchestration_state",
		"读取当前任务的版本化能力（身份/角色/租户/解密链/内网跳板）、待校准冲突、最近事实修订记录及被标为 requires_review/superseded 的节点，用于检查前提是否失效并决定重开或止损。",
		obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			if t.ts == nil || t.taskID <= 0 {
				return actool.Errorf("需要任务上下文"), nil
			}
			snap, err := t.ts.OrchestrationState(ctx, t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(snap)
		})
}

func (t *ToolSet) publishCapability() actool.Tool {
	return writeTool("publish_capability",
		"将已实测验证的新能力（登录身份 identity、高权角色 role、跨租户 tenant、加解密链 decryption、新可达入口 endpoint、内网跳板/网段 intranet_pivot）登记为带版本号的能力对象，并自动派发一条高优先级增量探索意图。禁止在参数里传明文密码/Cookie/Token，凭据引用走 session_ref。",
		obj(map[string]any{
			"kind":        map[string]any{"type": "string", "enum": []string{"identity", "role", "tenant", "decryption", "endpoint", "intranet_pivot"}, "description": "能力类型"},
			"scope_url":   str("能力适用的应用入口 URL 或内网目标（如 https://app.example.com 或 10.10.0.0/24），禁止含明文凭据"),
			"principal":   str("主体标识（如 admin / user_b / pivot_host_10_0_0_5）"),
			"description": str("已实测验证的能力边界说明"),
			"evidence_id": idp("证明该能力已成立的 observed fact 节点 id"),
			"session_ref": str("可选：当前任务目录内相对产物路径引用（不传明文 Cookie/Token）"),
			"roles":       map[string]any{"type": "array", "items": str("角色名")},
			"tenants":     map[string]any{"type": "array", "items": str("租户名")},
		}, "kind", "description", "evidence_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil || t.taskID <= 0 {
				return actool.Errorf("需要任务上下文"), nil
			}
			var a struct {
				Kind        string          `json:"kind"`
				ScopeURL    string          `json:"scope_url"`
				Principal   string          `json:"principal"`
				Description string          `json:"description"`
				EvidenceID  json.RawMessage `json:"evidence_id"`
				SessionRef  string          `json:"session_ref"`
				Roles       []string        `json:"roles"`
				Tenants     []string        `json:"tenants"`
			}
			if json.Unmarshal(in, &a) != nil {
				return actool.Errorf("参数格式无效"), nil
			}
			res, err := t.ts.PublishCapability(ctx, t.taskID, t.ownerNode, db.PublishCapabilityInput{
				Kind:        a.Kind,
				ScopeURL:    a.ScopeURL,
				Principal:   a.Principal,
				Description: a.Description,
				EvidenceID:  pid(a.EvidenceID),
				SessionRef:  a.SessionRef,
				Roles:       a.Roles,
				Tenants:     a.Tenants,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if res.Created && t.notify != nil {
				t.notify()
			}
			return jsonResult(res)
		})
}

func (t *ToolSet) invalidateCapability() actool.Tool {
	return writeTool("invalidate_capability",
		"当已登记的登录会话、解密链或内网跳板能力失效（401/被踢/端口断连）时调用：用新的 observed 事实将其标为 stale，并自动阻塞依赖该能力的排队意图，避免后续 Worker 白耗轮次。",
		obj(map[string]any{
			"capability_id": idp("task_capabilities 能力 id"),
			"evidence_id":   idp("证明能力已失效的新 observed fact 节点 id"),
			"reason":        str("失效原因说明"),
		}, "capability_id", "evidence_id", "reason"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil || t.taskID <= 0 {
				return actool.Errorf("需要任务上下文"), nil
			}
			var a struct {
				CapabilityID json.RawMessage `json:"capability_id"`
				EvidenceID   json.RawMessage `json:"evidence_id"`
				Reason       string          `json:"reason"`
			}
			if json.Unmarshal(in, &a) != nil {
				return actool.Errorf("参数格式无效"), nil
			}
			blocked, err := t.ts.InvalidateCapability(ctx, t.taskID, pid(a.CapabilityID), pid(a.EvidenceID), a.Reason)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.notify != nil {
				t.notify()
			}
			return jsonResult(map[string]any{
				"invalidated":     true,
				"blocked_intents": blocked,
			})
		})
}

func (t *ToolSet) recordAssertion() actool.Tool {
	return writeTool("record_assertion",
		"为 observed 事实登记结构化断言（context_key, subject, predicate, value）。同一上下文下若与既有活跃断言矛盾，系统自动创建冲突并派发独立校准意图，防止错误结论静默传播。",
		obj(map[string]any{
			"fact_id":     idp("关联的 observed fact 节点 id"),
			"context_key": str("应用+主体+环境上下文标识（如 app.example.com|user_b|prod）"),
			"subject":     str("断言对象（如 POST /api/orders/cancel）"),
			"predicate":   str("断言属性（如 idor_vulnerable / requires_admin / waf_blocks_sqli）"),
			"value":       map[string]any{"description": "断言值（任意合法 JSON，如 true/false/字符串/对象）"},
		}, "fact_id", "context_key", "subject", "predicate", "value"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil || t.taskID <= 0 {
				return actool.Errorf("需要任务上下文"), nil
			}
			var a struct {
				FactID     json.RawMessage `json:"fact_id"`
				ContextKey string          `json:"context_key"`
				Subject    string          `json:"subject"`
				Predicate  string          `json:"predicate"`
				Value      json.RawMessage `json:"value"`
			}
			if json.Unmarshal(in, &a) != nil {
				return actool.Errorf("参数格式无效"), nil
			}
			res, err := t.ts.RecordAssertion(ctx, t.taskID, t.ownerNode, db.AssertionInput{
				FactID:     pid(a.FactID),
				ContextKey: a.ContextKey,
				Subject:    a.Subject,
				Predicate:  a.Predicate,
				Value:      a.Value,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(res.ConflictIDs) > 0 && t.notify != nil {
				t.notify()
			}
			return jsonResult(res)
		})
}

func (t *ToolSet) correctFact() actool.Tool {
	return writeTool("correct_fact",
		"当取得新的独立实测证据推翻早期判断时调用：保留旧事实审计记录并将其标为 superseded，同时沿探索图递归标记所有下游受影响节点为 requires_review、自动阻塞失效排队意图、重开误判目标并回退受影响漏洞复核状态。",
		obj(map[string]any{
			"fact_id":     idp("被推翻的旧 fact 节点 id"),
			"evidence_id": idp("用于替代的新 observed fact 节点 id（需来自独立验证）"),
			"reason":      str("明确修订原因与差异依据"),
		}, "fact_id", "evidence_id", "reason"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil || t.taskID <= 0 {
				return actool.Errorf("需要任务上下文"), nil
			}
			var a struct {
				FactID     json.RawMessage `json:"fact_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
			}
			if json.Unmarshal(in, &a) != nil {
				return actool.Errorf("参数格式无效"), nil
			}
			res, err := t.ts.CorrectFact(ctx, t.taskID, t.ownerNode, pid(a.FactID), pid(a.EvidenceID), a.Reason)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.notify != nil {
				t.notify()
			}
			return jsonResult(res)
		})
}

// formatNodeDetailConditional returns a minimal unchanged marker when known_version
// matches n.ContentVersion and forceFull is false.
func formatNodeDetailConditional(n *db.Node, knownVersion *int, forceFull bool) (actool.Result, bool, error) {
	if n == nil || forceFull || knownVersion == nil {
		return actool.Result{}, false, nil
	}
	if *knownVersion == n.ContentVersion {
		res, err := jsonResult(map[string]any{
			"id":              n.ID,
			"kind":            n.Kind,
			"state":           n.State,
			"content_version": n.ContentVersion,
			"unchanged":       true,
			"note":            fmt.Sprintf("节点 #%d (v%d) 内容未变化，请直接复用当前上下文中的既有副本；如需重读全文传 force_full=true。", n.ID, n.ContentVersion),
		})
		return res, true, err
	}
	return actool.Result{}, false, nil
}

func parseNodeIDs(raws []json.RawMessage) []int64 {
	out := make([]int64, 0, len(raws))
	for _, raw := range raws {
		if id := pid(raw); id > 0 {
			out = append(out, id)
		}
	}
	return out
}

// suppress unused warning if strings only used in validation
var _ = strings.TrimSpace
