package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"lansu/db"
	actool "xbai/tool"
)

// BranchStallLimitResolver returns the active LATS-Lite consecutive-stall limit
// configured in settings. Wired by the server; nil falls back to default (3).
var BranchStallLimitResolver func() int

func activeBranchStallLimit() int {
	if BranchStallLimitResolver != nil {
		if v := BranchStallLimitResolver(); v >= db.MinBranchStallLimit {
			return v
		}
	}
	return db.DefaultBranchStallLimit
}

// reflexionWorkerGuide is code-owned (non-editable) guidance injected into
// workers so concurrent executors actively consult and contribute to the
// task's live Online Reflexion board.
const reflexionWorkerGuide = `

【在线反思板协作纪律（Online Reflexion）】
1. **动手前先避坑**：启动态势中的 reflections 是本任务其他并发 Worker、独立复核者（Retester）与人工实时写回的避坑经验（如已验证无效的 Payload、WAF 拦截特征、误报陷阱、推翻的假设）。禁止在没有明确新绕过思路的前提下重复尝试 reflections 中已证伪的 failed_action。
2. **受阻/证伪立即共享**：当你遇到 WAF/限流拦截（waf_blocked）、明确走不通的死胡同（dead_end）、关键假设被推翻（assumption_failed）或工具/环境故障（tool_error）时，立即调用 record_reflection 写清 target、failed_action、root_cause 和 next_strategy（脱敏，禁止写入真实凭据），让同任务其他并发 Worker 和规划者秒级避雷。`

// reflexionPlannerGuide is code-owned (non-editable) guidance injected into
// the planner so it leverages both Online Reflexion lessons and LATS-Lite
// branch_health signals for pruning and backtracking.
const reflexionPlannerGuide = `

【在线反思板与 LATS 分支回溯纪律】
- 启动态势中的 reflections 汇聚了全任务实时失败归因与独立复核驳回教训；branch_health 按顶层分支展示进展与连续停滞次数（status=productive/cooling/pruned）：
  1. **尊重剪枝与冷却**：status="pruned" 的分支已连续多轮无有效新进展并被系统自动降权；除非出现全新材料性机理或反思中给出的明确替代打法（next_strategy），否则立即回溯并把新意图派向其他未覆盖的高价值入口面。
  2. **不重复踩坑**：派发 add_intent 前核对 reflections，禁止生成与已有 failed_action 雷同的意图；若针对同一目标换打法，必须在 hypothesis/summary 中明确如何绕开 root_cause。
  3. **放大优势分支**：已产出 finding 的分支（findings_yielded>0）已被自动提权，优先沿着其后续利用链深挖。`

const bootstrapIntentNotice = `

【Bootstrap 首探快车道模式】本条意图是开局有界快速侦察与高信号直探：
1. 优先用极精炼步骤摸清入口指纹、核心功能面、认证边界与高危暴露点；
2. 每拿到可核验的真实观察立即通过 insert_assets / record_fact(confidence=observed) 写回黑板；
3. 若直接命中高置信可复现漏洞，按证据规约立即 report_finding；
4. 若发现入口复杂、需多路展开或遇明显阻断，及时用 record_reflection 写清原因并快速收尾，把干净事实交回规划者做多分支并发编排——不要在单条 Bootstrap 意图里无休止耗尽步数。`

func (t *ToolSet) recordReflection() actool.Tool {
	return t.writeExpTool(
		"record_reflection",
		"向当前任务的「在线反思板」写入一条实时避坑/归因经验，立即对同任务所有并发 Worker 和 Planner 可见（同类条目自动去重累加命中次数）。遇到 WAF 拦截、死胡同、假设被推翻或误报教训时调用；禁止写入密码、Token、Cookie 等明文凭据。",
		obj(map[string]any{
			"category": map[string]any{
				"type":        "string",
				"enum":        []string{"dead_end", "waf_blocked", "false_positive", "assumption_failed", "tool_error", "pivot"},
				"description": "反思分类：dead_end(死胡同) / waf_blocked(WAF或限流拦截) / false_positive(误报陷阱) / assumption_failed(假设被推翻) / tool_error(工具或环境阻塞) / pivot(方向切换建议)",
			},
			"target":        str("受影响的目标资产、接口路径或参数（简洁准确）"),
			"failed_action": str("尝试过但失败/被拦/被证伪的具体动作或手法"),
			"root_cause":    str("客观归因：为何失败或被判定无效（基于真实观察，不臆造）"),
			"next_strategy": str("对同任务后续 Worker/Planner 的明确避坑规则或替代突破思路"),
			"severity": map[string]any{
				"type":        "string",
				"enum":        []string{"high", "medium", "low"},
				"description": "重要程度：WAF 全站拦截/高危误报陷阱标 high，常规死胡同标 medium",
			},
			"intent_id": idp("可选，关联的意图 ID；省略时自动绑定当前执行的意图"),
		}, "category", "failed_action", "root_cause"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				Category     string          `json:"category"`
				Target       string          `json:"target"`
				FailedAction string          `json:"failed_action"`
				RootCause    string          `json:"root_cause"`
				NextStrategy string          `json:"next_strategy"`
				Severity     string          `json:"severity"`
				IntentID     json.RawMessage `json:"intent_id"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return actool.Errorf(fmt.Sprintf("无效反思参数：%v", err)), nil
			}
			intentID := pid(in.IntentID)
			if intentID <= 0 {
				if t.ownerNode > 0 {
					if n, err := t.ts.GetNode(t.ownerNode); err == nil && n != nil && n.Kind == db.KindIntent {
						intentID = t.ownerNode
					}
				}
			}
			if intentID <= 0 {
				intentID = RunInfoFrom(ctx).IntentID
			}
			source := "worker"
			switch strings.ToLower(strings.TrimSpace(t.worker)) {
			case "planner":
				source = "planner"
			case "mainagent", "human":
				source = "human"
			case "retester":
				source = "retester"
			}
			id, deduped, err := t.ts.RecordReflection(db.ReflectionInput{
				IntentID:     intentID,
				Source:       source,
				Category:     in.Category,
				Target:       in.Target,
				FailedAction: in.FailedAction,
				RootCause:    in.RootCause,
				NextStrategy: in.NextStrategy,
				Severity:     in.Severity,
			})
			if err != nil {
				return actool.Errorf(fmt.Sprintf("写入反思板失败：%v", err)), nil
			}
			t.writes.Reflections++
			if t.notify != nil && source == "human" {
				t.notify()
			}
			if deduped {
				return actool.Text(fmt.Sprintf("reflection updated (deduplicated hit_count+1): #%d", id)), nil
			}
			return actool.Text(fmt.Sprintf("reflection recorded: #%d", id)), nil
		},
	)
}

func compactReflections(list []db.Reflection) []map[string]any {
	if len(list) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(list))
	for _, r := range list {
		m := map[string]any{
			"id":            r.ID,
			"source":        r.Source,
			"category":      r.Category,
			"failed_action": r.FailedAction,
			"root_cause":    r.RootCause,
			"severity":      r.Severity,
			"hit_count":     r.HitCount,
		}
		if r.Target != "" {
			m["target"] = r.Target
		}
		if r.NextStrategy != "" {
			m["next_strategy"] = r.NextStrategy
		}
		if r.IntentID != nil && *r.IntentID > 0 {
			m["intent_id"] = *r.IntentID
		}
		if r.BranchRootID != nil && *r.BranchRootID > 0 {
			m["branch_root_id"] = *r.BranchRootID
		}
		out = append(out, m)
	}
	return out
}

func compactBranchHealth(list []db.BranchHealth) []map[string]any {
	if len(list) == 0 {
		return nil
	}
	const capBranches = 16
	if len(list) > capBranches {
		list = list[:capBranches]
	}
	out := make([]map[string]any, 0, len(list))
	for _, b := range list {
		m := map[string]any{
			"root_intent_id":     b.RootIntentID,
			"root_summary":       b.RootSummary,
			"status":             b.Status,
			"total_intents":      b.TotalIntents,
			"open_intents":       b.OpenIntents,
			"running_intents":    b.RunningIntents,
			"facts_yielded":      b.FactsYielded,
			"findings_yielded":   b.FindingsYielded,
			"branch_value":       b.BranchValue,
			"consecutive_stalls": b.ConsecutiveStalls,
		}
		if b.ConfirmedFindings > 0 {
			m["confirmed_findings"] = b.ConfirmedFindings
		}
		if b.EvidenceReadyFindings > 0 {
			m["evidence_ready_findings"] = b.EvidenceReadyFindings
		}
		if b.AttackSurface > 0 {
			m["attack_surface"] = b.AttackSurface
		}
		if b.ReflectionsCount > 0 {
			m["reflections_count"] = b.ReflectionsCount
		}
		if b.PrunedIntents > 0 {
			m["pruned_intents"] = b.PrunedIntents
		}
		if b.LatestReflection != "" {
			m["latest_reflection"] = b.LatestReflection
		}
		out = append(out, m)
	}
	return out
}
