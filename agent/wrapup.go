package agent

import (
	"strings"

	session "xbai/session"
)

// 收尾提示词(wrap-up / settlement prompt):当 agent 因【步数耗尽(MaxTurns)】或
// 【超时(run_seconds/MaxDuration)】被终止时,SDK 的 settlement 阶段会注入这段提示,
// 让 agent 先把已识别但未写回的内容落库、再输出一句总结,避免烂尾。
//
// 每个 agent 的收尾提示词可在后台按需覆盖(存 agents.wrapup_prompt),留空则用这里的
// 内置默认。仅【提示词正文】可编辑;禁用哪些工具、收尾自身给几轮预算属代码固定策略。

// WrapupOverride, if set, returns the stored wrap-up prompt for an agent key and
// whether a non-empty one exists. Wired by the server to the agents table (like
// PromptOverride for system prompts). nil / empty → the built-in default is used.
var WrapupOverride func(agentKey string) (string, bool)

// WrapupMaxTurnsOverride, if set, returns the admin-configured turn budget for the
// wrap-up phase of an agent and whether a positive one exists. Wired to the agents
// table. nil / ≤0 → the built-in per-agent default (wrapupTurnDefaults) is used.
var WrapupMaxTurnsOverride func(agentKey string) (int, bool)

// 内置默认收尾提示词,按 agent key 索引。worker 复用历史上硬编码的 settleWrapUpPrompt
// (定义在 worker.go),planner/mainagent 各有一版;未命中的(自定义 agent)走通用兜底。
var wrapupDefaults = map[string]string{
	"worker":            settleWrapUpPrompt,
	"pentest":           settleWrapUpPrompt,
	"auth_logic_tester": settleWrapUpPrompt,
	"injection_tester":  settleWrapUpPrompt,
	"client_xss_tester": settleWrapUpPrompt,
	"js_analyst":        analysisWrapUpDefault,
	"component_analyst": analysisWrapUpDefault,
	"planner":           plannerWrapUpDefault,
	"mainagent":         mainAgentWrapUpDefault,
	"auto":              autoWrapUpDefault,
	"claude_sdk":        autoWrapUpDefault,
	"goals":             goalsWrapUpDefault,
}

// wrapupTurnDefaults: 各 agent 收尾阶段【自身】的轮数预算内置默认(可被后台 >0 覆盖)。
// 均给 10 轮,保证收尾阶段有足够步数落库。未命中走 genericWrapupTurns。
var wrapupTurnDefaults = map[string]int{
	"worker":            10,
	"pentest":           10,
	"auth_logic_tester": 10,
	"injection_tester":  10,
	"client_xss_tester": 10,
	"js_analyst":        6,
	"component_analyst": 6,
	"planner":           10,
	"mainagent":         10,
	"auto":              3,
	"claude_sdk":        3,
	"goals":             3,
}

// autoSettlementDisabledTools lists blocking, spawning, and mutating controller
// tools disabled during Auto/SDK settlement so the 2-minute wrap-up window is
// never consumed by starting reviews, waiting on delegations, polling tasks, or
// forcibly pausing healthy background tasks.
var autoSettlementDisabledTools = []string{
	"start_agent_task",
	"spawn_task",
	"continue_agent_task",
	"stop_agent_task",
	"pause_task",
	"steer_agent_task",
	"add_task_hint",
	"request_agent_task_review",
	"start_agent_task_step",
	"control_agent_task_step",
	"wait_agent_result",
	"wait_agent_updates",
	"get_agent_task",
	"get_agent_task_step",
	"delegate_agent",
	"delegate_task_analysis",
	"discover_assets",
}

const genericWrapupTurns = 10

const autoWrapUpDefault = "你的总控会话运行预算已用尽，即将结束本轮对话。禁止发起新任务、禁止发起独立验收（request_agent_task_review）、禁止调用任何等待/轮询类工具，也不要因总控会话到点而暂停仍在后台正常运行的任务。请直接基于当前已掌握的真实状态，用清晰简洁的纯文本向用户汇报：(1) 已创建/跟进的任务 ID 与当前状态（仍在后台运行的任务明确告知可继续跟进）；(2) 已确认的漏洞、关键事实与资产覆盖进展；(3) 当前阻塞项或建议的下一步。"

const analysisWrapUpDefault = "你即将因预算耗尽被终止。不要再运行新命令或扩展分析范围。请先把已完成但未落库的分析结论写回——事实用 record_fact、进度用 save_investigation_progress、已就绪的结构化材料交付用 publish_material_analysis；最后单独用一句话纯文本总结已覆盖范围、关键结论与未完成项。"

const goalsWrapUpDefault = "目标拆解即将因预算耗尽结束。不要再继续分析。请立即把当前已确定的约束（如有，set_constraints）、资产范围（如有，add_task_scope）与最终子目标（set_goals）落库后结束。"

const plannerWrapUpDefault = "你本轮规划的步数即将用尽——注意只是【这一轮】结束,系统之后仍会随态势变化再次唤醒你继续规划,并非任务终止,你无需在此收束整个规划。请把本轮已经想清楚的结论落地、别让这一轮白跑,但也【不要为了收尾硬凑意图】(本轮 0 个意图仍是完全正常的结果)：(1) 若已判断出【当前就该派发】的探索方向,用一次 add_intent 批量提交(想好的别憋着不发);(2) 对已被某发现/事实证明达成的目标,调 prove_goal 标记 met(别漏判);(3) 若识别出需要分步的串行利用链,用 TodoWrite 记下,便于下次唤醒接着派。做完直接结束本轮,无需输出总结文本。"

const mainAgentWrapUpDefault = "你的步数即将用尽,本次交互就要结束。不要再发起新的探索/操作。请**单独用一句话纯文本**向用户总结当前进展、关键结论,以及建议的下一步。"

const genericWrapUpDefault = "你即将因预算耗尽被终止。请先把已完成但未落库的结果写回,再**单独用一句话纯文本**总结你做了什么、得到哪些关键结论(这句会作为本次运行的结果展示)。"

// WrapupDefault returns the built-in default wrap-up prompt for an agent key —
// used by the admin UI as the "restore default" value and empty-field placeholder.
func WrapupDefault(agentKey string) string {
	if d, ok := wrapupDefaults[agentKey]; ok {
		return d
	}
	return genericWrapUpDefault
}

// WrapupTurnsDefault returns the built-in wrap-up turn budget for an agent key —
// used by the admin UI as the "0 = default N" hint.
func WrapupTurnsDefault(agentKey string) int {
	if n, ok := wrapupTurnDefaults[agentKey]; ok {
		return n
	}
	return genericWrapupTurns
}

// resolveWrapup returns the effective wrap-up prompt: the DB override (if set and
// non-empty) over the built-in default.
func resolveWrapup(agentKey string) string {
	if WrapupOverride != nil {
		if t, ok := WrapupOverride(agentKey); ok && strings.TrimSpace(t) != "" {
			return t
		}
	}
	return WrapupDefault(agentKey)
}

// resolveWrapupTurns returns the effective wrap-up turn budget: a positive DB
// override over the built-in per-agent default.
func resolveWrapupTurns(agentKey string) int {
	if WrapupMaxTurnsOverride != nil {
		if v, ok := WrapupMaxTurnsOverride(agentKey); ok && v > 0 {
			return v
		}
	}
	return WrapupTurnsDefault(agentKey)
}

// wrapupSettlement builds the settlement config for an agent's run. Prompt and the
// turn budget are admin-editable per agent; disabled tools are code-owned policy so
// a user can't edit away the "stop probing" guardrail. Resolved fresh each run
// (reads DB live), so edits apply on the next run without a restart.
func wrapupSettlement(agentKey string, disabledTools []string) *session.Settlement {
	return &session.Settlement{
		Prompt:        resolveWrapup(agentKey),
		DisabledTools: disabledTools,
		MaxTurns:      resolveWrapupTurns(agentKey),
	}
}

// chatWrapupSettlement builds the settlement config for conversational agents,
// disabling blocking/spawning orchestration tools on controller roles so the
// bounded settlement window always finishes with a clean user-facing summary.
func chatWrapupSettlement(agentKey string) *session.Settlement {
	if agentKey == "auto" || agentKey == "claude_sdk" {
		return wrapupSettlement(agentKey, append([]string(nil), autoSettlementDisabledTools...))
	}
	return wrapupSettlement(agentKey, nil)
}

// ---------- 任务级超时收尾词（见 docs/任务级超时与收尾设计.md）----------
//
// 与 per-run 收尾词是【两套】：per-run 是"你这一次 run 的预算用完了"；任务超时是
// "整个任务到点、即将结束"。语义常相反（尤其 planner：per-run 说"别停继续规划"，
// 任务超时说"到点停止规划、做最后判定"）。只给 worker/planner 配置。

// WrapupTaskTimeoutOverride / …TurnsOverride：任务超时收尾词与轮数的 DB 覆盖
// （wire 到 agents.task_timeout_wrapup_prompt / _max_turns，仅 worker/planner）。
var (
	WrapupTaskTimeoutOverride      func(agentKey string) (string, bool)
	WrapupTaskTimeoutTurnsOverride func(agentKey string) (int, bool)
)

var taskTimeoutWrapupDefaults = map[string]string{
	"worker":            workerTaskTimeoutDefault,
	"pentest":           workerTaskTimeoutDefault,
	"auth_logic_tester": workerTaskTimeoutDefault,
	"injection_tester":  workerTaskTimeoutDefault,
	"client_xss_tester": workerTaskTimeoutDefault,
	"js_analyst":        analysisTaskTimeoutDefault,
	"component_analyst": analysisTaskTimeoutDefault,
	"planner":           plannerTaskTimeoutDefault,
}

const analysisTaskTimeoutDefault = "**整个任务已到达超时上限，即将结束**。这是最后机会：(1) 把已完成的分析事实（record_fact）、研究记录、进度检查点（save_investigation_progress）或结构化分析交付（publish_material_analysis）落库；(2) 不要再启动任何新命令或扩展读取；(3) **最后单独用一句话纯文本**总结已覆盖范围、结论与未覆盖的未知项。"

const workerTaskTimeoutDefault = "**整个任务已到达超时上限，即将结束**（不是你这次 run 的预算，是整场探索到点了）。这是最后机会：(1) 把你已识别但还没写回的内容【全部】落库——新资产 insert_assets、探索结论/事实 record_fact、确认漏洞 report_finding；(2) 调 save_investigation_progress 落库本意图进度，并在 next_action/unresolved 里写清已证伪/走不通的失败路径与交接要点（便于日后同资产复测不重复）；(3) 不要再启动任何新命令/探测；(4) **最后单独用一句话纯文本**总结你在本意图上的关键结论。"

const plannerTaskTimeoutDefault = "**整个任务已到达超时上限，即将结束**（不是本轮，是整个任务终止）。请基于当前【全部】事实与发现，做最后一次目标判定：对已被证据证明达成的目标调 prove_goal 标记 met（别漏判）。**不要再生成任何新意图**（此时派意图也不会再被执行）。判定完即收束，无需输出总结文本。"

// TaskTimeoutWrapupDefault 返回某 agent 的任务超时内置默认收尾词（供后台占位/恢复默认）。
func TaskTimeoutWrapupDefault(agentKey string) string {
	return taskTimeoutWrapupDefaults[agentKey] // 未配置(mainagent/chat)返回空串
}

// resolveTaskTimeoutWrapup：DB 覆盖(非空) > 内置默认。空串表示该 agent 无任务超时词
// （非 worker/planner），此时调用方应回退 per-run 词。
func resolveTaskTimeoutWrapup(agentKey string) string {
	if WrapupTaskTimeoutOverride != nil {
		if t, ok := WrapupTaskTimeoutOverride(agentKey); ok && strings.TrimSpace(t) != "" {
			return t
		}
	}
	return TaskTimeoutWrapupDefault(agentKey)
}

func resolveTaskTimeoutTurns(agentKey string) int {
	if WrapupTaskTimeoutTurnsOverride != nil {
		if v, ok := WrapupTaskTimeoutTurnsOverride(agentKey); ok && v > 0 {
			return v
		}
	}
	return resolveWrapupTurns(agentKey) // 默认沿用 per-run 轮数
}

// wrapupSettlementForTask builds settlement for a worker/planner run that is aware
// of the task deadline. See §5 of the design doc:
//   - clamped=true  → 本次 run 被任务 deadline 夹逼：因 Timeout 收尾=任务到点→任务超时词；
//     因 MaxTurns 收尾=夹逼窗口内步数先耗尽、任务还剩几分钟→回落 per-run 词。
//   - clamped=false → 任务还早：两种 reason 都用 per-run 词（即退化为 wrapupSettlement）。
//
// 交给 harness 的 PromptByReason 在收尾时按【实际】reason 现场挑，无 build 时错配。
func wrapupSettlementForTask(agentKey string, disabledTools []string, clamped bool) *session.Settlement {
	perRun := resolveWrapup(agentKey)
	st := &session.Settlement{
		Prompt:        perRun, // 兜底(也是非 clamped 时两种 reason 的取值)
		DisabledTools: disabledTools,
		MaxTurns:      resolveWrapupTurns(agentKey),
	}
	if clamped {
		if tt := resolveTaskTimeoutWrapup(agentKey); tt != "" {
			st.PromptByReason = map[session.TerminalReason]string{
				session.ReasonTimeout:  tt,     // 任务到点
				session.ReasonMaxTurns: perRun, // 步数先耗尽、任务还剩时间
			}
			st.MaxTurns = resolveTaskTimeoutTurns(agentKey)
		}
	}
	return st
}
