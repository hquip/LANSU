package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"runtime/debug"

	"xbai/hook"
	nativeModel "xbai/llm"
	nativePolicy "xbai/permission"
	nativeScope "xbai/scope"
	actool "xbai/tool"
)

// DeferredInfo carries the deferred-tools wiring an agent needs to build its
// Options: the MCP tool names whose schemas are withheld, the subset listed in the
// global system-prompt block (non-skill-gated), and the shared session unlock set.
// UnlockSkill unlocks a named skill's MCPs — hosts call it to rebuild the unlock set
// from history on a resumed session (design doc C2).
type DeferredInfo struct {
	DelegationGuidance   string
	IdentityGuidance     string
	ResearchGuidance     string
	ReconGuidance        string
	IntelligenceGuidance string
	MemoryGuidance       string
	CaseGuidance         string // independent of optional traffic binding

	// SkillPlaybookGuidance and LootContextGuidance carry per-intent auto-injected
	// context: the best-matching permitted Skill playbook(s) and a summary of the
	// task's reusable loot. Both are rendered server-side (it owns the skill
	// registry and the loot store) and injected into the agent's DYNAMIC prompt
	// tail (not the cached static prefix) by worker/planner. They widen no
	// authorization: skills come only from the already-routed permitted set, and
	// loot is surfaced as labels/rationale (never raw secrets) via the same-task,
	// asset-gated DerivePivotCandidates.
	SkillPlaybookGuidance string
	LootContextGuidance   string

	FindingGuidance string            // derived from the final permitted tools, including DB overrides
	Deferred        []string          // all MCP tool names (schema withheld)
	GlobalNames     []string          // MCP names to list in the system-prompt block
	Unlock          *actool.UnlockSet // shared call-gate; nil when no MCP tools
	UnlockSkill     func(skillName string)
	NativeHooks     *hook.Hooks // optional lifecycle observers (composed into session.Options.NativeHooks)
}

// ToolAugment, if set, returns the EXTRA tools an agent should see beyond its
// built-in base set — the agent's visible skills (packed into one Skill meta-tool)
// and visible MCP servers (expanded to mcp__server__tool). It also returns the
// DeferredInfo describing how those MCP tools are deferred/gated. The server wires
// it to the PG agent_visibility table. cleanup releases any spawned MCP clients.
//
// When nil, agents run with only their built-in tools — behavior is unchanged
// until a user assigns a skill/MCP to the agent in the UI.
var ToolAugment func(ctx context.Context, agentKey string) (extra []actool.Tool, def DeferredInfo, cleanup func())

// AugmentTools returns base plus the agent's visible skill/MCP tools, the
// DeferredInfo, and a cleanup func the caller must defer (closes MCP clients).
// Database tool bindings are resolved before the code-owned role restrictions;
// neither a binding nor a description override grants Auto execution tools.
func AugmentTools(ctx context.Context, agentKey string, base []actool.Tool) ([]actool.Tool, DeferredInfo, func()) {
	var (
		def     DeferredInfo
		cleanup = func() {}
		out     = base
	)
	if ToolAugment != nil {
		var extra []actool.Tool
		var cl func()
		extra, def, cl = ToolAugment(ctx, agentKey)
		if cl != nil {
			cleanup = cl
		}
		if len(extra) > 0 {
			out = append(append([]actool.Tool{}, base...), extra...)
		}
	}
	// DB tools table has the final say on the built-in tools: drop the ones this
	// agent isn't bound to (or that are disabled) and swap in overridden
	// descriptions/schemas + default injection. MCP/skill/host tools have no row
	// and pass through untouched, so deferred/unlock wiring stays consistent.
	if ToolResolve != nil {
		out = ToolResolve(ctx, agentKey, out)
	}
	out, def = enforceAgentRole(agentKey, out, def)
	for _, t := range out {
		if t.Spec().Name == "delegate_agent" {
			def.DelegationGuidance = "\n\n【Agent 协作】可用 list_delegation_agents、delegate_agent、wait_agent_result/get_agent_result 委派子任务并收取结果。"
			break
		}
	}
	if agentKey == "reporter" && isFindingCaseReview(ctx) {
		out = historicalFindingCaseTools(out)
	}
	out, def.FindingGuidance = findingWorkflowTools(agentKey, out)
	out, def.CaseGuidance = findingCaseWorkflow(agentKey, out)
	out, def.IntelligenceGuidance = intelligenceWorkflow(ctx, out)
	for _, candidate := range out {
		if candidate.Spec().Name == "auth_list_identities" {
			def.IdentityGuidance = "\n\n【登录身份交接】涉及登录后业务先 auth_list_identities，按实际 subject/role 选择当前任务 profile_id，不能只看A/B标签。未验证、过期、401需 auth_verify_identity 核对只读用户接口与匿名对照；403可能是正常授权拒绝，不直接当登录失效或无漏洞。已有引用用于 auth_request、APITest httpRaw(auth_profile_id)、authMatrixTest(identities[].auth_profile_id)，Python工作流用 await authRequest(profile_id,url,effect='query',basis=真实依据)。不把Cookie/Token/密码写进意图摘要或跨账号混用 sessionId。浏览器登录使用 auth_browser 的按身份隔离上下文，capture 后才导入并核对；验证码、扫码、MFA缺条件就记录 blocked 和恢复条件，不伪造已登录。旧 Cookie 文件本地有效不证明服务端接受身份。"
			def.IdentityGuidance += "\n需要验证码、扫码、短信或MFA时，用 auth_wait_for_human(profile_id,kind) 发布认证卡片并在当前执行点等待；auth_login_identity 和 auth_browser submit 也会在需要人工时等待。用户校验实际账号后当前调用返回，再继续原步骤，不重放登录或未知结果的业务请求。认证取消、过期、中断或用户停止时记录阻塞并停止重试，不自动恢复暂停任务。Auto 接收认证状态与同任务身份引用，分发 profile_id；密码、Cookie、Token和一次性码不进入聊天交接。"
			break
		}
	}
	if agentKey == "reporter" && isFindingCaseReview(ctx) {
		def.FindingGuidance = ""
		def.CaseGuidance += historicalFindingReviewGuidance
	}
	for i, t := range out {
		out[i] = guardPanic(t)
	}
	return out, def, cleanup
}

// guardPanic turns a panicking tool handler into an ordinary tool error. The
// harness runs each tool on its own goroutine, so a panic inside a handler can't
// be recovered by the caller that started the run — it takes the whole process
// down, and on restart the agent replays the same call and crashes again. Applied
// last, so it covers every tool the agent can reach: domain, SDK, MCP and skill.
func guardPanic(t actool.Tool) actool.Tool { return &guardedTool{Tool: t} }

type guardedTool struct{ actool.Tool }

func (g *guardedTool) Unwrap() actool.Tool { return g.Tool }

func (g *guardedTool) AcceptsRawInput() bool {
	raw, ok := g.Tool.(interface{ AcceptsRawInput() bool })
	return ok && raw.AcceptsRawInput()
}

func (g *guardedTool) ExecuteApplication(ctx context.Context, in json.RawMessage, tc *actool.ExecutionContext) (res actool.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[tools] %s panic: %v\n%s", g.Spec().Name, r, debug.Stack())
			res, err = actool.Errorf(fmt.Sprintf("工具 %s 内部错误：%v（本次调用已失败，可换个参数或改用别的工具）", g.Spec().Name, r)), nil
		}
	}()
	return actool.CallResult(ctx, g.Tool, in, tc)
}
func (g *guardedTool) Call(ctx context.Context, args string, sc nativeScope.Scope) (out string, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[tools] %s panic: %v\n%s", g.Spec().Name, r, debug.Stack())
			msg := fmt.Sprintf("工具 %s 内部错误：%v（本次调用已失败，可换个参数或改用别的工具）", g.Spec().Name, r)
			out = msg
			err = &actool.ResultError{Output: msg}
		}
	}()
	return g.Tool.Call(ctx, args, sc)
}
func (t *guardedTool) Spec() nativeModel.ToolSpec { spec := t.Tool.Spec(); return spec }
func (t *guardedTool) ResolveSpec(ctx context.Context) (nativeModel.ToolSpec, error) {
	return actool.ResolveSpec(ctx, t.Tool)
}
func (t *guardedTool) PrepareArguments(args string) (string, error) {
	return actool.PrepareArguments(t.Tool, args)
}
func (t *guardedTool) PreflightArguments(args string) (string, error) {
	if preflight, ok := t.Tool.(interface{ PreflightArguments(string) (string, error) }); ok {
		return preflight.PreflightArguments(args)
	}
	return args, nil
}
func (t *guardedTool) EffectsFor(args string) nativePolicy.Effects {
	return actool.ToolEffects(t.Tool, args)
}
func (t *guardedTool) RiskFor(args string) nativePolicy.Risk {
	if dynamic, ok := actool.UnwrapAs[actool.DynamicRiskTool](t.Tool); ok {
		return dynamic.RiskFor(args)
	}
	if static, ok := actool.UnwrapAs[actool.RiskTool](t.Tool); ok {
		return static.Risk()
	}
	return nativePolicy.RiskLow
}
func (t *guardedTool) IsConcurrencySafe(args string) bool {
	return actool.ConcurrencySafe(t.Tool, args)
}
func (t *guardedTool) Inspect(ctx context.Context, args string, pc nativePolicy.PolicyContext) nativePolicy.CheckResult {
	return actool.Inspect(ctx, t.Tool, args, pc)
}
func (t *guardedTool) DelegatesTools() bool {
	if d, ok := actool.UnwrapAs[actool.DelegationTool](t.Tool); ok {
		return d.DelegatesTools()
	}
	return false
}
