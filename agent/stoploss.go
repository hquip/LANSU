package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"xbai/hook"
	"xbai/llm"
	actool "xbai/tool"
)

// Single-target blind-guessing stop-loss. TSecBench runs showed workers burning
// the whole MaxDuration budget on one stuck target: the same probe arguments
// replayed verbatim, and batch_probe / resource-name guessing repeated dozens of
// times on a single host without a single new signal. The guard only ever
// REFUSES extra probing — it never relaxes URLInScope, asset intercept rules or
// approvals, and it never touches settlement, recording or local read tools.
const (
	defaultTargetProbeBudget = 24
	defaultRepeatCallLimit   = 3
	defaultBlindMissStreak   = 8
)

// SpinGuardOptions tunes the stop-loss thresholds; zero values use the defaults.
type SpinGuardOptions struct {
	// TargetProbeBudget caps active probe calls against one target host.
	TargetProbeBudget int
	// RepeatCallLimit caps byte-identical (tool, arguments) probe calls.
	RepeatCallLimit int
	// BlindMissStreak caps consecutive probes on one target that return no new signal.
	BlindMissStreak int
}

func (o SpinGuardOptions) withDefaults() SpinGuardOptions {
	if o.TargetProbeBudget <= 0 {
		o.TargetProbeBudget = defaultTargetProbeBudget
	}
	if o.RepeatCallLimit <= 0 {
		o.RepeatCallLimit = defaultRepeatCallLimit
	}
	if o.BlindMissStreak <= 0 {
		o.BlindMissStreak = defaultBlindMissStreak
	}
	return o
}

type targetSpinState struct {
	probes      int
	missStreak  int
	budgetFired bool
	blindFired  bool
}

type spinGuard struct {
	opts     SpinGuardOptions
	mu       sync.Mutex
	targets  map[string]*targetSpinState
	repeats  map[string]int
	inFlight map[string]string // tool call id -> target key
}

func newSpinGuard(opts SpinGuardOptions) *spinGuard {
	return &spinGuard{
		opts:     opts.withDefaults(),
		targets:  map[string]*targetSpinState{},
		repeats:  map[string]int{},
		inFlight: map[string]string{},
	}
}

// spinGuardExemptTool lists local reads, graph/ledger lookups and settlement
// writes: they are how a blocked worker records what it learned and hands back,
// so they are never counted and never blocked.
func spinGuardExemptTool(name string) bool {
	switch strings.TrimSpace(name) {
	case "save_investigation_progress", "get_investigation_progress",
		"record_fact", "correct_fact", "report_finding", "insert_assets",
		"record_intelligence", "record_loot", "record_assertion", "record_reflection",
		"record_source_sink", "record_source_sink_result",
		"submit_finding_validation", "get_finding_validation",
		"publish_capability", "invalidate_capability",
		"list_facts", "node_detail", "read_nodes", "orchestration_state",
		"graph_overview", "list_assets", "list_untested_assets", "list_findings",
		"list_api_inventory", "world_model_summary",
		"traffic_search", "traffic_get", "traffic_list", "traffic_blob", "capture_status",
		"kb_search", "kb_get", "query_memory", "propose_memory",
		"research_get_overview", "research_get_item", "research_list_pending",
		"Read", "Grep", "Glob", "LS", "IndexAttackSurface",
		"Skill", "TodoWrite", "TodoRead", "SearchExtraTools",
		"goal_met", "prove_goal", "steer_work", "kill_work",
		"verify_claim_fresh_eye":
		return true
	}
	return false
}

// spinGuardTarget derives the host a probe call aims at, so the budget is
// per-target instead of per-run: pivoting to another authorized asset is always
// allowed, hammering one stuck host is not.
func spinGuardTarget(arguments string) string {
	arguments = strings.TrimSpace(arguments)
	if arguments == "" {
		return ""
	}
	var fields map[string]any
	if json.Unmarshal([]byte(arguments), &fields) != nil {
		return ""
	}
	for _, key := range []string{"url", "base_url", "target_url", "target", "control_url", "delay_url", "host", "hostname", "endpoint", "domain"} {
		raw, _ := fields[key].(string)
		if raw = strings.TrimSpace(raw); raw == "" {
			continue
		}
		if host := spinGuardHost(raw); host != "" {
			return host
		}
	}
	if items, ok := fields["requests"].([]any); ok {
		for _, item := range items {
			entry, _ := item.(map[string]any)
			raw, _ := entry["url"].(string)
			if host := spinGuardHost(raw); host != "" {
				return host
			}
		}
	}
	return ""
}

func spinGuardHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return strings.ToLower(u.Host)
	}
	if !strings.Contains(raw, "/") && !strings.Contains(raw, " ") && strings.Contains(raw, ".") {
		return strings.ToLower(raw)
	}
	return ""
}

// spinGuardResultHasSignal decides whether a probe produced anything new.
// Unknown shapes count as signal so the guard never fires on evidence it
// cannot read.
func spinGuardResultHasSignal(result string) bool {
	trimmed := strings.TrimSpace(result)
	if trimmed == "" {
		return false
	}
	if strings.Contains(trimmed, `"outliers_count":0`) || strings.Contains(trimmed, `"outliers_count": 0`) {
		return false
	}
	if strings.Contains(trimmed, `"outliers_count"`) || strings.Contains(trimmed, `"outlier":true`) {
		return true
	}
	lower := strings.ToLower(trimmed)
	for _, miss := range []string{
		"no matching", "not found", "404", "403 forbidden", "connection refused",
		"no such host", "timeout", "empty response", "没有匹配", "未找到", "无结果",
	} {
		if strings.Contains(lower, miss) {
			return false
		}
	}
	return true
}

func (g *spinGuard) beforeToolCall(call llm.ToolCall) (bool, string) {
	if call.Name == actool.ExecuteExtraToolName {
		// The dispatched inner tool runs through the hooks itself; counting the
		// wrapper too would double-charge the budget.
		return false, ""
	}
	if spinGuardExemptTool(call.Name) {
		return false, ""
	}
	fingerprint := call.Name + "\x00" + strings.TrimSpace(call.Arguments)
	target := spinGuardTarget(call.Arguments)

	g.mu.Lock()
	defer g.mu.Unlock()
	g.repeats[fingerprint]++
	if repeats := g.repeats[fingerprint]; repeats > g.opts.RepeatCallLimit {
		return true, fmt.Sprintf(
			"【单目标盲猜止损 · 参数重复】%s 已用完全相同的参数调用 %d 次（上限 %d），结果不会改变。禁止再次重放同一请求：换验证机理、换资产，或调用 record_reflection(category=\"dead_end\") 写清 failed_action/root_cause/next_strategy 后用 save_investigation_progress 收尾交回 Planner。",
			call.Name, repeats, g.opts.RepeatCallLimit)
	}
	if target == "" {
		return false, ""
	}
	st := g.targets[target]
	if st == nil {
		st = &targetSpinState{}
		g.targets[target] = st
	}
	if st.probes >= g.opts.TargetProbeBudget {
		st.budgetFired = true
		return true, fmt.Sprintf(
			"【单目标盲猜止损 · 探测预算耗尽】对 %s 已执行 %d 次主动探测（单目标上限 %d），时长预算不允许继续在同一目标上发散。请立即用 record_fact / report_finding 沉淀已核实结论，再 record_reflection(category=\"dead_end\") 记录为什么卡住，然后换另一个已授权资产或 save_investigation_progress 收尾。",
			target, st.probes, g.opts.TargetProbeBudget)
	}
	if st.missStreak >= g.opts.BlindMissStreak {
		st.blindFired = true
		return true, fmt.Sprintf(
			"【单目标盲猜止损 · 连续无信号】对 %s 连续 %d 次探测均无新信号（无离群项/全为 404 等否定响应），这是在盲猜资源名而不是在验证假设。禁止继续枚举：改用已抓到的流量/源码/接口清单定位真实路由，或 record_reflection(category=\"dead_end\") 后换目标、收尾交回 Planner。",
			target, st.missStreak)
	}
	st.probes++
	if call.ID != "" {
		g.inFlight[call.ID] = target
	}
	return false, ""
}

func (g *spinGuard) afterToolCall(call llm.ToolCall, result string) {
	if call.Name == actool.ExecuteExtraToolName {
		return
	}
	if spinGuardExemptTool(call.Name) {
		// Evidence actually landed somewhere durable: give every stuck target a
		// fresh blind-guess streak so real progress is never punished.
		switch call.Name {
		case "record_fact", "report_finding", "record_loot", "record_intelligence", "insert_assets", "record_source_sink_result":
			g.mu.Lock()
			for _, st := range g.targets {
				st.missStreak = 0
			}
			g.mu.Unlock()
		}
		return
	}
	target := ""
	g.mu.Lock()
	if call.ID != "" {
		target = g.inFlight[call.ID]
		delete(g.inFlight, call.ID)
	}
	g.mu.Unlock()
	if target == "" {
		if target = spinGuardTarget(call.Arguments); target == "" {
			return
		}
	}
	signal := spinGuardResultHasSignal(result)
	g.mu.Lock()
	st := g.targets[target]
	if st == nil {
		st = &targetSpinState{}
		g.targets[target] = st
	}
	if signal {
		st.missStreak = 0
	} else {
		st.missStreak++
	}
	g.mu.Unlock()
}

// Hooks returns the lifecycle hooks enforcing the stop-loss.
func (g *spinGuard) Hooks() *hook.Hooks {
	return &hook.Hooks{
		BeforeToolCall: func(_ context.Context, call llm.ToolCall) (bool, string) {
			return g.beforeToolCall(call)
		},
		AfterToolCall: func(_ context.Context, call llm.ToolCall, result string) {
			g.afterToolCall(call, result)
		},
	}
}

// newSpinGuardHooks builds the per-run single-target blind-guessing stop-loss.
func newSpinGuardHooks(opts SpinGuardOptions) *hook.Hooks { return newSpinGuard(opts).Hooks() }
