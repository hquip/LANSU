package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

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
	defaultTargetProbeBudget = 36
	defaultRepeatCallLimit   = 3
	defaultBlindMissStreak   = 8
	defaultReadOnlyTurnLimit = 6
	workerRunMissLimit       = 8
	workerEvidenceTurnLimit  = 20
	workerEvidenceTimeLimit  = 4 * time.Minute
	opaqueShellTarget        = "Bash（未识别目标）"
)

const workerStopNotice = "停止目录/路径盲扫，不要再发起探测。仅用已取得的可复现证据调用 report_finding 登记漏报线索；没有此类证据就只记录事实。完成证据交接后用 save_investigation_progress 收尾。"
const workerLeanStopNotice = "停止目录/路径盲扫，不要再发起探测。仅用已取得的可复现证据调用 report_finding 登记漏洞；没有此类证据就只用 record_fact 写回事实并直接结束。"

// SpinGuardOptions tunes the stop-loss thresholds; zero values use the defaults.
type SpinGuardOptions struct {
	// TargetProbeBudget caps active probe calls against one target host.
	TargetProbeBudget int
	// RepeatCallLimit caps byte-identical (tool, arguments) probe calls.
	RepeatCallLimit int
	// BlindMissStreak caps consecutive probes on one target that return no new signal.
	BlindMissStreak int
	// ReadOnlyTurnLimit triggers a soft pivot nudge after N consecutive turns
	// spent solely on read-only lookups/bookkeeping without active probing or writes.
	ReadOnlyTurnLimit int
	// RunMissLimit caps total consecutive probes across the run with no new signal.
	RunMissLimit int
	// EvidenceTurnLimit caps how many turns a worker can keep probing after
	// recording facts without settling a finding.
	EvidenceTurnLimit int
	// EvidenceTimeLimit caps wall time a worker can keep probing after
	// recording facts without settling a finding.
	EvidenceTimeLimit time.Duration
	// LeanMode omits ceremonial tool references (save_investigation_progress, TodoWrite)
	// from stop-loss and pivot notices.
	LeanMode bool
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
	if o.ReadOnlyTurnLimit <= 0 {
		o.ReadOnlyTurnLimit = defaultReadOnlyTurnLimit
	}
	if o.RunMissLimit <= 0 {
		o.RunMissLimit = workerRunMissLimit
	}
	if o.EvidenceTurnLimit <= 0 {
		o.EvidenceTurnLimit = workerEvidenceTurnLimit
	}
	if o.EvidenceTimeLimit <= 0 {
		o.EvidenceTimeLimit = workerEvidenceTimeLimit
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
	opts              SpinGuardOptions
	mu                sync.Mutex
	targets           map[string]*targetSpinState
	repeats           map[string]int
	inFlight          map[string]string // tool call id -> target key
	startedAt         time.Time
	turn              int
	runMissStreak     int
	readOnlyStreak    int
	turnHadActiveWork bool
	turnHadReadOnly   bool
	readOnlyNudgeTurn int
	pendingEvidence   bool
	stopReason        string
	noticeSent        bool
}

func newSpinGuard(opts SpinGuardOptions) *spinGuard {
	return &spinGuard{
		opts:      opts.withDefaults(),
		targets:   map[string]*targetSpinState{},
		repeats:   map[string]int{},
		inFlight:  map[string]string{},
		startedAt: time.Now(),
	}
}

// spinGuardExemptTool lists local reads, graph/ledger lookups and settlement
// writes: they are how a blocked worker records what it learned and hands back,
// so they are never counted and never blocked.
func spinGuardExemptTool(name string) bool {
	switch strings.TrimSpace(name) {
	case "save_investigation_progress", "get_investigation_progress",
		"get_task_analysis_result", "get_task_analysis_results", "get_requested_task_step",
		"record_fact", "correct_fact", "report_finding", "insert_assets",
		"record_intelligence", "record_loot", "record_assertion", "record_reflection",
		"record_source_sink", "record_source_sink_result",
		"submit_finding_validation", "get_finding_validation", "bind_finding_traffic",
		"publish_capability", "invalidate_capability",
		"list_facts", "node_detail", "read_nodes", "orchestration_state",
		"graph_overview", "list_assets", "list_untested_assets", "list_findings",
		"list_api_inventory", "world_model_summary",
		"traffic_search", "traffic_get", "traffic_list", "traffic_blob", "capture_status",
		"kb_search", "kb_get", "query_memory", "propose_memory",
		"research_get_overview", "research_get_item", "research_list_pending",
		"Read", "Grep", "Glob", "LS", "IndexAttackSurface", "read_tool_output", "extract_js_api_summary",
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

var bashURLRe = regexp.MustCompile(`https?://([a-zA-Z0-9.-]+(?::\d+)?)`)

// isLocalWorkspaceShellCommand returns true for strictly local workspace file
// inspection/formatting commands (ls/cat/grep/jq/wc/stat/test/mkdir/head/tail)
// that make zero network requests and should not burn active probe budgets.
func isLocalWorkspaceShellCommand(cmd string) bool {
	lower := strings.ToLower(strings.TrimSpace(cmd))
	if lower == "" {
		return false
	}
	for _, netTok := range []string{
		"http://", "https://", "curl", "wget", "python", "node ", "node\t", "php ",
		"ruby ", "perl ", "nc ", "ncat", "nmap", "ffuf", "nuclei", "httpx", "sqlmap",
		"dig ", "nslookup", "ssh ", "openssl ", "go run", "gobuster", "feroxbuster", "dirsearch",
	} {
		if strings.Contains(lower, netTok) {
			return false
		}
	}
	fields := strings.Fields(lower)
	if len(fields) == 0 {
		return false
	}
	switch fields[0] {
	case "ls", "cat", "head", "tail", "grep", "egrep", "fgrep", "rg", "jq",
		"wc", "stat", "test", "[", "mkdir", "find", "pwd", "sed", "awk",
		"strings", "file", "base64", "sha256sum", "md5sum", "sort", "uniq", "cut", "tr":
		return true
	}
	return false
}

func spinGuardCallTarget(call llm.ToolCall) string {
	if target := spinGuardTarget(call.Arguments); target != "" {
		return target
	}
	if call.Name == "Bash" {
		var fields map[string]any
		if json.Unmarshal([]byte(call.Arguments), &fields) == nil {
			if cmd, _ := fields["command"].(string); strings.TrimSpace(cmd) != "" {
				if isLocalWorkspaceShellCommand(cmd) {
					return ""
				}
				if m := bashURLRe.FindStringSubmatch(cmd); len(m) == 2 && m[1] != "" {
					return strings.ToLower(m[1])
				}
			}
		}
		return opaqueShellTarget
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
		"no output", "no results", "no hits", "0 hits",
	} {
		if strings.Contains(lower, miss) {
			return false
		}
	}
	return true
}

var spinGuardBashMissLine = regexp.MustCompile(`(?i)^(?:(?:http(?:/[0-9.]+)?\s+)?(?:404(?:\s+not found)?|403(?:\s+forbidden)?)|not found|no (?:results?|hits|matches|output)|0 (?:results?|hits|matches)|empty response|connection refused|no such host|timeout|没有匹配|未找到|无结果)[.!]?$`)

var spinGuardBashMissPath = regexp.MustCompile(`(?i)^(?:(?:https?://|/)\S+\s+(?:(?:->|:)\s+)?(?:404(?:\s+not found)?|403(?:\s+forbidden)?)|(?:404|403)\s+(?:https?://|/)\S+)$`)

func spinGuardBashResultHasSignal(result string) bool {
	for line := range strings.SplitSeq(result, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !spinGuardBashMissLine.MatchString(line) && !spinGuardBashMissPath.MatchString(line) {
			return true
		}
	}
	return false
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
	target := spinGuardCallTarget(call)

	g.mu.Lock()
	defer g.mu.Unlock()
	g.checkEvidenceBudget()
	if g.stopReason != "" {
		if notice := g.takeStopNotice(); notice != "" {
			return true, notice
		}
		return true, "本意图已停止探测。"
	}
	g.repeats[fingerprint]++
	if repeats := g.repeats[fingerprint]; repeats > g.opts.RepeatCallLimit {
		if g.opts.LeanMode {
			return true, fmt.Sprintf(
				"【单目标盲猜止损 · 参数重复】%s 已用完全相同的参数调用 %d 次（上限 %d），结果不会改变。禁止再次重放同一请求：换验证机理、换资产，或调用 record_reflection(category=\"dead_end\") + record_fact 收尾交回 Planner。",
				call.Name, repeats, g.opts.RepeatCallLimit)
		}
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
		if g.opts.LeanMode {
			return true, fmt.Sprintf(
				"【单目标盲猜止损 · 探测预算耗尽】对 %s 已执行 %d 次主动探测（单目标上限 %d），请立即用 record_fact / report_finding 沉淀已核实结论，必要时 record_reflection(category=\"dead_end\")，然后换另一个已授权资产或直接收尾。",
				target, st.probes, g.opts.TargetProbeBudget)
		}
		return true, fmt.Sprintf(
			"【单目标盲猜止损 · 探测预算耗尽】对 %s 已执行 %d 次主动探测（单目标上限 %d），时长预算不允许继续在同一目标上发散。请立即用 record_fact / report_finding 沉淀已核实结论，再 record_reflection(category=\"dead_end\") 记录为什么卡住，然后换另一个已授权资产或 save_investigation_progress 收尾。",
			target, st.probes, g.opts.TargetProbeBudget)
	}
	if st.missStreak >= g.opts.BlindMissStreak {
		if !g.opts.LeanMode {
			st.blindFired = true
			return true, fmt.Sprintf(
				"【单目标盲猜止损 · 连续无信号】对 %s 连续 %d 次探测均无新信号（无离群项/全为 404 等否定响应），这是在盲猜资源名而不是在验证假设。禁止继续枚举：改用已抓到的流量/源码/接口清单定位真实路由，或 record_reflection(category=\"dead_end\") 后换目标、收尾交回 Planner。",
				target, st.missStreak)
		}
	}
	st.probes++
	if call.ID != "" {
		g.inFlight[call.ID] = target
	}
	return false, ""
}

func isReadOnlyLookupTool(name string) bool {
	switch strings.TrimSpace(name) {
	case "list_facts", "node_detail", "read_nodes", "orchestration_state",
		"graph_overview", "list_assets", "list_untested_assets", "list_findings",
		"list_api_inventory", "world_model_summary",
		"traffic_search", "traffic_get", "traffic_list", "traffic_blob", "capture_status",
		"get_investigation_progress", "TodoWrite", "TodoRead", "SearchExtraTools",
		"kb_search", "kb_get", "query_memory", "research_get_overview", "research_get_item", "research_list_pending":
		return true
	}
	return false
}

func (g *spinGuard) afterToolCall(call llm.ToolCall, result string) string {
	if call.Name == actool.ExecuteExtraToolName {
		return result
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	var readOnlyNudge string
	var leanPivotNudge string
	if spinGuardExemptTool(call.Name) {
		if isReadOnlyLookupTool(call.Name) {
			g.turnHadReadOnly = true
		} else {
			g.turnHadActiveWork = true
			g.readOnlyStreak = 0
		}
		trimmed := strings.TrimSpace(result)
		if trimmed != "" && !strings.HasPrefix(trimmed, "error:") && !strings.HasPrefix(trimmed, "blocked:") {
			switch call.Name {
			case "record_fact":
				g.pendingEvidence = true
			case "report_finding":
				g.pendingEvidence = false
			}
			switch call.Name {
			case "record_fact", "report_finding", "record_loot", "record_intelligence", "insert_assets", "record_source_sink_result", "save_investigation_progress":
				g.runMissStreak = 0
				g.turnHadActiveWork = true
				g.readOnlyStreak = 0
				for _, st := range g.targets {
					st.missStreak = 0
				}
			}
		}
		if g.turnHadReadOnly && !g.turnHadActiveWork && g.readOnlyStreak >= g.opts.ReadOnlyTurnLimit && g.readOnlyNudgeTurn != g.turn {
			g.readOnlyNudgeTurn = g.turn
			if g.opts.LeanMode {
				readOnlyNudge = fmt.Sprintf(
					"【防只读空转提醒】你已连续 %d 轮仅执行只读查询（如 list_facts/traffic_search），尚未发出任何实际验证请求或写回新结论。目标历史事实已在首轮简报中预取，请立即转入真实测试（优先用 Bash/browser/apitest 验证假设），若确无新验证点则直接 record_fact 收尾。",
					g.readOnlyStreak)
			} else {
				readOnlyNudge = fmt.Sprintf(
					"【防只读空转提醒】你已连续 %d 轮仅执行只读查询/翻页（如 list_facts/traffic_search/TodoWrite），尚未发出任何实际验证请求或写回新结论。目标历史事实已在首轮简报中预取，请立即转入真实测试（优先用 browser/apitest 或精准请求验证假设），若确无新验证点则直接 record_fact + save_investigation_progress 收尾。",
					g.readOnlyStreak)
			}
		}
	} else {
		g.turnHadActiveWork = true
		g.readOnlyStreak = 0
		target := g.inFlight[call.ID]
		delete(g.inFlight, call.ID)
		if target == "" {
			target = spinGuardCallTarget(call)
		}
		if target != "" {
			st := g.targets[target]
			if st == nil {
				st = &targetSpinState{}
				g.targets[target] = st
			}
			var signal bool
			if call.Name == "Bash" {
				signal = spinGuardBashResultHasSignal(result)
			} else {
				signal = spinGuardResultHasSignal(result)
			}
			if signal {
				st.missStreak = 0
				g.runMissStreak = 0
			} else {
				st.missStreak++
				g.runMissStreak++
			}
			if g.stopReason == "" {
				if g.opts.LeanMode {
					// In Lean Mode, a streak of 403/404s on hardened WAF/API targets
					// must NOT permanently handcuff all Bash/HTTP tools for the rest
					// of the intent; emit a soft pivot nudge and reset the streak so
					// the worker can switch routes/techniques and keep digging deeply.
					switch {
					case g.runMissStreak >= g.opts.RunMissLimit || st.missStreak >= g.opts.BlindMissStreak:
						leanPivotNudge = fmt.Sprintf(
							"【深挖换向提醒】连续 %d 次探测未命中新信号（多为 403/404/WAF 拦截）。不要继续盲猜同路径，请立刻切换验证角度（例如分析 JS/流量真实路由、更换参数/请求方法/鉴权头，或换到目标的动态业务/后台面继续深挖）；若确认整条路线走不通再 record_fact / record_reflection 收尾。",
							max(g.runMissStreak, st.missStreak))
						g.runMissStreak = 0
						st.missStreak = 0
					case target == opaqueShellTarget && st.probes >= g.opts.TargetProbeBudget:
						g.stopReason = "隔离命令探测预算耗尽"
					}
				} else {
					switch {
					case g.runMissStreak >= g.opts.RunMissLimit || (target == opaqueShellTarget && st.missStreak >= g.opts.BlindMissStreak):
						g.stopReason = "连续探测无新信号"
					case target == opaqueShellTarget && st.probes >= g.opts.TargetProbeBudget:
						g.stopReason = "隔离命令探测预算耗尽"
					}
				}
			}
		}
	}
	g.checkEvidenceBudget()
	if notice := g.takeStopNotice(); notice != "" {
		return result + "\n\n" + notice
	}
	if leanPivotNudge != "" {
		return result + "\n\n" + leanPivotNudge
	}
	if readOnlyNudge != "" {
		return result + "\n\n" + readOnlyNudge
	}
	return result
}

func (g *spinGuard) checkEvidenceBudget() {
	if g.stopReason == "" && g.pendingEvidence && (g.turn >= g.opts.EvidenceTurnLimit || time.Since(g.startedAt) >= g.opts.EvidenceTimeLimit) {
		g.stopReason = "意图已持续较久，仍有已记录事实待整理"
	}
}

func (g *spinGuard) takeStopNotice() string {
	if g.stopReason == "" || g.noticeSent {
		return ""
	}
	g.noticeSent = true
	if g.opts.LeanMode {
		return "【意图止损 · " + g.stopReason + "】" + workerLeanStopNotice
	}
	return "【意图止损 · " + g.stopReason + "】" + workerStopNotice
}

// Hooks returns the lifecycle hooks enforcing the stop-loss.
func (g *spinGuard) Hooks() *hook.Hooks {
	return &hook.Hooks{
		BeforeModel: func(_ context.Context, turn int) {
			g.mu.Lock()
			if g.turn > 0 && turn > g.turn {
				if g.turnHadReadOnly && !g.turnHadActiveWork {
					g.readOnlyStreak++
				} else if g.turnHadActiveWork {
					g.readOnlyStreak = 0
				}
				g.turnHadReadOnly = false
				g.turnHadActiveWork = false
			}
			g.turn = turn
			g.mu.Unlock()
		},
		BeforeToolCall: func(_ context.Context, call llm.ToolCall) (bool, string) {
			return g.beforeToolCall(call)
		},
		RewriteToolResult: func(_ context.Context, call llm.ToolCall, result string) string {
			return g.afterToolCall(call, result)
		},
	}
}

// newSpinGuardHooks builds the per-run single-target blind-guessing stop-loss.
func newSpinGuardHooks(opts SpinGuardOptions) *hook.Hooks { return newSpinGuard(opts).Hooks() }
