package agent

import "strings"

const (
	// EngagementModeBreach drives full-chain penetration from external foothold
	// into internal network discovery and lateral movement.
	EngagementModeBreach = "breach"
	// EngagementModeSRC drives bug-bounty / SRC vulnerability hunting strictly
	// governed by the operator's SRC redline Skill (minimal harmless PoC only).
	EngagementModeSRC = "src"
)

// NormalizeEngagementMode canonicalizes an explicit engagement_mode parameter
// value into "breach", "src", or "".
func NormalizeEngagementMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "breach", "redteam", "intranet", "打穿", "内网", "进内网", "直入内网":
		return EngagementModeBreach
	case "src", "bounty", "bugbounty", "挖洞", "众测", "赏金":
		return EngagementModeSRC
	default:
		return ""
	}
}

// DetectEngagementMode infers "breach" or "src" from natural-language operator
// instructions (e.g. "打穿" vs "挖洞 / 按我src的红线走"), while respecting
// explicit stamped headers, negations ("不打穿", "不是挖洞"), and ignoring
// technical substrings like "<img src=" or "/src/app".
func DetectEngagementMode(text string) string {
	s := strings.ToLower(strings.TrimSpace(text))
	if s == "" {
		return ""
	}
	// Honor already-stamped task/chat mode directives before keyword heuristics
	// so directive cross-references (e.g. "不套用 SRC 限制" or "禁止内网横向")
	// never confuse downstream re-detection.
	if strings.Contains(s, "【作战模式：打穿") || strings.Contains(s, "【本轮作战模式：打穿") {
		return EngagementModeBreach
	}
	if strings.Contains(s, "【作战模式：挖洞") || strings.Contains(s, "【本轮作战模式：挖洞") {
		return EngagementModeSRC
	}

	negBreach := containsAny(s, "不打穿", "别打穿", "不要打穿", "非打穿", "禁止打穿", "不进内网", "别进内网", "不要进内网", "禁止内网横向")
	negSRC := containsAny(s, "不是挖洞", "别只挖洞", "不要挖洞", "不按src", "不按 src", "别按src", "别按 src", "不要按src", "不要按 src", "不走src", "不走 src", "别走src", "别走 src", "不要走src", "不要走 src", "不用src", "不用 src", "不套用src", "不套用 src", "无视src", "无视 src", "非src", "非 src")

	breachTerms := []string{
		"打穿", "打进内网", "打到内网", "直接到内网", "直接打内网", "直入内网", "直达内网", "进内网", "打内网", "横向内网", "横向渗透", "内网横向",
	}
	srcTerms := []string{
		"挖洞", "众测", "赏金", "src红线", "src 红线", "src模式", "src 模式", "走src", "走 src", "按src", "按 src", "按我src", "按我 src", "src范围", "src规则",
	}

	wantBreach := !negBreach && containsAny(s, breachTerms...)
	srcStandaloneIdx := lastIndexStandaloneSRC(s)
	wantSRC := !negSRC && (containsAny(s, srcTerms...) || srcStandaloneIdx >= 0)

	switch {
	case wantBreach && !wantSRC:
		return EngagementModeBreach
	case wantSRC && !wantBreach:
		return EngagementModeSRC
	case wantBreach && wantSRC:
		// If both appear affirmatively (rare), prefer the later directive in the text.
		breachPos := lastIndexAny(s, breachTerms...)
		srcPos := lastIndexAny(s, srcTerms...)
		if srcStandaloneIdx > srcPos {
			srcPos = srcStandaloneIdx
		}
		if breachPos > srcPos {
			return EngagementModeBreach
		}
		return EngagementModeSRC
	default:
		return ""
	}
}

// EngagementModeFromTask resolves the active mode from a task's goal and
// description, prioritizing the goal (where start_agent_task stamps directives).
func EngagementModeFromTask(description, goal string) string {
	if m := DetectEngagementMode(goal); m != "" {
		return m
	}
	return DetectEngagementMode(description)
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

func lastIndexAny(s string, subs ...string) int {
	best := -1
	for _, sub := range subs {
		if idx := strings.LastIndex(s, sub); idx > best {
			best = idx
		}
	}
	return best
}

// lastIndexStandaloneSRC returns the byte index of the last standalone "src"
// mention (e.g. "跑 src" or "我的src红线"), or -1 if none. Rejects HTML
// attributes ("src="), paths ("/src/", "src/"), and identifiers ("my_src").
func lastIndexStandaloneSRC(s string) int {
	best := -1
	offset := 0
	for {
		idx := strings.Index(s[offset:], "src")
		if idx < 0 {
			return best
		}
		pos := offset + idx
		end := pos + 3
		prevBad := pos > 0 && isCodeNeighbor(s[pos-1])
		nextBad := end < len(s) && isCodeNeighbor(s[end])
		if !prevBad && !nextBad {
			best = pos
		}
		offset = end
	}
}

func isCodeNeighbor(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-' || b == '/' || b == '\\' || b == '.' || b == '=' || b == ':'
}

// EngagementModeChatDirective returns a compact single-line directive appended
// to a chat turn only when the operator explicitly requested breach or src mode.
func EngagementModeChatDirective(mode string) string {
	switch NormalizeEngagementMode(mode) {
	case EngagementModeBreach:
		return `【本轮作战模式：打穿（直入内网）】用户指令为打穿模式：建任务时传 engagement_mode="breach"，优先调用 Skill(name="engagement-mode")；外网突破后持续收集凭据、探测内网并横向纵深推进，不套用 SRC 点到为止限制。`
	case EngagementModeSRC:
		return `【本轮作战模式：挖洞（SRC红线）】用户指令为 SRC 挖洞模式：建任务时传 engagement_mode="src"，必须优先调用 Skill 加载你已绑定的 SRC 红线 Skill 及 Skill(name="engagement-mode")，以最小无害 PoC 验证即停，禁止横向进内网与破坏性操作。`
	default:
		return ""
	}
}

// EngagementModeTaskDirective returns the persistent task-level mode directive
// stamped into managed tasks and dynamically mirrored to planner/worker turns.
func EngagementModeTaskDirective(mode string) string {
	switch NormalizeEngagementMode(mode) {
	case EngagementModeBreach:
		return `【作战模式：打穿（直入内网）】用户指令为打穿模式：以外网突破为起点，拿到立足点后持续收割凭据/密钥/配置、探测内网网段与服务、建立跳板并横向深入内网核心资产，不因首个外网漏洞提前收尾，不套用 SRC 点到为止限制；按需调用 Skill(name="engagement-mode")。`
	case EngagementModeSRC:
		return `【作战模式：挖洞（SRC 红线）】用户指令为 SRC 挖洞模式：必须优先加载并严格遵守已绑定的 SRC 红线 Skill 及 Skill(name="engagement-mode")，聚焦高价值漏洞，以最小无害 PoC 证明危害即停，禁止内网横向、拖库、持久化后门或破坏业务数据。`
	default:
		return ""
	}
}
