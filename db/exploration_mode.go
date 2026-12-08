package db

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// 探索停机语义（∃ / ∀）
//
// LANSU 的停机原来只有「达成型」(∃)：中心 Planner 判定目标达成即收尾，找到一个洞就结束，
// 全站/枚举类任务因此过早收尾、召回不足。这里引入「覆盖型」(∀) 语义与可量化的完备性判据：
// ∀ 任务在覆盖率达标或未覆盖前沿耗尽前不收尾。两类语义相互独立，与 progressGuard（信息增益
// 无进展熔断）互补——一个管「覆盖是否完备」、一个管「是否还在产出信息」，谁先触发都能停。

const (
	// ExplorationModeAchieve 达成型(∃)：目标达成即收尾（历史默认行为）。
	ExplorationModeAchieve = "achieve"
	// ExplorationModeCover 覆盖型(∀)：覆盖率达标或前沿耗尽前不收尾。
	ExplorationModeCover = "cover"

	// DefaultCoverageTarget 是 ∀ 任务未在目标里显式给出覆盖率要求时的默认达标线。
	DefaultCoverageTarget = 0.85
)

// coverKeywords / achieveKeywords 用于从目标/指令文本推断任务是覆盖型还是达成型。
// 命中覆盖型词(全站/全面/枚举/遍历…)判为 ∀，否则默认 ∃。只作粗略推断，可被 tasks.exploration_mode 覆盖。
var coverKeywords = []string{
	"全站", "全面", "全量", "覆盖率", "覆盖度", "所有接口", "所有端点", "每个接口", "逐一", "逐个",
	"枚举", "遍历", "清点", "地毯式", "拉网", "完整测试", "完整覆盖", "无死角", "不遗漏", "漏报",
	"comprehensive", "exhaustive", "enumerate", "every endpoint", "all endpoints", "full coverage", "whole site", "site-wide",
}

// ResolveExplorationMode 决定任务的停机语义。configured 为 tasks.exploration_mode 配置值，
// 显式为 achieve/cover 时直接采用；否则由 goal+description 文本推断，命中覆盖型关键词 → cover，
// 其余 → achieve（历史默认）。返回值恒为 ExplorationModeAchieve 或 ExplorationModeCover。
func ResolveExplorationMode(configured, goal, description string) string {
	switch strings.ToLower(strings.TrimSpace(configured)) {
	case ExplorationModeAchieve:
		return ExplorationModeAchieve
	case ExplorationModeCover:
		return ExplorationModeCover
	}
	hay := strings.ToLower(goal + "\n" + description)
	if _, ok := ParseCoverageTarget(hay); ok {
		return ExplorationModeCover // 显式写了覆盖率要求（如「Require 90% coverage」）即为 ∀
	}
	for _, kw := range coverKeywords {
		if containsUnnegated(hay, strings.ToLower(kw)) {
			return ExplorationModeCover
		}
	}
	return ExplorationModeAchieve
}

// negationCues 出现在关键词所在分句、关键词之前的短窗口内时，视为否定（「不要枚举」「do not enumerate」「no need for 95% coverage」），不据此判 ∀。
var negationCues = []string{"不要", "不需", "无需", "不必", "不用", "别", "勿", "禁止", "don't", "dont", "do not", "no need", "not ", "never", "without"}

// negatedAt 报告 s[pos:] 处的出现是否被同一分句内、其前 12 个字符以内的否定词修饰。分句以标点/换行切分，
// 避免「Do not log. Enumerate endpoints.」把前一句的否定带到后一句。
func negatedAt(s string, pos int) bool {
	prefix := s[:pos]
	if i := strings.LastIndexAny(prefix, ".;!?\n,，。；！？"); i >= 0 {
		_, size := utf8.DecodeRuneInString(prefix[i:])
		prefix = prefix[i+size:]
	}
	r := []rune(prefix)
	if len(r) > 12 {
		r = r[len(r)-12:]
	}
	window := strings.ToLower(string(r))
	for _, cue := range negationCues {
		if strings.Contains(window, cue) {
			return true
		}
	}
	return false
}

// containsUnnegated 报告 kw 是否在 hay 中至少有一次未被否定的出现。
func containsUnnegated(hay, kw string) bool {
	for off := 0; ; {
		i := strings.Index(hay[off:], kw)
		if i < 0 {
			return false
		}
		pos := off + i
		if !negatedAt(hay, pos) {
			return true
		}
		off = pos + len(kw)
	}
}

// coverageTargetRe 从目标文本里抠出显式覆盖率要求，如「覆盖度达 90%」「覆盖率 100%」「80% 覆盖」。
var coverageTargetRe = regexp.MustCompile(`(?i)(?:覆盖率|覆盖度|coverage)[^0-9\n.;。；]{0,8}(\d{1,3}(?:\.\d+)?)\s*%|(\d{1,3}(?:\.\d+)?)\s*%[^0-9\n.;。；]{0,4}(?:覆盖|coverage)`)

// ParseCoverageTarget 从文本解析显式覆盖率达标线（0~1）：跳过被否定的写法，多处要求时取最严格（最大）者。
// 未写明时返回 (0,false)，由调用方用默认值。
func ParseCoverageTarget(text string) (float64, bool) {
	best, found := 0.0, false
	for _, m := range coverageTargetRe.FindAllStringSubmatchIndex(text, -1) {
		if negatedAt(text, m[0]) {
			continue
		}
		var raw string
		if m[2] >= 0 {
			raw = text[m[2]:m[3]]
		} else if m[4] >= 0 {
			raw = text[m[4]:m[5]]
		}
		n, err := strconv.ParseFloat(raw, 64)
		if err != nil || n <= 0 || n > 100 {
			continue
		}
		if v := n / 100.0; !found || v > best {
			best, found = v, true
		}
	}
	return best, found
}

// CoverageTargetFor 综合目标与描述里的显式要求（取最严格者）与默认线，给出 ∀ 任务的覆盖率达标线。
func CoverageTargetFor(goal, description string) float64 {
	if t, ok := ParseCoverageTarget(goal + "\n" + description); ok {
		return t
	}
	return DefaultCoverageTarget
}

// ExplorationMode 读取 tasks.exploration_mode 原始配置值（”=未配置、走推断）。
// taskID<=0 或读取失败 → ”（回落到按文本推断）。
func (s *AssetStore) ExplorationMode(taskID int64) string {
	if taskID <= 0 {
		return ""
	}
	var mode string
	if err := s.db.QueryRow(`SELECT COALESCE(exploration_mode,'') FROM tasks WHERE id=$1`, taskID).Scan(&mode); err != nil {
		return ""
	}
	return mode
}

// CoverageHoldsCompletion 判断一个覆盖型(∀)任务此刻是否「不得收尾」：仍有可量化的覆盖面、
// 前沿未耗尽、且覆盖率未达标；或仍有已定位未验证、且可在授权资产上证真的漏洞域（源码 sink）。
// 达成型任务、覆盖面为空且无未验证漏洞域、前沿已耗尽或已达标时返回 false（允许收尾）。
// 这是完备性地板，与 progressGuard 互补：progressGuard 仍是防止无界自旋的最终熔断。
func CoverageHoldsCompletion(mode string, fr *CoverageFrontier, target float64) bool {
	if mode != ExplorationModeCover || fr == nil {
		return false
	}
	// 漏洞域维度：仍有已定位未验证、且可在授权资产上证真的漏洞域时不得收尾——即使格覆盖已达标或前沿已耗尽。
	if fr.UntestedVulnDomainsTotal > 0 {
		return true
	}
	if fr.TotalCells <= 0 || fr.FrontierExhausted {
		return false
	}
	if fr.Pct == nil {
		return true // 有覆盖面但尚无任何已测 → 远未达标
	}
	return *fr.Pct < target
}
