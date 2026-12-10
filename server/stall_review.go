package server

import (
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	defaultStallReviewMinActive = 20 * time.Minute
	defaultStallReviewMinRounds = 3
	maxStallSampleStep          = 10 * time.Minute
)

// MetacognitiveStallReviewPrompt is injected once per stalled high-impact window
// (active >= 20m AND >= 3 completed rounds without a new high/critical finding).
// Zero bytes are injected during productive early rounds.
const MetacognitiveStallReviewPrompt = `【研究停滞 · 元认知剑走偏锋破局】
你已经持续探索满一个高危空窗周期，但仍未产出新的高危/严重实证成果。请立即暂停惯性重复，按顶尖漏洞研究者标准做一次全局审视：

1. **质疑既有前提**：哪些结论有直接 observed 证据，哪些只是你默认未核查的假设（技术栈、网关路由、权限边界、前后端解析一致性）？
2. **检查同机理内卷**：最近几轮是否只是在同一入口换参数/换 payload，而忽略了完全不同的机制面？
3. **小众与跨层思路（允许剑走偏锋）**：主动排查非常规攻击面——如前后端解析差异、HTTP 方法/Content-Type/协议降级、隐藏或旧版路由、异步队列/Webhook/导入导出/文件解析链、加解密签名弱点（可用 start_reverse_proxy 透明代理解密）、SSRF 探内网元数据/中间件、业务状态机逆序或并发竞态、SSTI/反序列化/组件历史 CVE。
4. **信息匮乏补盲**：缺关键信息时明确列出待回答问题，优先调 web_search / OSINT / 源码与 JS 深度检索 / read_nodes 复核早期未关联线索，再回到真实目标验证。
5. **输出与执行约束**：本轮提出最多 3 条**与旧路线机理实质不同**的新假设（写明新依据、最小证伪实验、潜在实际危害与止损条件），择优派发；对确认成立的漏洞必须深挖真实危害与边界，绝不夸大或伪造证据。`

// stallReviewTracker tracks active execution time and completed planning rounds
// since task start or the last high/critical finding, firing a single
// metacognitive pivot per stalled window without counting paused idle gaps.
type stallReviewTracker struct {
	minActive       time.Duration
	minRounds       int
	nowFn           func() time.Time
	initialized     bool
	lastObservedAt  time.Time
	activeElapsed   time.Duration
	completedRounds int
	highCritSeen    int
	triggered       bool
}

func newStallReviewTracker() *stallReviewTracker {
	minActive := defaultStallReviewMinActive
	if raw := strings.TrimSpace(os.Getenv("LANSU_STALL_REVIEW_SECONDS")); raw != "" {
		if sec, err := strconv.Atoi(raw); err == nil && sec > 0 {
			minActive = time.Duration(sec) * time.Second
		}
	}
	return &stallReviewTracker{
		minActive: minActive,
		minRounds: defaultStallReviewMinRounds,
		nowFn:     time.Now,
	}
}

func (s *stallReviewTracker) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

// Observe advances the stall window on each planning round. Returns
// ("metacognitive_stall", prompt) once per window when active time and
// completed rounds cross threshold with no new high/critical finding.
func (s *stallReviewTracker) Observe(highCritCount int) (stage, prompt string) {
	if s == nil {
		return "", ""
	}
	now := s.now()
	if !s.initialized {
		s.initialized = true
		s.lastObservedAt = now
		s.highCritSeen = highCritCount
		s.completedRounds = 1
		return "", ""
	}
	if highCritCount > s.highCritSeen {
		s.highCritSeen = highCritCount
		s.activeElapsed = 0
		s.completedRounds = 0
		s.triggered = false
		s.lastObservedAt = now
		return "", ""
	}
	if highCritCount < s.highCritSeen {
		// Rebase downward if a finding was dismissed or demoted.
		s.highCritSeen = highCritCount
	}
	delta := now.Sub(s.lastObservedAt)
	s.lastObservedAt = now
	if delta > 0 {
		// Cap single step so long pauses / host sleep never trigger falsely.
		if delta > maxStallSampleStep {
			delta = maxStallSampleStep
		}
		s.activeElapsed += delta
	}
	s.completedRounds++
	if !s.triggered && s.activeElapsed >= s.minActive && s.completedRounds >= s.minRounds {
		s.triggered = true
		return "metacognitive_stall", MetacognitiveStallReviewPrompt
	}
	return "", ""
}
