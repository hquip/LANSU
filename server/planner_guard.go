package server

// plannerNoProgressLimit is the number of consecutive committed planning rounds
// with no new facts/findings after which the engine trips the circuit breaker and
// stops auto-spawning new intents. High enough to allow a few legitimate early
// recon rounds, low enough to stop a spinning/degenerate model quickly before it
// burns unbounded LLM calls.
const (
	plannerNoProgressLimit = 8
	plannerBlindspotMisses = 3
	plannerBrainstormMisses = 6
)

// progressGuard tracks whether successive planning rounds make progress, measured
// by the current fact+finding count. It trips after `limit` consecutive rounds
// that add nothing. Not safe for concurrent use: each task's planner loop is a
// single goroutine (Resume replaces the guard instead of mutating it).
type progressGuard struct {
	last   int
	misses int
}

// observe records one round's progress count and reports whether the breaker
// should trip now. Growth over the previous round resets the miss streak. The
// baseline always follows the latest count, so a drop (intent hard-delete removes
// its facts) rebases instead of leaving an unreachable high-water mark.
func (g *progressGuard) observe(progress, limit int) bool {
	grew := progress > g.last
	g.last = progress
	if grew {
		g.misses = 0
		return false
	}
	g.misses++
	return g.misses >= limit
}

// pivotHint returns a structured perspective-switch prompt when planning stalls
// before tripping the hard circuit breaker:
//   - misses == 3: blindspot audit (untested surfaces, unverified assumptions, memory lookup)
//   - misses == 6: divergent brainstorm (2-3 fundamentally different attack vectors)
func (g *progressGuard) pivotHint() (stage, hint string) {
	switch g.misses {
	case plannerBlindspotMisses:
		return "blindspot", "【停滞预警 · 盲区自查（连续 3 轮无新事实/发现）】暂停沿同一路径微调重试。请立即按三点排查盲区：① 哪些已发现资产、接口或参数从未实测；② 此前隐含的哪些假设未经对照验证（权限角色边界、HTTP 方法/Content-Type 切换、网关路径规范化、二阶异步状态）；③ 先调 query_memory 检索同类技术栈或阻断现象的历史验证经验，再派发切视角的新意图。"
	case plannerBrainstormMisses:
		return "brainstorm", "【停滞预警 · 发散破局（连续 6 轮无新进展，接近熔断）】请跳出当前局部思路，提出 2–3 条本质不同的替代攻击向量（如跨身份/越权矩阵、前端 JS/API 契约与后端实际校验差异、导出/回调/批量等非主链路接口、编码或协议层差异），择优派发高信息增益意图；若授权范围内已穷尽可测面，则明确记录阻塞并收尾。"
	default:
		return "", ""
	}
}
