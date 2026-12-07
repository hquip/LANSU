package agent

import (
	"context"

	"lansu/db"
)

const IdempotentFindingResultPrefix = "finding already recorded: "

func FindingSignatureProperties() map[string]any {
	return map[string]any{
		"endpoint":            str("可选：受影响的 HTTP(S) URL 或路径；可结合 method，省略时尝试读取已绑定流量引用。不要传凭据或令牌"),
		"method":              str("可选：HTTP 方法，如 GET 或 POST"),
		"param_name":          str("可选：受影响的参数名，不传参数值"),
		"param_location":      str("可选：query / path / body / header / cookie"),
		"auth_boundary":       str("可选：非敏感权限边界标签：anonymous / authenticated / cross-user / cross-tenant / same-tenant / admin / user-to-admin / service。不得传账号、口令或令牌"),
		"payload_fingerprint": str("可选：本次提交的稳定载荷摘要（仅传哈希，不传敏感载荷）；没有时根据已有证据计算"),
	}
}

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

// Tool-use guidance is appended without replacing the user's editable prompt.
// It does not require capture or claim that unavailable traffic tools exist.
const findingTrafficGuidance = "\n\n**漏洞流量证据（可选）**：调用 report_finding 上报漏洞时，如有已查看并确认支持漏洞结论的 HTTP 请求/响应，可用 traffic_refs 按复现顺序绑定真实 ID；域名和时间只作候选筛选，不推定关联。TCP 等非 HTTP 漏洞、未采集或无确切匹配时省略或传 []，在 evidence 保留命令输出、日志等其他可验证证据，建议说明未绑定原因。不要猜测 ID，也不要仅为补包重复探测。"

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }
