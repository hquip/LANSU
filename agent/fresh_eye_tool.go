package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"xbai/hook"
	"xbai/llm"
	"xbai/permission"
	"xbai/session"
	actool "xbai/tool"
	"xbai/transcript"
)

// NewFreshEyeVerifyTool exposes session.VerifyFreshEye as a read-only
// independent verification tool so workers can verify candidate high-severity
// findings inside a clean, bias-free sub-session before calling report_finding.
type freshEyeDelegatingTool struct {
	actool.Tool
}

func (freshEyeDelegatingTool) DelegatesTools() bool { return true }

func NewFreshEyeVerifyTool(prov llm.RequestProvider, workDir string, readTools []actool.Tool, nonStreaming bool) actool.Tool {
	return freshEyeDelegatingTool{Tool: actool.Define(actool.Definition{
		Name:        "verify_claim_fresh_eye",
		Description: "在隔离的干净上下文中启动无历史偏见的独立复核子 Agent（不携带探索历史，仅传入漏洞断言与复现步骤），使用只读/探测工具独立重放并输出 VERIFIED / REFUTED / INCONCLUSIVE 判定及原始证据。提交高危/严重漏洞前建议先调用本工具独立复核。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"title":              map[string]any{"type": "string", "description": "待复核的漏洞/断言标题"},
				"target":             map[string]any{"type": "string", "description": "目标 URL、主机或文件路径"},
				"hypothesis":         map[string]any{"type": "string", "description": "具体的漏洞机理与可利用性假设"},
				"reproduction_steps": map[string]any{"type": "string", "description": "可直接执行的最小复现步骤、请求或命令"},
				"expected_evidence":  map[string]any{"type": "string", "description": "判定 VERIFIED 所需的具体响应特征/回显/文件证据"},
			},
			"required": []string{"title", "hypothesis", "reproduction_steps"},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Execute: func(ctx context.Context, raw json.RawMessage, _ *actool.ExecutionContext) (actool.Result, error) {
			if prov == nil {
				return actool.Errorf("verify_claim_fresh_eye: model provider unavailable"), nil
			}
			var args struct {
				Title             string `json:"title"`
				Target            string `json:"target"`
				Hypothesis        string `json:"hypothesis"`
				ReproductionSteps string `json:"reproduction_steps"`
				ExpectedEvidence  string `json:"expected_evidence"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid verify_claim_fresh_eye arguments: %v", err)), nil
			}
			verdict, err := session.VerifyFreshEye(ctx, session.FreshEyeOptions{
				Provider:       prov,
				Tools:          readTools,
				PermissionMode: permission.ModeTrusted,
				WorkingDir:     workDir,
				MaxTurns:       5,
				MaxDuration:    2 * time.Minute,
				NonStreaming:   nonStreaming,
			}, session.VerificationClaim{
				Title:             strings.TrimSpace(args.Title),
				Target:            strings.TrimSpace(args.Target),
				Hypothesis:        strings.TrimSpace(args.Hypothesis),
				ReproductionSteps: strings.TrimSpace(args.ReproductionSteps),
				ExpectedEvidence:  strings.TrimSpace(args.ExpectedEvidence),
			})
			if err != nil {
				return actool.Errorf(fmt.Sprintf("fresh-eye verification failed: %v", err)), nil
			}
			out, err := json.Marshal(verdict)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("marshal verification verdict: %v", err)), nil
			}
			return actool.Text(string(out)), nil
		},
	})}
}

// selectFreshEyeReadTools filters worker tools down to read-only / HTTP
// verification tools so an independent verifier cannot mutate exploration graph
// state, write files, or directly record findings.
func selectFreshEyeReadTools(tools []actool.Tool) []actool.Tool {
	allowed := map[string]bool{
		"Read":               true,
		"Grep":               true,
		"Glob":               true,
		"LS":                 true,
		"IndexAttackSurface": true,
		"traffic_search":     true,
		"traffic_get":        true,
		"traffic_blob":       true,
		"traffic_list":       true,
		"http_get":           true,
		"send_http_request":  true,
		"batch_probe":        true,
		"auth_diff_readonly": true,
		"oast_poll":          true,
	}
	var out []actool.Tool
	for _, t := range tools {
		if t == nil {
			continue
		}
		if allowed[t.Spec().Name] {
			out = append(out, t)
		}
	}
	return out
}

// workerEvidenceTracker monitors productive tool writes & verification calls
// during a Worker run so both the BeforeSettle evidence gate and post-turn
// DeadEndGuard have accurate, lock-free signals.
type workerEvidenceTracker struct {
	sawEvidenceWrite atomic.Bool
	sawFreshEye      atomic.Bool
	gateFired        atomic.Bool
	stalledHits      atomic.Int32
}

func (t *workerEvidenceTracker) observeToolResult(toolName, output string, isError bool) {
	if t == nil {
		return
	}
	if !isError {
		switch toolName {
		case "report_finding", "record_fact", "insert_assets", "save_investigation_progress":
			t.sawEvidenceWrite.Store(true)
		case "verify_claim_fresh_eye":
			t.sawFreshEye.Store(true)
			t.sawEvidenceWrite.Store(true)
		}
	}
	low := strings.ToLower(output)
	if isError || strings.Contains(low, "403 forbidden") || strings.Contains(low, "blocked by waf") ||
		strings.Contains(low, "too many requests") || strings.Contains(low, "rate limit") ||
		strings.Contains(low, "repeated identical tool call") {
		t.stalledHits.Add(1)
	}
}

func (t *workerEvidenceTracker) settleInterceptor() hook.Interceptor {
	return session.NewEvidenceSettleInterceptor("worker-evidence-gate", func(req hook.SettleRequest) []string {
		if t == nil || t.gateFired.Load() || t.sawEvidenceWrite.Load() || t.sawFreshEye.Load() {
			return nil
		}
		if req.Settling || req.VetoCount > 0 {
			return nil
		}
		if !claimsUnverifiedCriticalFinding(req.Final) {
			return nil
		}
		if !t.gateFired.CompareAndSwap(false, true) {
			return nil
		}
		return []string{
			"最终回复声称确认高危/严重漏洞，但本轮尚未调用 report_finding/record_fact 落盘可复现证据，也未调用 verify_claim_fresh_eye 独立复核；请补充真实请求/响应证据并落盘，若尚无实锤请改按假设/待验证如实收尾。",
		}
	})
}

func claimsUnverifiedCriticalFinding(text string) bool {
	low := strings.ToLower(strings.TrimSpace(text))
	if low == "" {
		return false
	}
	hasClaimVerb := strings.Contains(low, "确认存在") ||
		strings.Contains(low, "已确认") ||
		strings.Contains(low, "已验证") ||
		strings.Contains(low, "confirmed") ||
		strings.Contains(low, "exploitable")
	if !hasClaimVerb {
		return false
	}
	vulnKeywords := []string{
		"rce", "命令执行", "代码执行", "sql注入", "sqli", "ssrf", "ssti",
		"反序列化", "任意文件读取", "越权", "高危漏洞", "严重漏洞", "critical",
	}
	for _, kw := range vulnKeywords {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// rewindResumedDeadEnd inspects a resumed worker session's active transcript
// path and, when the tail consists of >= minStalled consecutive WAF/rate-limit/
// error dead-end entries after a prior productive node, switches the session
// branch back to that productive checkpoint with a concise failure summary.
func rewindResumedDeadEnd(ctx context.Context, s *session.Session, tx *transcript.Store, sessionID string, minStalled int) (session.BranchSwitchResult, int, bool) {
	if s == nil || tx == nil || strings.TrimSpace(sessionID) == "" {
		return session.BranchSwitchResult{}, 0, false
	}
	if minStalled <= 0 {
		minStalled = 3
	}
	records, err := tx.Load(sessionID, "")
	if err != nil || len(records) == 0 {
		return session.BranchSwitchResult{}, 0, false
	}
	tree := transcript.BuildTree(records)
	leaf := tree.LeafID()
	path := tree.Path(leaf)
	if len(path) < minStalled+1 {
		return session.BranchSwitchResult{}, 0, false
	}
	stalledTail := 0
	goodLeaf := ""
	for i := len(path) - 1; i >= 0; i-- {
		node := path[i]
		if node == nil {
			continue
		}
		if node.Kind == "branch_summary" {
			goodLeaf = node.EntryID
			break
		}
		if node.Message == nil {
			continue
		}
		if node.Message.Role == llm.RoleUser {
			continue
		}
		if isStalledNodeText(node.Message.Text() + "\n" + node.Preview) {
			stalledTail++
			continue
		}
		// Never stop on an assistant message that issued the stalled tool calls;
		// step back before it so SwitchBranch does not leave orphaned tool_calls.
		if node.Message.Role == llm.RoleAssistant && len(node.Message.ToolCalls) > 0 {
			continue
		}
		goodLeaf = node.EntryID
		break
	}
	if stalledTail < minStalled || goodLeaf == "" || goodLeaf == leaf {
		return session.BranchSwitchResult{}, 0, false
	}
	res, err := s.SwitchBranch(ctx, goodLeaf, session.BranchOptions{
		Summarize: true,
		Label:     "worker-auto-rewind",
	})
	if err != nil {
		return session.BranchSwitchResult{}, 0, false
	}
	return res, stalledTail, true
}

func isStalledNodeText(text string) bool {
	low := strings.ToLower(strings.TrimSpace(text))
	if low == "" {
		return false
	}
	markers := []string{
		"403 forbidden",
		"blocked by waf",
		"access denied",
		"rate limit",
		"too many requests",
		"repeated identical tool call",
		"blocked:",
		"error: ",
	}
	for _, m := range markers {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}
