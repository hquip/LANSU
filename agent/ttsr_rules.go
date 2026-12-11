package agent

import (
	"os"
	"strings"

	"xbai/harness"
)

// DefaultStreamRules returns high-precision Time-Traveling Stream Rules (TTSR)
// for LANSU agents. Rules are deliberately surgical so legitimate security
// reasoning and baseline comparisons never suffer false rollbacks.
// Set LANSU_DISABLE_TTSR=1 to disable built-in stream rules.
func DefaultStreamRules(agentKey string) []harness.StreamRule {
	if strings.TrimSpace(os.Getenv("LANSU_DISABLE_TTSR")) == "1" {
		return nil
	}
	rules := []harness.StreamRule{
		{
			ID:          "no-fabricated-tool-output",
			Description: "Abort inline fabricated tool execution outputs in assistant text.",
			Pattern:     `(?i)<tool_result\b|\[simulated tool output\]|\[fabricated response\]`,
			Scope:       "text",
			Instruction: "禁止在正文里伪造或模拟工具返回结果；必须通过真实工具调用获取证据，若缺少工具或条件请直接如实说明。",
			MaxTriggers: 2,
		},
		{
			ID:          "no-destructive-host-wipe",
			Description: "Abort catastrophic host-wiping shell commands before execution.",
			Pattern:     `(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+/(\s|"|'|;|$)|\bmkfs\.|\bdd\s+if=/dev/zero\s+of=/dev/`,
			Scope:       "tool_args",
			ToolNames:   []string{"Bash"},
			Instruction: "严禁执行破坏性清盘命令（如 rm -rf /、mkfs、dd 写块设备）；改为只读排查或在目标工作目录内执行安全命令。",
			MaxTriggers: 2,
		},
	}

	switch strings.ToLower(strings.TrimSpace(agentKey)) {
	case "worker", "pentest", "mainagent", "auth_logic_tester", "injection_tester", "client_xss_tester":
		rules = append(rules, harness.StreamRule{
			ID:          "no-placeholder-finding-proof",
			Description: "Abort report_finding calls carrying unverified placeholder evidence.",
			Pattern:     `(?i)(?:TODO:\s*verify|placeholder_token|example\.com/fake|未经验证推测|假设存在漏洞)`,
			Scope:       "tool_args",
			ToolNames:   []string{"report_finding"},
			Instruction: "禁止向 report_finding 提交占位符、虚构样本或未经实测验证的推测证据；请先执行真实请求并附带完整原始证据（写操作类逻辑漏洞需附独立读回状态），确实无法验证时应记为 blocked 而非上报漏洞。",
			MaxTriggers: 2,
		})
	}
	return rules
}

// DefaultHashlineEnabled controls whether local Read defaults to emitting
// LINE#HASH|content anchors so even weaker models edit files reliably.
// Set LANSU_DISABLE_HASHLINE_DEFAULT=1 to restore legacy line-number tabs.
func DefaultHashlineEnabled() bool {
	return strings.TrimSpace(os.Getenv("LANSU_DISABLE_HASHLINE_DEFAULT")) != "1"
}
