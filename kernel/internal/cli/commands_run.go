package cliapp

import (
	"strings"

	"github.com/spf13/cobra"

	xbai "xbai/agentcore"
)

func (a *App) runCommand(f *flags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "run [prompt]",
		Short: "run one autonomous task",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			prompt, err := a.promptFromArgs(args)
			if err != nil {
				return err
			}
			return a.run(cmd.Context(), f, prompt, "")
		},
	}
	return cmd
}

func (a *App) pentestCommand(f *flags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "pentest [goal]",
		Short: "run an authorized penetration test with scoped evidence collection",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			goal := strings.TrimSpace(strings.Join(args, " "))
			if goal == "" {
				goal = "在明确授权范围内执行渗透测试：建立攻击面和完整参数清单，逐项做最小影响验证，保存请求/响应证据，区分 confirmed、suspected 与未覆盖项，并给出风险和复测建议。"
			}
			f.profile = xbai.CLIProfilePentest
			f.pentestMode = true
			return a.run(cmd.Context(), f, goal, "")
		},
	}
	return cmd
}

func (a *App) codeAuditCommand(f *flags) *cobra.Command {
	return &cobra.Command{
		Use:   "code-audit [goal]",
		Short: "run a white-box security audit with source-to-sink evidence",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			goal := strings.TrimSpace(strings.Join(args, " "))
			if goal == "" {
				goal = "对白盒代码执行安全审计：枚举入口点和信任边界，追踪外部输入 source 到危险 sink 的完整数据流，验证 sanitizer 与权限检查，保存有文件行号和证据的 finding，并给出针对性修复与复测方案。"
			}
			f.profile = xbai.CLIProfilePentest
			f.codeAuditMode = true
			return a.run(cmd.Context(), f, goal, "")
		},
	}
}
