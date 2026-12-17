package agent

import (
	"context"
	"fmt"
	"strings"
	"time"

	session "xbai/session"
)

// runTrace retains the latest tool call so an interrupted run can identify the
// operation that was still in flight or the final tool error that stalled it.
type runTrace struct {
	startedAt   time.Time
	id          string
	name        string
	input       string
	at          time.Time
	pending     bool
	lastIsError bool
	lastError   string
}

func (t *runTrace) start(id, name, input string) {
	t.id, t.name, t.input, t.at, t.pending = id, name, input, time.Now(), true
	t.lastIsError, t.lastError = false, ""
}

func (t *runTrace) done(id string) {
	t.doneWithResult(id, false, "")
}

func (t *runTrace) doneWithResult(id string, isError bool, output string) {
	if id == t.id {
		t.pending = false
		t.lastIsError = isError
		if isError {
			t.lastError = firstLine(output, 220)
		} else {
			t.lastError = ""
		}
	}
}

var reasonHint = map[session.TerminalReason]string{
	session.ReasonCompleted:         "模型正常结束了本轮，但没有留下文字总结；事实和资产以本轮工具调用记录为准",
	session.ReasonMaxTurns:          "达到步数上限(MaxTurns)：SDK 已执行收尾并写回事实和资产，意图会标记为 exhausted，供规划者换方向继续，而不是作为失败处理",
	session.ReasonTimeout:           "达到单次运行的墙钟预算(MaxDuration)：到点会打断在跑的工具并就地进收尾（任务执行意图会将已识别事实与资产写回并标为 exhausted；总控对话会直接汇总当前进展）",
	session.ReasonModelError:        "模型或 API 调用失败（网络、鉴权、限流、供应商 5xx 等）；本轮未完成。请核对已完成的工具结果和已保存事实，再决定续跑。调用失败不能用于判断前面是否执行过操作、目标是否存在漏洞；意图后续状态由任务调度策略决定",
	session.ReasonBlockingLimit:     "上下文长度达到硬上限，请求在发出前被拦截；应收窄意图粒度或压缩工具返回",
	session.ReasonPromptTooLong:     "提示词过长且上下文压缩重试已经用尽，无法继续执行",
	session.ReasonImageError:        "当前模型不支持本轮多模态内容；请切换支持视觉的模型或避免工具返回图片",
	session.ReasonStopHookPrevented: "Stop 钩子阻止本轮结束，随后未能继续；请检查任务 Guard 规则是否过严",
	session.ReasonHookStopped:       "工具或钩子主动停止继续执行，例如越界目标或禁用命令；请检查最后一条 tool_result 的拦截说明",
	session.ReasonAbortedStreaming:  "运行在模型输出流式生成阶段被取消",
	session.ReasonAbortedTools:      "运行在工具执行阶段被取消",
}

// terminalText renders a terminal event with no final text into a compact summary
// and a Markdown detail block.
func terminalText(ctx context.Context, term *session.Terminal, tr *runTrace) (string, string) {
	reason := term.Reason
	aborted := reason == session.ReasonAbortedStreaming || reason == session.ReasonAbortedTools
	// Prompt may return ctx.Err directly without a terminal event. Preserve the
	// cancellation cause instead of falling back to an empty/unknown terminal reason.
	if reason == "" && ctx.Err() != nil {
		aborted = true
	}

	var sum string
	if aborted {
		_, short, _, ok := AbortReason(ctx)
		if !ok {
			short = "未能取得取消原因"
		}
		stage := "执行过程中"
		switch reason {
		case session.ReasonAbortedStreaming:
			stage = "模型输出阶段"
		case session.ReasonAbortedTools:
			stage = "工具执行阶段"
		}
		sum = "（运行被中断：" + short + "；停在" + stage + progressSuffix(term, tr) + "，未完成）"
	} else if reason == session.ReasonMaxTurns || reason == session.ReasonTimeout {
		if tr != nil && !tr.pending && tr.lastIsError {
			errHint := firstLine(tr.lastError, 140)
			if errHint != "" {
				sum = "（达到运行预算上限(" + string(reason) + ")，最后一步工具 " + tr.name + " 报错：" + errHint + "；未产出有效收尾总结）"
			} else {
				sum = "（达到运行预算上限(" + string(reason) + ")，最后一步工具 " + tr.name + " 执行报错；未产出有效收尾总结）"
			}
		} else if tr != nil && tr.pending {
			sum = "（达到运行预算上限(" + string(reason) + ")，工具 " + tr.name + " 超时未返回；未产出有效收尾总结）"
		} else {
			sum = "（达到运行预算上限(" + string(reason) + ")，未产出有效收尾总结" + progressSuffix(term, tr) + "）"
		}
	} else if reason == session.ReasonModelError {
		sum = "（模型/API 调用失败，终态 model_error" + progressSuffix(term, tr) + "；请从已有执行记录核对进度）"
	} else {
		hint := terminalReasonHint(reason)
		sum = "（无文字总结，终态 " + terminalReasonLabel(reason) + "：" + firstLine(hint, 80) + "）"
	}

	var b strings.Builder
	b.WriteString(sum)
	b.WriteString("\n\n")
	displayReason := terminalReasonLabel(reason)
	fmt.Fprintf(&b, "- **终态**: `%s` - %s\n", displayReason, terminalReasonHint(reason))
	if aborted {
		code, _, why, ok := AbortReason(ctx)
		if ok {
			fmt.Fprintf(&b, "- **中断原因** (`%s`): %s\n", code, why)
		} else {
			b.WriteString("- **中断原因**: 无法取得；取消方可能没有通过 context.WithCancelCause 附加具名原因\n")
		}
	}
	if term.Err != nil {
		fmt.Fprintf(&b, "- **底层错误**: `%v`\n", term.Err)
	}
	if (aborted || term.Err != nil) && strings.TrimSpace(term.Text) != "" {
		label := "取消前已生成的部分输出"
		if !aborted {
			label = "失败前已生成的部分输出"
		}
		b.WriteString("- **" + label + "**:\n\n")
		b.WriteString(term.Text)
		b.WriteString("\n\n")
	}
	if term.Turns > 0 {
		fmt.Fprintf(&b, "- **已执行**: %d 轮模型回合\n", term.Turns)
	}
	if !tr.startedAt.IsZero() {
		fmt.Fprintf(&b, "- **本次运行耗时**: %s\n", roundDur(time.Since(tr.startedAt)))
	}
	if u := term.Usage; u.Input+u.Output+u.CacheRead+u.CacheWrite > 0 {
		fmt.Fprintf(&b, "- **累计 token**: 输入 %d / 输出 %d / 缓存读 %d / 缓存写 %d\n",
			u.Input, u.Output, u.CacheRead, u.CacheWrite)
	}
	if tr.name == "" {
		b.WriteString("- **工具调用**: 本次运行还没有发出工具调用就结束了\n")
	} else if tr.pending {
		fmt.Fprintf(&b, "- **中断时正在执行的工具**: `%s`（已运行 %s，**未返回结果**）\n\n  ```json\n  %s\n  ```\n",
			tr.name, roundDur(time.Since(tr.at)), firstLine(tr.input, 300))
	} else if tr.lastIsError {
		if tr.lastError != "" {
			fmt.Fprintf(&b, "- **中断前最后一个工具**: `%s`（**执行报错**: `%s`）\n", tr.name, tr.lastError)
		} else {
			fmt.Fprintf(&b, "- **中断前最后一个工具**: `%s`（**执行报错**）\n", tr.name)
		}
	} else {
		fmt.Fprintf(&b, "- **中断前最后一个工具**: `%s`（已正常返回）\n", tr.name)
	}
	return sum, b.String()
}

func terminalReasonLabel(reason session.TerminalReason) string {
	if reason == "" {
		return "context_canceled"
	}
	return string(reason)
}

func terminalReasonHint(reason session.TerminalReason) string {
	if hint := reasonHint[reason]; hint != "" {
		return hint
	}
	if reason == "" {
		return "运行的 context 已取消，但底层没有产生 Terminal 事件"
	}
	return "未知终态；harness 可能新增了 TerminalReason，请补充 reasonHint"
}

func progressSuffix(term *session.Terminal, tr *runTrace) string {
	var parts []string
	if term.Turns > 0 {
		parts = append(parts, fmt.Sprintf("%d 轮", term.Turns))
	}
	if !tr.startedAt.IsZero() {
		parts = append(parts, roundDur(time.Since(tr.startedAt)))
	}
	if len(parts) == 0 {
		return ""
	}
	return "，已运行 " + strings.Join(parts, " / ")
}

func roundDur(d time.Duration) string {
	switch {
	case d < time.Minute:
		return d.Round(100 * time.Millisecond).String()
	case d < time.Hour:
		return d.Round(time.Second).String()
	default:
		return d.Round(time.Minute).String()
	}
}
