package cliapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	agentloop "xbai/harness"
	"xbai/llm"
	"xbai/review"
)

// /loop 以"负反馈闭环"的方式反复运行同一任务：每轮把上一轮的验证输出与进度账本作为硬证据
// 喂回模型，直到验证命令通过、模型输出完成标记、连续多轮停滞或达到轮数上限。
const (
	loopDefaultMaxIterations = 5
	loopHardMaxIterations    = 100
	loopVerifyTimeout        = 10 * time.Minute
	loopEvidenceChars        = 3000
	loopFinalChars           = 400
	loopLedgerEntries        = 6
	loopStallRepeats         = 3
	loopMaxEvery             = 24 * time.Hour
	loopDoneMarker           = "LOOP_DONE"
)

const (
	loopOutcomeContinue      = "continue"
	loopOutcomeVerified      = "verified"
	loopOutcomeDone          = "done"
	loopOutcomeStalled       = "stalled"
	loopOutcomeVerifyBlocked = "verify_blocked"
	loopOutcomeRunError      = "run_error"
	loopOutcomeCanceled      = "canceled"
	loopStopMaxIterations    = "max_iterations"
)

// loopOptions 是 /loop 解析后的参数。
type loopOptions struct {
	MaxIterations int
	Verify        string
	Every         time.Duration
	Prompt        string
}

// loopIteration 是进度账本中的一轮记录，会喂回下一轮并持久化到 <data-dir>/loops/<session>.json。
type loopIteration struct {
	Iteration  int           `json:"iteration"`
	StartedAt  time.Time     `json:"started_at"`
	DurationMS int64         `json:"duration_ms"`
	Final      string        `json:"final,omitempty"`
	RunError   string        `json:"run_error,omitempty"`
	Verify     *review.Check `json:"verify,omitempty"`
	Outcome    string        `json:"outcome"`
}

type loopLedger struct {
	SessionID     string          `json:"session_id"`
	Prompt        string          `json:"prompt"`
	Verify        string          `json:"verify,omitempty"`
	MaxIterations int             `json:"max_iterations"`
	Iterations    []loopIteration `json:"iterations"`
	StopReason    string          `json:"stop_reason,omitempty"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

type loopToken struct {
	text  string
	start int
}

// splitLoopArgs 按 shell 风格的引号切分参数，并记录每个词在原文中的字节偏移，
// 这样任务描述可以从原文原样截取，而不是由切分后的词重新拼接。
func splitLoopArgs(input string) []loopToken {
	var tokens []loopToken
	var current strings.Builder
	start := -1
	var quote rune
	flush := func() {
		if start >= 0 {
			tokens = append(tokens, loopToken{text: current.String(), start: start})
			current.Reset()
			start = -1
		}
	}
	for i, r := range input {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				current.WriteRune(r)
			}
		case r == '"' || r == '\'':
			if start < 0 {
				start = i
			}
			quote = r
		case unicode.IsSpace(r):
			flush()
		default:
			if start < 0 {
				start = i
			}
			current.WriteRune(r)
		}
	}
	flush()
	return tokens
}

// parseLoopOptions 解析 "/loop [--max n] [--verify cmd] [--every dur] [--] <prompt>"。
// 选项只允许出现在任务描述之前；"--" 之后的内容全部视为任务描述。
func parseLoopOptions(argument string, defaultMax int) (loopOptions, error) {
	opts := loopOptions{MaxIterations: defaultMax}
	if opts.MaxIterations <= 0 || opts.MaxIterations > loopHardMaxIterations {
		opts.MaxIterations = loopDefaultMaxIterations
	}
	tokens := splitLoopArgs(argument)
	i := 0
	for i < len(tokens) {
		token := tokens[i]
		if !strings.HasPrefix(token.text, "--") {
			break
		}
		if token.text == "--" {
			i++
			break
		}
		name, value := token.text, ""
		hasValue := false
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			name, value, hasValue = name[:eq], name[eq+1:], true
		}
		if !hasValue {
			if i+1 >= len(tokens) {
				return opts, fmt.Errorf("选项 %s 缺少取值", name)
			}
			value = tokens[i+1].text
			i++
		}
		switch name {
		case "--max", "--max-iterations":
			n, err := strconv.Atoi(strings.TrimSpace(value))
			if err != nil || n < 1 || n > loopHardMaxIterations {
				return opts, fmt.Errorf("--max 必须是 1 到 %d 之间的整数", loopHardMaxIterations)
			}
			opts.MaxIterations = n
		case "--verify":
			value = strings.TrimSpace(value)
			if value == "" || strings.ContainsAny(value, "\r\n") {
				return opts, errors.New("--verify 需要一条单行验证命令，例如 --verify \"go test ./...\"")
			}
			opts.Verify = value
		case "--every":
			d, err := time.ParseDuration(strings.TrimSpace(value))
			if err != nil || d < 0 || d > loopMaxEvery {
				return opts, errors.New("--every 必须是 0 到 24h 之间的时长，例如 30s、5m")
			}
			opts.Every = d
		default:
			return opts, fmt.Errorf("未知选项 %s；支持 --max <n>、--verify <cmd>、--every <时长>", name)
		}
		i++
	}
	if i < len(tokens) {
		opts.Prompt = strings.TrimSpace(argument[tokens[i].start:])
	}
	if opts.Prompt == "" {
		return opts, errors.New("缺少任务描述")
	}
	return opts, nil
}

// buildLoopPrompt 把目标、收敛判据、进度账本与上一轮验证输出组装成本轮提示。
// 验证输出是"硬证据"：模型必须针对它推进，而不是凭印象宣布完成。
func buildLoopPrompt(opts loopOptions, ledger *loopLedger, iteration int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "【x-bai 闭环任务 · 第 %d/%d 轮】\n目标：\n%s\n\n", iteration, opts.MaxIterations, opts.Prompt)
	if opts.Verify != "" {
		fmt.Fprintf(&b, "收敛判据：本轮结束后系统会自动执行 `%s`，通过即结束闭环。验证由系统执行，你不要替系统宣布已通过。\n", opts.Verify)
	} else {
		fmt.Fprintf(&b, "收敛判据：没有自动验证命令。只有当你已经亲自验证目标达成时，才在最终回答的末尾单独一行输出 %s；否则说明剩余工作，系统会开始下一轮。\n", loopDoneMarker)
	}
	if ledger != nil && len(ledger.Iterations) > 0 {
		n := len(ledger.Iterations)
		b.WriteString("\n进度账本（系统记录，越靠后越新）：\n")
		start := n - loopLedgerEntries
		if start < 0 {
			start = 0
		}
		for _, it := range ledger.Iterations[start:] {
			fmt.Fprintf(&b, "- 第 %d 轮：%s", it.Iteration, loopOutcomeLabel(it))
			if it.Final != "" {
				fmt.Fprintf(&b, "；回答摘要：%s", compact(it.Final, 200))
			}
			b.WriteString("\n")
		}
		last := ledger.Iterations[n-1]
		if last.Verify != nil && last.Verify.Status != "pass" {
			b.WriteString("\n上一轮验证输出（硬证据，据此推进，不要凭印象）：\n```\n")
			b.WriteString(tailText(loopVerifyEvidence(last.Verify), loopEvidenceChars))
			b.WriteString("\n```\n")
		} else if last.RunError != "" {
			fmt.Fprintf(&b, "\n上一轮运行错误：%s\n", compact(last.RunError, 400))
		}
	}
	b.WriteString("\n要求：延续上一轮的状态，不要重做已完成的工作；先处理验证暴露的具体失败，再继续推进目标；遇到无法解决的阻塞要明确说明原因。")
	return b.String()
}

func loopOutcomeLabel(it loopIteration) string {
	var parts []string
	if it.Verify != nil {
		switch it.Verify.Status {
		case "pass":
			parts = append(parts, "验证通过")
		case "blocked":
			parts = append(parts, "验证命令被拦截")
		default:
			parts = append(parts, fmt.Sprintf("验证失败 exit=%d", it.Verify.ExitCode))
		}
	}
	if it.RunError != "" {
		parts = append(parts, "运行错误: "+compact(it.RunError, 120))
	}
	switch it.Outcome {
	case loopOutcomeDone:
		parts = append(parts, "模型输出 "+loopDoneMarker)
	case loopOutcomeStalled:
		parts = append(parts, "判定停滞")
	case loopOutcomeCanceled:
		parts = append(parts, "已取消")
	case loopOutcomeContinue:
		if len(parts) == 0 {
			parts = append(parts, "未完成，继续")
		}
	}
	if len(parts) == 0 {
		parts = append(parts, it.Outcome)
	}
	return strings.Join(parts, "，")
}

func loopStopReasonLabel(reason string) string {
	switch reason {
	case loopOutcomeVerified:
		return "验证通过，任务收敛"
	case loopOutcomeDone:
		return "模型输出完成标记 " + loopDoneMarker
	case loopOutcomeStalled:
		return fmt.Sprintf("连续 %d 轮结果完全相同，判定停滞", loopStallRepeats)
	case loopOutcomeVerifyBlocked:
		return "验证命令不在安全白名单内（仅允许测试、构建、静态检查类命令）"
	case loopOutcomeRunError:
		return "本轮运行出错，未得到回答"
	case loopOutcomeCanceled:
		return "已取消"
	case loopStopMaxIterations:
		return "达到最大轮数仍未收敛"
	default:
		return reason
	}
}

func loopVerifyEvidence(check *review.Check) string {
	if check == nil {
		return ""
	}
	text := strings.TrimSpace(check.Output)
	if check.Error != "" {
		if text != "" {
			text += "\n"
		}
		text += "error: " + check.Error
	}
	return text
}

// tailText 保留文本末尾至多 max 字节（按 rune 边界），因为测试输出的失败信息通常在最后。
func tailText(text string, max int) string {
	if max <= 0 || len(text) <= max {
		return text
	}
	cut := len(text) - max
	for cut < len(text) && !utf8.RuneStart(text[cut]) {
		cut++
	}
	return "…" + text[cut:]
}

// loopTimingPattern 抹掉测试输出里的耗时（如 "(0.01s)"、"1.23s"），避免把纯耗时抖动误判为进展。
var loopTimingPattern = regexp.MustCompile(`\b\d+(?:\.\d+)?(?:ns|µs|us|ms|s|m|h)\b`)

func loopSignature(it loopIteration) string {
	if it.Verify != nil {
		body := loopTimingPattern.ReplaceAllString(strings.TrimSpace(it.Verify.Output+"\n"+it.Verify.Error), "<t>")
		return fmt.Sprintf("verify|%s|%d|%s", it.Verify.Status, it.Verify.ExitCode, body)
	}
	if strings.TrimSpace(it.Final) == "" {
		return ""
	}
	return "final|" + strings.TrimSpace(it.Final)
}

// loopStalled 在最近 loopStallRepeats 轮的可观测结果完全一致时返回 true：
// 反复得到同样的失败说明闭环没有产生新信息，继续跑只会烧钱。
func loopStalled(iterations []loopIteration) bool {
	if len(iterations) < loopStallRepeats {
		return false
	}
	tail := iterations[len(iterations)-loopStallRepeats:]
	signature := loopSignature(tail[0])
	if signature == "" {
		return false
	}
	for _, it := range tail[1:] {
		if loopSignature(it) != signature {
			return false
		}
	}
	return true
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func loopLedgerPath(st *state, sessionID string) string {
	return filepath.Join(st.dataDir, "loops", sessionID+".json")
}

func (a *App) persistLoopLedger(st *state, f *flags, ledger *loopLedger) {
	path := loopLedgerPath(st, ledger.SessionID)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		if !f.json {
			fmt.Fprintf(a.Err, "· 闭环账本写入失败: %v\n", err)
		}
		return
	}
	data, err := json.MarshalIndent(ledger, "", "  ")
	if err != nil {
		return
	}
	if err := os.WriteFile(path, data, 0o600); err != nil && !f.json {
		fmt.Fprintf(a.Err, "· 闭环账本写入失败: %v\n", err)
	}
}

func usageDelta(after, before llm.TokenUsage) llm.TokenUsage {
	return llm.TokenUsage{
		Input:      after.Input - before.Input,
		Output:     after.Output - before.Output,
		CacheRead:  after.CacheRead - before.CacheRead,
		CacheWrite: after.CacheWrite - before.CacheWrite,
	}
}

// runChatLoop 在当前会话里执行闭环。每一轮都是一次普通的 a.run（会复用同一会话，
// 因此模型能看到之前几轮的完整对话与工作记忆），轮与轮之间由验证命令给出硬证据。
func (a *App) runChatLoop(ctx context.Context, st *state, f *flags, sessionID string, opts loopOptions) error {
	ledger := &loopLedger{SessionID: sessionID, Prompt: opts.Prompt, Verify: opts.Verify, MaxIterations: opts.MaxIterations}
	usageBefore := a.sessionUsage
	startedAt := time.Now()
	if f.json {
		_ = a.encodeJSON(map[string]any{
			"type": "chat_loop_start", "product": ProductName, "session_id": sessionID,
			"max_iterations": opts.MaxIterations, "verify": opts.Verify, "every_ms": opts.Every.Milliseconds(),
			"done_marker": loopDoneMarker,
		})
	} else {
		fmt.Fprintf(a.Out, "⟳ 闭环开始：最多 %d 轮", opts.MaxIterations)
		if opts.Verify != "" {
			fmt.Fprintf(a.Out, " · 验证命令 %s", opts.Verify)
		} else {
			fmt.Fprintf(a.Out, " · 完成标记 %s", loopDoneMarker)
		}
		if opts.Every > 0 {
			fmt.Fprintf(a.Out, " · 间隔 %s", opts.Every)
		}
		fmt.Fprintf(a.Out, " · 会话 %s\n", sessionID)
	}

	stopReason := loopStopMaxIterations
	for i := 1; i <= opts.MaxIterations; i++ {
		if i > 1 && opts.Every > 0 && !sleepWithContext(ctx, opts.Every) {
			stopReason = loopOutcomeCanceled
			break
		}
		if ctx.Err() != nil {
			stopReason = loopOutcomeCanceled
			break
		}
		entry := loopIteration{Iteration: i, StartedAt: time.Now(), Outcome: loopOutcomeContinue}
		if !f.json {
			fmt.Fprintf(a.Out, "\n⟳ 第 %d/%d 轮\n", i, opts.MaxIterations)
		}
		resumeID := ""
		if sessionExists(st, sessionID) {
			resumeID = sessionID
		}
		a.lastFinal = ""
		runErr := a.run(ctx, f, buildLoopPrompt(opts, ledger, i), resumeID)
		final := strings.TrimSpace(a.lastFinal)
		entry.Final = compact(final, loopFinalChars)
		if runErr != nil && !errors.Is(runErr, agentloop.ErrMaxSteps) {
			entry.RunError = runErr.Error()
		}
		switch {
		case ctx.Err() != nil:
			entry.Outcome = loopOutcomeCanceled
		case entry.RunError != "" && final == "":
			entry.Outcome = loopOutcomeRunError
		case opts.Verify != "":
			if ctx.Err() != nil {
				entry.Outcome = loopOutcomeCanceled
			} else {
				checks := review.Verify(ctx, st.root, []string{opts.Verify}, 1, loopVerifyTimeout)
				if len(checks) > 0 {
					check := checks[0]
					entry.Verify = &check
				}
				switch {
				case ctx.Err() != nil:
					entry.Outcome = loopOutcomeCanceled
				case entry.Verify == nil || entry.Verify.Status == "blocked":
					entry.Outcome = loopOutcomeVerifyBlocked
				case entry.Verify.Status == "pass":
					entry.Outcome = loopOutcomeVerified
				}
			}
		case strings.Contains(final, loopDoneMarker):
			entry.Outcome = loopOutcomeDone
		}
		entry.DurationMS = time.Since(entry.StartedAt).Milliseconds()
		ledger.Iterations = append(ledger.Iterations, entry)
		if entry.Outcome == loopOutcomeContinue && loopStalled(ledger.Iterations) {
			entry.Outcome = loopOutcomeStalled
			ledger.Iterations[len(ledger.Iterations)-1].Outcome = loopOutcomeStalled
		}
		ledger.UpdatedAt = time.Now()
		a.persistLoopLedger(st, f, ledger)
		a.reportLoopIteration(f, sessionID, entry)
		if entry.Outcome != loopOutcomeContinue {
			stopReason = entry.Outcome
			break
		}
	}

	ledger.StopReason = stopReason
	ledger.UpdatedAt = time.Now()
	a.persistLoopLedger(st, f, ledger)
	usage := usageDelta(a.sessionUsage, usageBefore)
	if f.json {
		return a.encodeJSON(map[string]any{
			"type": "chat_loop_done", "product": ProductName, "session_id": sessionID,
			"stop_reason": stopReason, "converged": stopReason == loopOutcomeVerified || stopReason == loopOutcomeDone,
			"iterations": len(ledger.Iterations), "elapsed_ms": time.Since(startedAt).Milliseconds(),
			"usage": usage, "ledger_path": loopLedgerPath(st, sessionID),
		})
	}
	fmt.Fprintf(a.Out, "\n⟳ 闭环结束：%s · 共 %d 轮 · 用时 %s · tokens in=%d out=%d cache_read=%d\n",
		loopStopReasonLabel(stopReason), len(ledger.Iterations), time.Since(startedAt).Round(time.Second),
		usage.Input, usage.Output, usage.CacheRead)
	fmt.Fprintf(a.Out, "  账本: %s\n", loopLedgerPath(st, sessionID))
	return nil
}

func (a *App) reportLoopIteration(f *flags, sessionID string, entry loopIteration) {
	if f.json {
		_ = a.encodeJSON(map[string]any{
			"type": "chat_loop_iteration", "product": ProductName, "session_id": sessionID,
			"iteration": entry.Iteration, "outcome": entry.Outcome, "duration_ms": entry.DurationMS,
			"verify": entry.Verify, "run_error": entry.RunError, "final": entry.Final,
		})
		return
	}
	symbol := "→"
	switch entry.Outcome {
	case loopOutcomeVerified, loopOutcomeDone:
		symbol = "✓"
	case loopOutcomeStalled, loopOutcomeVerifyBlocked, loopOutcomeRunError, loopOutcomeCanceled:
		symbol = "■"
	case loopOutcomeContinue:
		symbol = "✗"
	}
	line := fmt.Sprintf("%s 第 %d 轮：%s", symbol, entry.Iteration, loopOutcomeLabel(entry))
	if entry.Verify != nil {
		line += fmt.Sprintf(" (%s, %dms)", entry.Verify.Command, entry.Verify.DurationMS)
	}
	fmt.Fprintln(a.Out, line)
	if entry.Verify != nil && entry.Verify.Status != "pass" {
		if evidence := strings.TrimSpace(tailText(loopVerifyEvidence(entry.Verify), 800)); evidence != "" {
			for _, l := range strings.Split(evidence, "\n") {
				fmt.Fprintf(a.Out, "    %s\n", l)
			}
		}
	}
}
