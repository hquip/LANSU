package cliapp

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	policy "xbai/permission"
)

// 终端默认只回答"这一步在做什么"：工具名加上最能代表这次调用的那一两个参数，
// 结果压成一行摘要。完整的参数 JSON 与结果原文留给详细模式（Ctrl+O 或 /verbose），
// 因为默认把它们全部打出来会把真正重要的模型输出挤出屏幕。
const (
	compactArgValueWidth   = 40
	compactArgsWidth       = 80
	compactResultWidth     = 100
	compactArgParts        = 2
	compactNameSamples     = 3
	verboseToolArgsChars   = 300
	verboseToolResultChars = 1000
	reviewToolArgsChars    = 240
	reviewToolResultChars  = 700
)

// compactArgKeys 按"最能说明这次调用做了什么"的顺序排列。
// session / token 一类键会被 policy.RedactArgs 抹成 [REDACTED]，所以不收录。
var compactArgKeys = []string{
	"path", "file_path", "file", "paths", "files", "dir", "directory", "root",
	"command", "cmd", "argv", "script",
	"pattern", "query", "search", "regex", "glob",
	"url", "endpoint", "target", "host",
	"skill", "tool", "agent", "provider", "model",
	"branch", "ref", "commit", "tag", "remote",
	"name", "title", "message", "task", "goal", "prompt", "text", "content",
}

// jsonResultMessageKeys 是结构化结果里最值得单独显示的字段，按优先级排列。
var jsonResultMessageKeys = []string{"error", "message", "summary", "status", "result", "output"}

// stepDetail 报告是否展开工具调用的原始参数与完整结果。
func stepDetail(f *flags) bool { return f != nil && f.verbose }

// formatToolCallLine 渲染一次工具调用。压缩模式下 effects 标签也省掉：
// 真正需要知道副作用范围时会走审批提示，而不是靠这一行。
func formatToolCallLine(tool, args string, effects policy.Effects, verbose bool) string {
	tool = sanitizeInteractiveTerminalText(tool)
	if tool == "" {
		tool = "(未命名工具)"
	}
	redacted := policy.RedactArgs(args)
	if verbose {
		return fmt.Sprintf("→ %s %s [%s]", tool, compact(redacted, verboseToolArgsChars), effects.String())
	}
	if summary := summarizeToolArgs(tool, redacted); summary != "" {
		return fmt.Sprintf("→ %s(%s)", tool, summary)
	}
	return "→ " + tool
}

// formatToolResultLine 渲染一次工具结果。压缩模式下结果紧跟调用行，
// 用缩进的 ⎿ 表示归属，因此不再重复工具名。
func formatToolResultLine(tool, text string, verbose bool) string {
	text = redactStepDisplayText(text)
	if verbose {
		return fmt.Sprintf("← %s: %s", sanitizeInteractiveTerminalText(tool), compact(text, verboseToolResultChars))
	}
	return "  ⎿ " + summarizeToolResult(text)
}

func redactStepDisplayText(value string) string {
	trimmed := strings.TrimSpace(value)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		if redacted := policy.RedactArgs(value); redacted != "" {
			return redacted
		}
	}
	return policy.RedactText(value)
}

// summarizeToolArgs 从（已脱敏的）参数 JSON 里挑出最有信息量的部分。
// 返回空字符串表示没什么值得显示，调用方只打印工具名。
func summarizeToolArgs(tool, args string) string {
	args = strings.TrimSpace(args)
	if args == "" || args == "{}" || args == "null" {
		return ""
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(args), &payload); err != nil || len(payload) == 0 {
		// 参数不是 JSON 对象（少见）：原样压成一行，仍然比整段展开短。
		return truncateInteractiveDisplay(sanitizeInteractiveTerminalText(args), compactArgsWidth)
	}
	if summary := summarizeTodoArgs(tool, payload); summary != "" {
		return summary
	}

	parts := make([]string, 0, compactArgParts)
	for _, key := range compactArgKeys {
		value, ok := payload[key]
		if !ok {
			continue
		}
		text := compactArgValue(value)
		if text == "" {
			continue
		}
		parts = append(parts, text)
		if len(parts) == compactArgParts {
			break
		}
	}
	if len(parts) == 0 {
		// 没有可展示的主参数时退化成"有几个参数"，避免打出一大段 JSON。
		parts = append(parts, strconv.Itoa(len(payload))+" 个参数")
	}
	return truncateInteractiveDisplay(strings.Join(parts, " · "), compactArgsWidth)
}

// summarizeTodoArgs 把任务清单压成"总数 + 进行中的那一条"，
// 这是 todo_write 唯一值得占一行的信息。非 todo 结构返回空串走通用逻辑。
func summarizeTodoArgs(tool string, payload map[string]any) string {
	if !strings.Contains(strings.ToLower(tool), "todo") {
		return ""
	}
	items, ok := payload["items"].([]any)
	if !ok || len(items) == 0 {
		return ""
	}
	active, done := "", 0
	for _, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			return ""
		}
		status, _ := entry["status"].(string)
		content, _ := entry["content"].(string)
		switch status {
		case "in_progress":
			if active == "" {
				active = content
			}
		case "completed":
			done++
		}
	}
	summary := strconv.Itoa(len(items)) + " 项"
	if done > 0 {
		summary += fmt.Sprintf(" · 完成 %d", done)
	}
	if active = sanitizeInteractiveTerminalText(active); active != "" {
		summary += " · 进行中 " + truncateInteractiveDisplay(active, compactArgValueWidth)
	}
	return summary
}

// compactArgValue 把单个参数值压成一小段可读文本；结构过深的值返回空串，
// 由调用方换下一个候选键，而不是打印 map[...] 这种没有信息量的内容。
func compactArgValue(value any) string {
	switch typed := value.(type) {
	case string:
		text := sanitizeInteractiveTerminalText(typed)
		if text == "" {
			return ""
		}
		return truncateInteractiveDisplay(text, compactArgValueWidth)
	case bool:
		return strconv.FormatBool(typed)
	case float64:
		return strconv.FormatFloat(typed, 'f', -1, 64)
	case json.Number:
		return typed.String()
	case []any:
		if len(typed) == 0 {
			return ""
		}
		if joined := joinStringItems(typed, compactArgValueWidth); joined != "" {
			return joined
		}
		return strconv.Itoa(len(typed)) + " 项"
	default:
		return ""
	}
}

// joinStringItems 把纯字符串数组拼回一行（argv 这类参数读起来才像命令）。
// 元素含非字符串，或拼起来放不下时返回空串，交给调用方改用计数。
func joinStringItems(items []any, width int) string {
	parts := make([]string, 0, len(items))
	for _, item := range items {
		text, ok := item.(string)
		if !ok {
			return ""
		}
		parts = append(parts, text)
	}
	joined := sanitizeInteractiveTerminalText(strings.Join(parts, " "))
	if joined == "" || interactiveDisplayWidth(joined) > width {
		return ""
	}
	return joined
}

// summarizeToolResult 把一次工具输出压成一行。
func summarizeToolResult(text string) string {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return "(无输出)"
	}
	if summary, ok := summarizeJSONResult(trimmed); ok {
		return summary
	}
	lines := strings.Split(trimmed, "\n")
	first := truncateInteractiveDisplay(sanitizeInteractiveTerminalText(lines[0]), compactResultWidth)
	if len(lines) == 1 {
		return first
	}
	if first == "" {
		return fmt.Sprintf("共 %d 行", len(lines))
	}
	return fmt.Sprintf("%s … 共 %d 行", first, len(lines))
}

// summarizeJSONResult 处理结构化结果：JSON 数组按条数（外加前几个名字）汇报，
// JSON 对象优先显示 error/message 一类字段。返回 ok=false 表示不是 JSON。
func summarizeJSONResult(trimmed string) (string, bool) {
	switch trimmed[0] {
	case '[':
		var items []json.RawMessage
		if json.Unmarshal([]byte(trimmed), &items) != nil {
			return "", false
		}
		summary := strconv.Itoa(len(items)) + " 项"
		if names := jsonItemNames(items, compactNameSamples); names != "" {
			summary += ": " + names
		}
		return truncateInteractiveDisplay(summary, compactResultWidth), true
	case '{':
		var payload map[string]any
		if json.Unmarshal([]byte(trimmed), &payload) != nil {
			return "", false
		}
		if len(payload) == 0 {
			return "(空对象)", true
		}
		for _, key := range jsonResultMessageKeys {
			text, ok := payload[key].(string)
			if !ok {
				continue
			}
			if text = sanitizeInteractiveTerminalText(text); text == "" {
				continue
			}
			return truncateInteractiveDisplay(key+": "+text, compactResultWidth), true
		}
		return strconv.Itoa(len(payload)) + " 个字段", true
	default:
		return "", false
	}
}

// jsonItemNames 取数组元素里的 name 字段，让 list_skills 这类结果一眼能看出内容。
func jsonItemNames(items []json.RawMessage, limit int) string {
	names := make([]string, 0, limit)
	for _, item := range items {
		var entry struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(item, &entry) != nil {
			return ""
		}
		name := sanitizeInteractiveTerminalText(entry.Name)
		if name == "" {
			continue
		}
		names = append(names, name)
		if len(names) == limit {
			break
		}
	}
	if len(names) == 0 {
		return ""
	}
	joined := strings.Join(names, "、")
	if len(items) > len(names) {
		joined += "…"
	}
	return joined
}
