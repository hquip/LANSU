package cliapp

import (
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// Slash-command completion runs for every edited input line. Keep both the
	// work performed and the number of rows rendered by a terminal bounded.
	maxChatCommandInputRunes  = 256
	maxChatCommandSuggestions = 24
)

// chatSlashCommand is the user-facing description of one interactive command.
// Name includes the leading slash so the same value can be used by parsing,
// completion, text help, and JSON help without maintaining parallel lists.
type chatSlashCommand struct {
	Name             string `json:"name"`
	Usage            string `json:"usage"`
	Description      string `json:"description"`
	RequiresArgument bool   `json:"requires_argument"`
}

// chatSlashCommands is the single source of truth for interactive commands.
// Its declaration order is also the stable display order.
var chatSlashCommands = [...]chatSlashCommand{
	{Name: "/help", Usage: "/help", Description: "查看交互命令帮助", RequiresArgument: false},
	{Name: "/status", Usage: "/status", Description: "查看 x-bai 当前运行状态", RequiresArgument: false},
	{Name: "/session", Usage: "/session", Description: "查看当前会话标识与信息", RequiresArgument: false},
	{Name: "/new", Usage: "/new", Description: "创建并切换到新会话", RequiresArgument: false},
	{Name: "/clear", Usage: "/clear", Description: "保留旧会话并切换到空白新会话", RequiresArgument: false},
	{Name: "/compact", Usage: "/compact", Description: "把较早的对话折叠进工作记忆，释放上下文", RequiresArgument: false},
	{Name: "/resume", Usage: "/resume [session-id]", Description: "列出最近会话，或恢复指定的历史会话", RequiresArgument: false},
	{Name: "/model", Usage: "/model <model>", Description: "切换当前会话使用的模型", RequiresArgument: true},
	{Name: "/profile", Usage: "/profile <profile>", Description: "切换工具权限配置档", RequiresArgument: true},
	{Name: "/approval", Usage: "/approval [ask|auto|readonly]", Description: "查看或切换当前会话的工具审批模式（Shift+Tab 循环）", RequiresArgument: false},
	{Name: "/providers", Usage: "/providers", Description: "查看内置模型厂商、协议和认证变量", RequiresArgument: false},
	{Name: "/capabilities", Usage: "/capabilities", Description: "查看已实现能力、当前已知缺口和支持的工具面", RequiresArgument: false},
	{Name: "/tools", Usage: "/tools", Description: "查看当前会话实际暴露给模型的工具及副作用", RequiresArgument: false},
	{Name: "/cost", Usage: "/cost", Description: "查看本会话累计 token 用量与预计成本", RequiresArgument: false},
	{Name: "/subagent", Usage: "/subagent [on|off|depth <n>]", Description: "查看或调整子代理编排开关与最大深度", RequiresArgument: false},
	{Name: "/verbose", Usage: "/verbose [on|off]", Description: "切换过程详略（等价 Ctrl+O）：精简只显摘要，详细展开参数与完整结果，全局生效", RequiresArgument: false},
	{Name: "/loop", Usage: "/loop [--max <n>] [--verify \"<cmd>\"] [--every <时长>] <任务>", Description: "闭环反复运行任务，直到验证命令通过或达到最大轮数", RequiresArgument: true},
	{Name: "/exit", Usage: "/exit", Description: "退出 x-bai（直接输入 exit / quit 也可）", RequiresArgument: false},
	{Name: "/quit", Usage: "/quit", Description: "退出 x-bai（/exit 的别名）", RequiresArgument: false},
}

// chatHelpCommands returns a defensive copy suitable for JSON encoding or UI
// rendering. Callers cannot mutate the command registry.
func chatHelpCommands() []chatSlashCommand {
	commands := make([]chatSlashCommand, len(chatSlashCommands))
	copy(commands, chatSlashCommands[:])
	return commands
}

// parseChatCommand recognizes a complete command name. Prefixes and fuzzy
// matches are deliberately not accepted here; they are only completion aids.
// The returned argument is trimmed at its outer edges but otherwise preserved.
func parseChatCommand(input string) (command chatSlashCommand, argument string, ok bool) {
	input = strings.TrimSpace(input)
	if !validChatCommandInput(input) || input[0] != '/' {
		return chatSlashCommand{}, "", false
	}

	name, argument := splitChatCommandInput(input)
	for _, candidate := range chatSlashCommands {
		if strings.EqualFold(name, candidate.Name) {
			return candidate, argument, true
		}
	}
	return chatSlashCommand{}, "", false
}

// chatCommandSuggestions returns command candidates for slash-prefixed input.
// Prefix matches always precede fuzzy matches. Within each group ordering is
// deterministic: registry order for prefixes and distance then registry order
// for fuzzy candidates. Text after a command token is an argument and therefore
// does not trigger command-name completion.
func chatCommandSuggestions(input string, limit int) []chatSlashCommand {
	input = strings.TrimSpace(input)
	if limit <= 0 || !validChatCommandInput(input) || input[0] != '/' {
		return nil
	}
	if limit > maxChatCommandSuggestions {
		limit = maxChatCommandSuggestions
	}
	if strings.IndexFunc(input, unicode.IsSpace) >= 0 {
		return nil
	}

	query := strings.ToLower(input)
	result := make([]chatSlashCommand, 0, minInt(limit, len(chatSlashCommands)))
	prefix := make(map[int]struct{}, len(chatSlashCommands))
	for i, command := range chatSlashCommands {
		if strings.HasPrefix(strings.ToLower(command.Name), query) {
			result = append(result, command)
			prefix[i] = struct{}{}
			if len(result) == limit {
				return result
			}
		}
	}

	type fuzzyCandidate struct {
		command  chatSlashCommand
		distance int
		index    int
	}
	fuzzy := make([]fuzzyCandidate, 0, len(chatSlashCommands)-len(prefix))
	queryName := strings.TrimPrefix(query, "/")
	if queryName == "" {
		return result
	}
	for i, command := range chatSlashCommands {
		if _, matched := prefix[i]; matched {
			continue
		}
		candidateName := strings.TrimPrefix(strings.ToLower(command.Name), "/")
		distance := chatCommandEditDistance(queryName, candidateName)
		if distance <= chatCommandFuzzyThreshold(utf8.RuneCountInString(candidateName)) {
			fuzzy = append(fuzzy, fuzzyCandidate{command: command, distance: distance, index: i})
		}
	}
	sort.SliceStable(fuzzy, func(i, j int) bool {
		if fuzzy[i].distance != fuzzy[j].distance {
			return fuzzy[i].distance < fuzzy[j].distance
		}
		return fuzzy[i].index < fuzzy[j].index
	})
	for _, candidate := range fuzzy {
		result = append(result, candidate.command)
		if len(result) == limit {
			break
		}
	}
	return result
}

// chatHelpText renders human-readable help from the same metadata encoded by
// JSON mode. The column width is derived rather than hard-coded so new commands
// remain aligned automatically.
func chatHelpText() string {
	commands := chatHelpCommands()
	width := 0
	for _, command := range commands {
		if n := utf8.RuneCountInString(command.Usage); n > width {
			width = n
		}
	}

	var help strings.Builder
	help.WriteString("x-bai 交互命令：\n")
	for _, command := range commands {
		help.WriteString("  ")
		help.WriteString(command.Usage)
		padding := width - utf8.RuneCountInString(command.Usage) + 2
		help.WriteString(strings.Repeat(" ", padding))
		help.WriteString(command.Description)
		help.WriteByte('\n')
	}
	return strings.TrimSuffix(help.String(), "\n")
}

func validChatCommandInput(input string) bool {
	return input != "" && utf8.ValidString(input) && utf8.RuneCountInString(input) <= maxChatCommandInputRunes
}

func splitChatCommandInput(input string) (name, argument string) {
	if offset := strings.IndexFunc(input, unicode.IsSpace); offset >= 0 {
		return input[:offset], strings.TrimSpace(input[offset:])
	}
	return input, ""
}

func chatCommandFuzzyThreshold(candidateRunes int) int {
	threshold := candidateRunes / 3
	if threshold < 1 {
		return 1
	}
	if threshold > 3 {
		return 3
	}
	return threshold
}

func chatCommandEditDistance(left, right string) int {
	a := []rune(left)
	b := []rune(right)
	if len(a) > len(b) {
		a, b = b, a
	}
	previous := make([]int, len(a)+1)
	current := make([]int, len(a)+1)
	for i := range previous {
		previous[i] = i
	}
	for row, rightRune := range b {
		current[0] = row + 1
		for column, leftRune := range a {
			cost := 0
			if leftRune != rightRune {
				cost = 1
			}
			current[column+1] = minInt(
				previous[column+1]+1,
				current[column]+1,
				previous[column]+cost,
			)
		}
		previous, current = current, previous
	}
	return previous[len(a)]
}

func minInt(values ...int) int {
	minimum := values[0]
	for _, value := range values[1:] {
		if value < minimum {
			minimum = value
		}
	}
	return minimum
}
