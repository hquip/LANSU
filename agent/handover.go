package agent

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"xbai/llm"
	"xbai/transcript"
)

// HandoverPolicy controls when a resumed autonomous worker session rotates into
// a fresh context carrying a condensed handover brief (instead of dragging
// bloated or failure-spiraling message history forward).
type HandoverPolicy struct {
	MinMessages          int     // below this message count, never trigger handover
	MaxMessages          int     // hard message count trigger
	MaxChars             int     // estimated text chars trigger
	RecentWindow         int     // trailing messages inspected for tool failure spiral
	MinRecentToolResults int     // minimum tool results inside RecentWindow before ratio applies
	MaxToolErrorRatio    float64 // error ratio threshold triggering handover
}

func DefaultHandoverPolicy() HandoverPolicy {
	return HandoverPolicy{
		MinMessages:          40,
		MaxMessages:          80,
		MaxChars:             120000,
		RecentWindow:         20,
		MinRecentToolResults: 6,
		MaxToolErrorRatio:    0.60,
	}
}

// ShouldHandoverSession evaluates whether a resumed session's history has grown
// too large or degraded into repeated tool failures and should hand over to a
// clean fresh session.
func ShouldHandoverSession(msgs []llm.ChatMessage, cfg HandoverPolicy) (bool, string) {
	if len(msgs) < cfg.MinMessages {
		return false, ""
	}
	if cfg.MaxMessages > 0 && len(msgs) >= cfg.MaxMessages {
		return true, fmt.Sprintf("history_messages=%d>=%d", len(msgs), cfg.MaxMessages)
	}
	totalChars := llm.MessageChars(msgs)
	for _, m := range msgs {
		if m.Role != llm.RoleTool {
			for _, r := range m.Results {
				totalChars += len(r.Text)
			}
		}
	}
	if cfg.MaxChars > 0 && totalChars >= cfg.MaxChars {
		return true, fmt.Sprintf("history_chars=%d>=%d", totalChars, cfg.MaxChars)
	}

	window := cfg.RecentWindow
	if window <= 0 {
		window = 20
	}
	start := len(msgs) - window
	if start < 0 {
		start = 0
	}
	toolResults, toolErrors := 0, 0
	for _, m := range msgs[start:] {
		for _, r := range extractToolResults(m) {
			toolResults++
			if isToolResultError(r) {
				toolErrors++
			}
		}
	}
	if cfg.MinRecentToolResults > 0 && toolResults >= cfg.MinRecentToolResults && cfg.MaxToolErrorRatio > 0 {
		ratio := float64(toolErrors) / float64(toolResults)
		if ratio >= cfg.MaxToolErrorRatio {
			return true, fmt.Sprintf("recent_tool_error_ratio=%.2f(%d/%d)", ratio, toolErrors, toolResults)
		}
	}
	return false, ""
}

// collectToolNames maps tool_use IDs to a label of the tool name plus a short,
// redacted target (URL host+path or command head) taken from the assistant's own
// call arguments, so two failures with the same error text on different targets
// stay distinguishable. Labels are never taken from tool output.
func collectToolNames(msgs []llm.ChatMessage) map[string]string {
	toolNames := map[string]string{}
	for _, m := range msgs {
		for _, b := range m.ToolUses() {
			if b.ID != "" && b.Name != "" {
				label := b.Name
				if t := toolCallTarget(b.Input); t != "" {
					label += " " + t
				}
				toolNames[b.ID] = label
			}
		}
	}
	return toolNames
}

var targetHostRE = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(:\d+)?$`)

// toolCallTarget returns a bounded identity of what a tool call acted on.
// URLs keep only host + escaped path (no userinfo, query or fragment); shell
// commands keep only the program name and the first URL or bare host, never
// other arguments, so flags like `-u user:pass` or headers cannot leak.
func toolCallTarget(input json.RawMessage) string {
	if len(input) == 0 {
		return ""
	}
	var args map[string]any
	if json.Unmarshal(input, &args) != nil {
		return ""
	}
	for _, k := range []string{"url", "target", "endpoint", "path", "file_path", "host", "cmd", "command"} {
		v, ok := args[k].(string)
		if v = strings.TrimSpace(v); !ok || v == "" {
			continue
		}
		var t string
		switch k {
		case "cmd", "command":
			t = commandTarget(v)
		default:
			if u, ok := targetURL(v); ok {
				t = u
			} else if i := strings.LastIndex(v, "@"); k == "host" && i >= 0 {
				t = v[i+1:]
			} else {
				t, _, _ = strings.Cut(v, "?")
			}
		}
		return clipRunes(collapseWS(t), 80)
	}
	return ""
}

func targetURL(v string) (string, bool) {
	u, err := url.Parse(v)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", false
	}
	return u.Host + u.EscapedPath(), true
}

// targetValueFlags are options whose next word is a value (proxy, credentials,
// headers, bodies, output files), never the request destination.
var targetValueFlags = map[string]struct{}{
	"-x": {}, "--proxy": {}, "-U": {}, "--proxy-user": {}, "-u": {}, "--user": {},
	"-H": {}, "--header": {}, "-d": {}, "--data": {}, "--data-raw": {}, "--data-binary": {},
	"--data-urlencode": {}, "-F": {}, "--form": {}, "-o": {}, "--output": {}, "-A": {},
	"--user-agent": {}, "-e": {}, "--referer": {}, "-b": {}, "--cookie": {}, "-c": {},
	"--cookie-jar": {}, "-X": {}, "--request": {}, "-T": {}, "--upload-file": {},
	"-E": {}, "--cert": {}, "--key": {}, "--cacert": {}, "-K": {}, "--config": {},
	"-w": {}, "--write-out": {}, "-m": {}, "--max-time": {}, "--resolve": {}, "--connect-to": {},
	"--preproxy": {}, "--socks5": {}, "--socks5-hostname": {},
}

func commandTarget(cmd string) string {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return ""
	}
	prog := path.Base(fields[0])
	var host string
	skip := false
	for _, f := range fields[1:] {
		if skip {
			skip = false
			continue
		}
		if _, ok := targetValueFlags[f]; ok {
			skip = true
			continue
		}
		f = strings.Trim(f, `'"`)
		if u, ok := targetURL(f); ok {
			return prog + " " + u
		}
		if host == "" && !strings.HasPrefix(f, "-") && targetHostRE.MatchString(f) {
			host = f
		}
	}
	if host != "" {
		return prog + " " + host
	}
	return prog
}

// failedPathsSince distills dead ends from only the messages this run appended
// (from start on), so an earlier branch's failures cannot outrank this run's.
// If the transcript shrank below start (compaction), the whole tail is used.
func failedPathsSince(msgs []llm.ChatMessage, start, max int) []string {
	if start >= 0 && start <= len(msgs) {
		msgs = msgs[start:]
	}
	return ExtractFailedPaths(msgs, max)
}

// extractDeadEnds walks the transcript newest-first and returns up to max
// deduplicated "[tool] error text" lines for the failed tool results — the
// concrete dead ends a resumed or successor worker should not blindly retry.
func extractDeadEnds(msgs []llm.ChatMessage, toolNames map[string]string, max int) []string {
	if max <= 0 {
		return nil
	}
	if toolNames == nil {
		toolNames = collectToolNames(msgs)
	}
	var deadEnds []string
	seen := map[string]struct{}{}
	for i := len(msgs) - 1; i >= 0 && len(deadEnds) < max; i-- {
		for _, r := range extractToolResults(msgs[i]) {
			if !isToolResultError(r) {
				continue
			}
			tName := toolNames[r.ID]
			if tName == "" {
				tName = "tool"
			}
			line := fmt.Sprintf("[%s] %s", tName, clipRunes(collapseWS(r.Text), 180))
			if _, ok := seen[line]; ok {
				continue
			}
			seen[line] = struct{}{}
			deadEnds = append(deadEnds, line)
			if len(deadEnds) >= max {
				break
			}
		}
	}
	return deadEnds
}

// ExtractFailedPaths deterministically distills the failed/dead-end tool results
// of a worker run into a short handoff list. It is persisted onto the intent's
// investigation progress (failed_paths) and injected on demand when the same
// intent is continued after a timeout or a fresh worker takes over the same
// asset — so wasted paths are not repeated. It never adds a tool-schema field
// or touches the cached system prefix.
func ExtractFailedPaths(msgs []llm.ChatMessage, max int) []string {
	return extractDeadEnds(msgs, nil, max)
}

// BuildHandoverBrief deterministically distills recent observations, loaded
// skills, and failed dead ends from a long session so a fresh worker session
// continues cleanly without repeating wasted paths.
func BuildHandoverBrief(msgs []llm.ChatMessage, reason string) string {
	toolNames := collectToolNames(msgs)
	skillSet := map[string]struct{}{}
	var loadedSkills []string
	for _, m := range msgs {
		for _, b := range m.ToolUses() {
			if b.Name == "Skill" {
				snippet := strings.TrimSpace(string(b.Input))
				if snippet != "" {
					if _, seen := skillSet[snippet]; !seen {
						skillSet[snippet] = struct{}{}
						loadedSkills = append(loadedSkills, clipRunes(snippet, 80))
					}
				}
			}
		}
	}

	var recentNotes []string
	for i := len(msgs) - 1; i >= 0 && len(recentNotes) < 4; i-- {
		m := msgs[i]
		if m.Role == "assistant" {
			if txt := strings.TrimSpace(m.Text()); txt != "" {
				recentNotes = append(recentNotes, clipRunes(collapseWS(txt), 320))
			}
		}
	}
	deadEnds := extractDeadEnds(msgs, toolNames, 6)

	// Reverse notes to chronological order.
	for i, j := 0, len(recentNotes)-1; i < j; i, j = i+1, j-1 {
		recentNotes[i], recentNotes[j] = recentNotes[j], recentNotes[i]
	}

	var b strings.Builder
	fmt.Fprintf(&b, "【长会话自动换血交接快照（原因：%s，历史消息数：%d）】\n", reason, len(msgs))
	b.WriteString("旧会话上下文已归档，当前为全新干净会话，请基于工作区现有产物、探索图已有事实与下方摘要接力推进，避免重复已证伪的失败路径。\n")
	if len(loadedSkills) > 0 {
		b.WriteString("\n已解锁技能调用记录：\n")
		for _, sk := range loadedSkills {
			fmt.Fprintf(&b, "- %s\n", sk)
		}
	}
	if len(recentNotes) > 0 {
		b.WriteString("\n上一阶段关键进展/观察：\n")
		for _, n := range recentNotes {
			fmt.Fprintf(&b, "- %s\n", n)
		}
	}
	if len(deadEnds) > 0 {
		b.WriteString("\n已遇阻/失败样本（请换策略，勿原地重试）：\n")
		for _, d := range deadEnds {
			fmt.Fprintf(&b, "- %s\n", d)
		}
	}
	return clipRunes(b.String(), 3000)
}

// archiveTranscriptForHandover preserves the old raw JSONL transcript under a
// timestamped handover filename so the new fresh session can start cleanly on
// the canonical SessionID without losing audit history.
func archiveTranscriptForHandover(tx *transcript.Store, sessionID string) error {
	if tx == nil || strings.TrimSpace(sessionID) == "" {
		return nil
	}
	mainPath := tx.MainPath(sessionID)
	if _, err := os.Stat(mainPath); os.IsNotExist(err) {
		return nil
	}
	archiveName := fmt.Sprintf("handover-%s-%d.jsonl", sessionID, time.Now().UTC().UnixNano())
	return os.Rename(mainPath, filepath.Join(tx.Root, archiveName))
}

func extractToolResults(m llm.ChatMessage) []llm.ToolResult {
	if len(m.Results) > 0 {
		return m.Results
	}
	if m.Role == llm.RoleTool {
		return []llm.ToolResult{{
			ID:    m.ToolCallID,
			Text:  m.Content,
			Error: strings.HasPrefix(strings.ToLower(strings.TrimSpace(m.Content)), "error:"),
		}}
	}
	var out []llm.ToolResult
	for _, p := range llm.Parts(m) {
		if p.Type == llm.BlockToolResult {
			out = append(out, llm.ToolResult{
				ID:    p.ToolUseID,
				Text:  llm.PlainParts(p.Content),
				Error: p.IsError,
			})
		}
	}
	return out
}

func isToolResultError(r llm.ToolResult) bool {
	if r.Error {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(r.Text))
	return strings.HasPrefix(low, "error:") || strings.HasPrefix(low, "exit code ")
}

func collapseWS(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func clipRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "..."
}
