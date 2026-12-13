package compaction

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf8"

	"xbai/llm"
)

// CompactionNoticeFormat is the StepUsage text the runner emits for every
// compaction: before/after transcript chars, before/after message counts and
// the working-memory size. Front-ends parse it back with fmt.Sscanf to render
// the change against their context budget, so producer and consumers must
// agree on this exact layout.
const CompactionNoticeFormat = "compacted context: %d -> %d chars, %d -> %d messages, working memory %d chars"

func IsContextOverflowError(err error) bool {
	if err == nil {
		return false
	}
	text := strings.ToLower(err.Error())
	for _, marker := range []string{
		"context length", "context window", "maximum context", "max context", "too many tokens",
		"prompt is too long", "prompt too long", "input is too long", "input too long", "token limit",
		"context_length_exceeded", "context_window_exceeded", "request_too_large",
	} {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

const (
	// compactMemoryMarker prefixes the single working-memory message that
	// carries what compaction removed from the live transcript. The message is
	// rewritten on every compaction instead of appended to, so it can neither
	// grow without bound nor dilute the system rules it used to be glued onto.
	compactMemoryMarker = "[x-bai working memory]"
	// compactMemoryChars caps the working memory at the default context budget.
	// Smaller budgets scale the cap down, see memoryLimit.
	compactMemoryChars = 6000
	// compactSummaryChars bounds the facts one deterministic extraction adds to
	// the memory before merging with the previous memory.
	compactSummaryChars   = 2400
	compactRetainedTool   = 800
	compactRetainedAssist = 1200
	compactCallArgs       = 1000
	// Per-line budgets of the deterministic extractor. The newest dropped round
	// keeps longer lines than older rounds because it is the most likely to be
	// needed verbatim.
	compactFactChars       = 200
	compactRecentFactChars = 400
	compactMinMemoryChars  = 200
)

// CompactMessages returns a defensive, provider-valid transcript bounded by
// maxChars. Pinned messages (the system frame, the original goal and the
// working memory) never leave the transcript; the newest complete rounds are
// kept verbatim and everything older is folded into the working memory. The
// complete original transcript remains in x-bai's session/event stores; this
// function only controls what is sent to a provider.
func CompactMessages(messages []llm.ChatMessage, maxChars int, force bool) ([]llm.ChatMessage, bool) {
	return compactMessagesWith(messages, maxChars, force, nil)
}

// CompactMessagesWithSummarizer is CompactMessages with an optional Summarizer
// maintaining the working memory. A nil, failing or empty summarizer falls back
// to the deterministic extractor, exactly as the runner does between steps, so
// an explicit compaction (for example the interactive /compact command) folds
// history with the same quality and the same pinned-message guarantees as the
// automatic one.
func CompactMessagesWithSummarizer(ctx context.Context, messages []llm.ChatMessage, maxChars int, force bool, summarizer Summarizer) ([]llm.ChatMessage, bool) {
	if ctx != nil && ctx.Err() != nil {
		return cloneChatMessages(messages), false
	}
	var summarize func(previous string, dropped []llm.ChatMessage) string
	if summarizer != nil {
		if ctx == nil {
			ctx = context.Background()
		}
		summarize = func(previous string, dropped []llm.ChatMessage) string {
			if ctx.Err() != nil {
				return ""
			}
			memory, err := summarizer(ctx, previous, dropped)
			if err != nil {
				return ""
			}
			return memory
		}
	}
	return compactMessagesWithContext(ctx, messages, maxChars, force, summarize)
}

func compactMessagesWith(messages []llm.ChatMessage, maxChars int, force bool, summarize func(previous string, dropped []llm.ChatMessage) string) ([]llm.ChatMessage, bool) {
	return compactMessagesWithContext(nil, messages, maxChars, force, summarize)
}

// compactMessagesWithContext is CompactMessages with an optional context and summarizer. The
// summarizer receives the previous working memory ("" on the first compaction)
// and the rounds about to be dropped, and returns the updated memory. When it
// is nil or returns "", the deterministic extractor merges the new facts into
// the previous memory instead. The overflow-retry path always uses the
// deterministic path to avoid an extra provider round-trip while recovering.
func compactMessagesWithContext(ctx context.Context, messages []llm.ChatMessage, maxChars int, force bool, summarize func(previous string, dropped []llm.ChatMessage) string) ([]llm.ChatMessage, bool) {
	if ctx != nil && ctx.Err() != nil {
		return cloneChatMessages(messages), false
	}
	cloned := cloneChatMessages(messages)
	if maxChars <= 0 {
		maxChars = defaultMaxContextChars
	}
	if !force && messageChars(cloned) <= maxChars {
		return cloned, false
	}
	if len(cloned) == 0 {
		return cloned, false
	}

	layout := splitCompactionLayout(cloned)
	memLimit := memoryLimit(maxChars)
	used := messageChars(layout.frame) + memLimit
	if layout.goal != nil {
		used += messageChars([]llm.ChatMessage{*layout.goal})
	}

	// Walk rounds newest first. The newest round is always kept (it is trimmed
	// later if it alone exceeds the budget), protected rounds are always kept,
	// and once the budget is exhausted every older unprotected round is dropped
	// so the retained window stays contiguous.
	//
	// Apply low-watermark hysteresis (60% of maxChars) for automatic compactions
	// on real context budgets (>=24K chars). Compacting all the way to 100% of
	// maxChars leaves zero headroom, causing the very next tool turn to overflow
	// again and rewrite [x-bai working memory] at index 2 on every single turn —
	// invalidating the provider's prompt KV cache on 100% of subsequent turns.
	retainBudget := maxChars
	if !force && maxChars >= 24000 {
		if low := maxChars * 60 / 100; low > used {
			retainBudget = low
		}
	}
	keptReversed := make([][]llm.ChatMessage, 0, len(layout.units))
	droppedReversed := make([][]llm.ChatMessage, 0)
	exhausted := false
	for i := len(layout.units) - 1; i >= 0; i-- {
		if ctx != nil && ctx.Err() != nil {
			return cloned, false
		}
		unit := layout.units[i]
		cost := messageChars(unit)
		switch {
		case layout.protected[i]:
			keptReversed = append(keptReversed, unit)
			used += cost
		case !exhausted && (len(keptReversed) == 0 || used+cost <= retainBudget):
			keptReversed = append(keptReversed, unit)
			used += cost
		default:
			exhausted = true
			droppedReversed = append(droppedReversed, unit)
		}
	}
	kept := reverseUnits(keptReversed)
	dropped := reverseUnits(droppedReversed)

	memory := layout.memory
	if len(dropped) > 0 {
		next := ""
		if summarize != nil {
			if flat := flattenCompactionTurns(dropped); len(flat) > 0 {
				next = strings.TrimSpace(summarize(memory, flat))
			}
		}
		if next == "" {
			next = mergeDeterministicMemory(memory, dropped)
		}
		memory = next
	}
	memory = clampMemory(memory, memLimit)

	result := make([]llm.ChatMessage, 0, len(layout.frame)+2+len(cloned))
	result = append(result, layout.frame...)
	if layout.goal != nil {
		result = append(result, *layout.goal)
	}
	if memory != "" {
		result = append(result, llm.ChatMessage{Role: "system", Content: compactMemoryMarker + "\n" + memory})
	}
	pinnedCount := len(result)
	for _, unit := range kept {
		result = append(result, unit...)
	}
	result = normalizeToolPairs(result)
	result = trimRetainedMessages(result, maxChars, pinnedCount)
	result = hardBoundMessages(result, maxChars, pinnedCount)
	return result, !messagesEqual(cloned, result)
}

// compactionLayout is a transcript split into the parts compaction treats
// differently. frame, goal and memory are pinned: they never leave the
// transcript and are trimmed only when nothing else is left to trim.
type compactionLayout struct {
	frame     []llm.ChatMessage   // leading system messages: the rules
	goal      *llm.ChatMessage    // the first user message: the task itself
	memory    string              // previous working memory without its marker
	units     [][]llm.ChatMessage // remaining rounds, oldest first
	protected map[int]bool        // unit indexes that may never be dropped
}

// splitCompactionLayout groups a transcript into pinned messages and rounds. A
// round is one assistant message together with the tool results it produced;
// each user or non-memory system message forms a round of its own. The unit
// holding the latest real user message is protected because, on resumed
// sessions, it carries the current request rather than the original goal.
func splitCompactionLayout(messages []llm.ChatMessage) compactionLayout {
	layout := compactionLayout{protected: map[int]bool{}}
	rest := messages
	for len(rest) > 0 && rest[0].Role == "system" {
		if isMemoryMessage(rest[0]) {
			layout.memory = joinMemory(layout.memory, memoryBody(rest[0].Content))
		} else {
			layout.frame = append(layout.frame, rest[0])
		}
		rest = rest[1:]
	}
	if len(rest) > 0 && rest[0].Role == "user" && !isStateReminder(rest[0]) {
		goal := rest[0]
		layout.goal = &goal
		rest = rest[1:]
	}
	lastUser := -1
	for _, message := range rest {
		if message.Role == "system" && isMemoryMessage(message) {
			layout.memory = joinMemory(layout.memory, memoryBody(message.Content))
			continue
		}
		if message.Role == "tool" && len(layout.units) > 0 {
			last := len(layout.units) - 1
			layout.units[last] = append(layout.units[last], message)
			continue
		}
		layout.units = append(layout.units, []llm.ChatMessage{message})
		if message.Role == "user" && !isStateReminder(message) {
			lastUser = len(layout.units) - 1
		}
	}
	if lastUser >= 0 {
		layout.protected[lastUser] = true
	}
	return layout
}

func isMemoryMessage(message llm.ChatMessage) bool {
	return message.Role == "system" && strings.HasPrefix(message.Content, compactMemoryMarker)
}

func memoryBody(content string) string {
	return strings.TrimSpace(strings.TrimPrefix(content, compactMemoryMarker))
}

func joinMemory(previous, next string) string {
	previous = strings.TrimSpace(previous)
	next = strings.TrimSpace(next)
	switch {
	case previous == "":
		return next
	case next == "":
		return previous
	default:
		return previous + "\n" + next
	}
}

// memoryChars reports the size of the working-memory message, or 0.
func memoryChars(messages []llm.ChatMessage) int {
	for _, message := range messages {
		if isMemoryMessage(message) {
			return len(message.Content)
		}
	}
	return 0
}

func memoryLimit(maxChars int) int {
	limit := maxChars / 4
	if limit > compactMemoryChars {
		limit = compactMemoryChars
	}
	if limit < compactMinMemoryChars {
		limit = compactMinMemoryChars
	}
	return limit
}

func reverseUnits(units [][]llm.ChatMessage) [][]llm.ChatMessage {
	out := make([][]llm.ChatMessage, len(units))
	for i, unit := range units {
		out[len(units)-1-i] = unit
	}
	return out
}

func flattenCompactionTurns(turns [][]llm.ChatMessage) []llm.ChatMessage {
	var out []llm.ChatMessage
	for _, turn := range turns {
		for _, message := range turn {
			if isStateReminder(message) || isMemoryMessage(message) {
				continue
			}
			out = append(out, message)
		}
	}
	return out
}

// mergeDeterministicMemory is the summarizer-free fallback: it extracts terse
// facts from the dropped rounds and merges them into the previous memory,
// de-duplicating lines. The extractor favours the newest rounds, so when the
// fact budget runs out it is the oldest activity that is left out.
func mergeDeterministicMemory(previous string, dropped [][]llm.ChatMessage) string {
	facts := extractCompactionFacts(dropped, compactSummaryChars)
	var lines []string
	seen := map[string]bool{}
	add := func(line string) {
		line = strings.TrimRight(line, " \t\r")
		key := strings.TrimSpace(line)
		if key == "" || seen[key] || isOmissionNote(key) {
			return
		}
		seen[key] = true
		lines = append(lines, line)
	}
	for _, line := range strings.Split(previous, "\n") {
		add(line)
	}
	for _, line := range facts {
		if isOmissionNote(line) {
			lines = append(lines, line)
			continue
		}
		add(line)
	}
	return strings.Join(lines, "\n")
}

const (
	omissionNotePrefix = "- ("
	omissionNoteSuffix = "earlier rounds omitted)"
	trimmedMemoryNote  = "- (older memory trimmed)"
)

func isOmissionNote(line string) bool {
	line = strings.TrimSpace(line)
	return (strings.HasPrefix(line, omissionNotePrefix) && strings.HasSuffix(line, omissionNoteSuffix)) || line == trimmedMemoryNote
}

// extractCompactionFacts turns dropped rounds into memory lines. Rounds are
// visited newest first so the budget is spent on recent activity; the returned
// lines are in chronological order.
func extractCompactionFacts(units [][]llm.ChatMessage, budget int) []string {
	if budget <= 0 {
		budget = compactSummaryChars
	}
	blocks := make([][]string, 0, len(units))
	used := 0
	omitted := 0
	for i := len(units) - 1; i >= 0; i-- {
		limit := compactFactChars
		if i == len(units)-1 {
			limit = compactRecentFactChars
		}
		lines := compactionFactLines(units[i], limit)
		cost := 0
		for _, line := range lines {
			cost += len(line) + 1
		}
		if len(blocks) > 0 && used+cost > budget {
			omitted = i + 1
			break
		}
		blocks = append(blocks, lines)
		used += cost
	}
	var out []string
	if omitted > 0 {
		out = append(out, fmt.Sprintf("%s%d %s", omissionNotePrefix, omitted, omissionNoteSuffix))
	}
	for i := len(blocks) - 1; i >= 0; i-- {
		out = append(out, blocks[i]...)
	}
	return out
}

func compactionFactLines(unit []llm.ChatMessage, limit int) []string {
	var lines []string
	callNames := map[string]string{}
	for _, message := range unit {
		switch message.Role {
		case "user":
			if isStateReminder(message) {
				continue
			}
			lines = appendFactLine(lines, "user", message.Content, limit)
		case "assistant":
			lines = appendFactLine(lines, "assistant", message.Content, limit)
			for _, call := range message.ToolCalls {
				callNames[call.ID] = call.Name
				lines = appendFactLine(lines, "call", call.Name+" "+toolCallFocus(call.Arguments), limit)
			}
		case "tool":
			label := "result"
			if name := callNames[message.ToolCallID]; name != "" {
				label = name + " result"
			}
			if isFailureResult(message.Content) {
				label = "FAILED " + label
			}
			lines = appendFactLine(lines, label, message.Content, limit)
		case "system":
			if isMemoryMessage(message) {
				continue
			}
			lines = appendFactLine(lines, "note", message.Content, limit)
		}
	}
	return lines
}

func appendFactLine(lines []string, label, value string, limit int) []string {
	value = strings.Join(strings.Fields(value), " ")
	if value == "" {
		return lines
	}
	if len(value) > limit {
		value = truncateBytes(value, limit) + "…"
	}
	return append(lines, "- "+label+": "+value)
}

// toolCallFocus extracts the arguments most useful for later recall: paths,
// commands and queries. Unknown argument shapes fall back to a clipped prefix.
func toolCallFocus(arguments string) string {
	var object map[string]any
	if err := json.Unmarshal([]byte(arguments), &object); err != nil || len(object) == 0 {
		return truncateBytes(strings.Join(strings.Fields(arguments), " "), 120)
	}
	var parts []string
	for _, key := range []string{
		"path", "file", "file_path", "filename", "paths", "files", "dir", "directory", "target",
		"command", "cmd", "pattern", "query", "url", "session_id", "goal", "name",
	} {
		value, ok := object[key]
		if !ok {
			continue
		}
		parts = append(parts, key+"="+truncateBytes(stringifyArgument(value), 120))
		if len(parts) == 3 {
			break
		}
	}
	if len(parts) == 0 {
		return truncateBytes(strings.Join(strings.Fields(arguments), " "), 120)
	}
	return strings.Join(parts, " ")
}

func stringifyArgument(value any) string {
	switch typed := value.(type) {
	case string:
		return strings.Join(strings.Fields(typed), " ")
	case []any:
		items := make([]string, 0, len(typed))
		for _, item := range typed {
			items = append(items, stringifyArgument(item))
		}
		return strings.Join(items, ",")
	default:
		encoded, err := json.Marshal(typed)
		if err != nil {
			return fmt.Sprint(typed)
		}
		return string(encoded)
	}
}

func isFailureResult(content string) bool {
	text := strings.ToLower(strings.TrimSpace(content))
	for _, prefix := range []string{"error", "blocked", "denied", "failed", "fatal", "panic"} {
		if strings.HasPrefix(text, prefix) {
			return true
		}
	}
	return strings.Contains(text, "exit status") || strings.Contains(text, "\nfail")
}

// clampMemory bounds the working memory by dropping its oldest lines first;
// the deterministic memory is chronological, so this discards the least recent
// facts while keeping the rest verbatim.
func clampMemory(text string, limit int) string {
	text = strings.TrimSpace(text)
	if limit <= 0 || len(text) <= limit {
		return text
	}
	note := trimmedMemoryNote + "\n"
	lines := strings.Split(text, "\n")
	if lines[0] == trimmedMemoryNote {
		lines = lines[1:]
	}
	for len(lines) > 1 && len(note)+joinedLength(lines) > limit {
		lines = lines[1:]
	}
	joined := strings.Join(lines, "\n")
	if len(note)+len(joined) > limit {
		cut := limit - len(note)
		if cut < 0 {
			cut = 0
		}
		joined = truncateBytes(joined, cut)
	}
	return strings.TrimSpace(note + joined)
}

func joinedLength(lines []string) int {
	total := 0
	for _, line := range lines {
		total += len(line) + 1
	}
	if total > 0 {
		total--
	}
	return total
}

// truncateBytes cuts value to at most max bytes on a rune boundary.
func truncateBytes(value string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(value) <= max {
		return value
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut]
}

func compactToolArgumentsJSON(args string, limit int) string {
	if limit <= 0 || len(args) <= limit {
		return args
	}
	if limit < 32 {
		return "{}"
	}
	previewMax := limit - 32
	if previewMax > 256 {
		previewMax = 256
	}
	stub, err := json.Marshal(map[string]any{
		"_truncated": true,
		"preview":    truncateBytes(args, previewMax),
	})
	if err != nil || len(stub) > limit {
		return "{}"
	}
	return string(stub)
}

// trimRetainedMessages clamps the payload of unpinned messages, oldest first,
// only while the transcript is still over budget. Unlike the previous
// unconditional clamp this never degrades recent tool output that still fits.
func trimRetainedMessages(messages []llm.ChatMessage, maxChars, pinnedCount int) []llm.ChatMessage {
	if messageChars(messages) <= maxChars {
		return messages
	}
	out := cloneChatMessages(messages)
	if pinnedCount < 0 {
		pinnedCount = 0
	}
	for i := pinnedCount; i < len(out) && messageChars(out) > maxChars; i++ {
		message := &out[i]
		switch message.Role {
		case "tool":
			message.Content = clamp(message.Content, compactRetainedTool)
		case "assistant":
			message.Content = clamp(message.Content, compactRetainedAssist)
			for j := range message.ToolCalls {
				message.ToolCalls[j].Arguments = compactToolArgumentsJSON(message.ToolCalls[j].Arguments, compactCallArgs)
			}
		}
	}
	return out
}

// hardBoundMessages is the last line of defence for budgets that cannot even
// hold the retained rounds. It degrades unpinned messages first (payload, then
// whole rounds, then tool metadata) and touches the pinned messages last, in
// the order working memory, goal, system frame.
func hardBoundMessages(messages []llm.ChatMessage, maxChars, pinnedCount int) []llm.ChatMessage {
	if maxChars <= 0 || messageChars(messages) <= maxChars {
		return messages
	}
	out := cloneChatMessages(messages)
	if pinnedCount < 0 {
		pinnedCount = 0
	}
	if pinnedCount > len(out) {
		pinnedCount = len(out)
	}
	// Removing bytes from a field is always prefix-preserving.
	trimField := func(field *string) {
		if field == nil || messageChars(out) <= maxChars {
			return
		}
		excess := messageChars(out) - maxChars
		if excess >= len(*field) {
			*field = ""
		} else if excess > 0 {
			*field = truncateBytes(*field, len(*field)-excess)
		}
	}
	trimMessage := func(i int) {
		trimField(&out[i].Content)
		for j := range out[i].ToolCalls {
			if messageChars(out) <= maxChars {
				break
			}
			excess := messageChars(out) - maxChars
			target := len(out[i].ToolCalls[j].Arguments) - excess
			out[i].ToolCalls[j].Arguments = compactToolArgumentsJSON(out[i].ToolCalls[j].Arguments, target)
		}
	}
	for i := pinnedCount; i < len(out) && messageChars(out) > maxChars; i++ {
		trimMessage(i)
	}

	// Drop the oldest unpinned round while at least one round remains. Rounds
	// start at user/assistant/system messages, so tool results travel with the
	// assistant message that requested them.
	for len(out) > pinnedCount+1 && messageChars(out) > maxChars {
		cut := len(out)
		for candidate := pinnedCount + 1; candidate < len(out); candidate++ {
			if role := out[candidate].Role; role == "user" || role == "assistant" || role == "system" {
				cut = candidate
				break
			}
		}
		out = append(out[:pinnedCount], out[cut:]...)
	}

	// Remove tool-call metadata/results if an unusually tiny budget cannot fit
	// them, then re-normalize tool pairs so no orphaned Role:"tool" or empty
	// assistant turns survive.
	clearedTools := false
	for i := pinnedCount; i < len(out) && messageChars(out) > maxChars; i++ {
		if out[i].Role == "assistant" && len(out[i].ToolCalls) > 0 {
			out[i].ToolCalls = nil
			out[i].Protocol = nil
			clearedTools = true
		}
		if out[i].Role == "tool" && messageChars(out) > maxChars {
			out[i].Content = ""
		}
	}
	if clearedTools {
		out = normalizeToolPairs(out)
		filtered := out[:0]
		for _, m := range out {
			if m.Role == "assistant" && strings.TrimSpace(m.Content) == "" && len(m.ToolCalls) == 0 {
				continue
			}
			filtered = append(filtered, m)
		}
		out = filtered
		if pinnedCount > len(out) {
			pinnedCount = len(out)
		}
	}

	// Pinned messages go last: the working memory first, then the goal, and the
	// system frame only when nothing else is left.
	for i := pinnedCount - 1; i >= 0 && messageChars(out) > maxChars; i-- {
		if isMemoryMessage(out[i]) {
			trimMessage(i)
		}
	}
	for i := pinnedCount - 1; i >= 0 && messageChars(out) > maxChars; i-- {
		trimMessage(i)
	}
	return out
}

func normalizeToolPairs(messages []llm.ChatMessage) []llm.ChatMessage {
	out := make([]llm.ChatMessage, 0, len(messages))
	known := map[string]bool{}
	resolved := map[string]bool{}
	for _, message := range messages {
		switch message.Role {
		case "assistant":
			out = append(out, message)
			for _, call := range message.ToolCalls {
				if call.ID != "" {
					known[call.ID] = true
				}
			}
		case "tool":
			if message.ToolCallID == "" || !known[message.ToolCallID] || resolved[message.ToolCallID] {
				continue
			}
			resolved[message.ToolCallID] = true
			out = append(out, message)
		default:
			out = append(out, message)
		}
	}
	// Add bounded synthetic results for calls that would otherwise leave an
	// invalid provider transcript. This only occurs after truncating history.
	for i := 0; i < len(out); i++ {
		if out[i].Role != "assistant" || len(out[i].ToolCalls) == 0 {
			continue
		}
		insert := i + 1
		for _, call := range out[i].ToolCalls {
			if call.ID == "" || resolved[call.ID] {
				continue
			}
			out = append(out, llm.ChatMessage{})
			copy(out[insert+1:], out[insert:])
			out[insert] = llm.ChatMessage{Role: "tool", ToolCallID: call.ID, Content: "error: compacted history omitted the original tool result"}
			resolved[call.ID] = true
			insert++
		}
	}
	return out
}

func messagesEqual(left, right []llm.ChatMessage) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i].Role != right[i].Role || left[i].Content != right[i].Content || left[i].ToolCallID != right[i].ToolCallID || len(left[i].ToolCalls) != len(right[i].ToolCalls) || len(left[i].Images) != len(right[i].Images) {
			return false
		}
		for j := range left[i].ToolCalls {
			if left[i].ToolCalls[j] != right[i].ToolCalls[j] {
				return false
			}
		}
		for j := range left[i].Images {
			if left[i].Images[j].MIME != right[i].Images[j].MIME || !bytes.Equal(left[i].Images[j].Data, right[i].Images[j].Data) {
				return false
			}
		}
	}
	return true
}
