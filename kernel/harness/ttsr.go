package harness

import (
	"fmt"
	"regexp"
	"strings"
	"sync"

	"xbai/llm"
)

const (
	defaultMaxStreamRollbacks = 4
	defaultRuleMaxTriggers    = 2
	maxTTSRScanWindowBytes    = 64 << 10
	ttsrTailKeepBytes         = 16 << 10
)

// StreamRule defines a Time-Traveling Stream Rule (TTSR) that inspects model
// output in real time while streaming (and tool arguments before execution).
// When matched, the runner aborts the active stream, discards the tainted
// partial response, injects Instruction as a corrective steering message, and
// retries generation cleanly.
type StreamRule struct {
	ID          string   `yaml:"id" json:"id"`
	Description string   `yaml:"description,omitempty" json:"description,omitempty"`
	Pattern     string   `yaml:"pattern" json:"pattern"`
	// Scope controls what the pattern matches: "text" (default), "tool_args", or "all".
	Scope string `yaml:"scope,omitempty" json:"scope,omitempty"`
	// ToolNames optionally restricts "tool_args"/"all" rules to specific tool names (case-insensitive).
	ToolNames []string `yaml:"tool_names,omitempty" json:"tool_names,omitempty"`
	// Instruction is injected into the retry turn when this rule triggers a rollback.
	Instruction string `yaml:"instruction" json:"instruction"`
	// MaxTriggers caps how many times this rule may roll back within one Run (default 2).
	MaxTriggers int `yaml:"max_triggers,omitempty" json:"max_triggers,omitempty"`
}

// StreamRuleMatch describes a concrete TTSR interception event.
type StreamRuleMatch struct {
	Rule     StreamRule
	Scope    string
	ToolName string
	Snippet  string
}

type compiledStreamRule struct {
	rule      StreamRule
	re        *regexp.Regexp
	scope     string
	toolSet   map[string]bool
	maxTrig   int
	triggered int
}

type streamRuleEngine struct {
	mu             sync.Mutex
	rules          []*compiledStreamRule
	totalRollbacks int
	maxRollbacks   int
}

// ValidateStreamRules verifies regex patterns and scopes before starting a run.
func ValidateStreamRules(rules []StreamRule) error {
	_, err := newStreamRuleEngine(rules, defaultMaxStreamRollbacks)
	return err
}

func newStreamRuleEngine(rules []StreamRule, maxRollbacks int) (*streamRuleEngine, error) {
	if maxRollbacks < 0 || len(rules) == 0 {
		return nil, nil
	}
	if maxRollbacks == 0 {
		maxRollbacks = defaultMaxStreamRollbacks
	}
	compiled := make([]*compiledStreamRule, 0, len(rules))
	for i, r := range rules {
		pattern := strings.TrimSpace(r.Pattern)
		if pattern == "" {
			return nil, fmt.Errorf("stream rule %d (%q): empty pattern", i, r.ID)
		}
		instruction := strings.TrimSpace(r.Instruction)
		if instruction == "" {
			return nil, fmt.Errorf("stream rule %d (%q): empty instruction", i, r.ID)
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("stream rule %d (%q): invalid regexp: %w", i, r.ID, err)
		}
		scope := strings.ToLower(strings.TrimSpace(r.Scope))
		if scope == "" {
			scope = "text"
		}
		switch scope {
		case "text", "tool_args", "all":
		default:
			return nil, fmt.Errorf("stream rule %d (%q): unsupported scope %q (want text, tool_args, or all)", i, r.ID, r.Scope)
		}
		id := strings.TrimSpace(r.ID)
		if id == "" {
			id = fmt.Sprintf("ttsr-%d", i+1)
		}
		r.ID = id
		r.Scope = scope
		r.Instruction = instruction
		maxTrig := r.MaxTriggers
		if maxTrig <= 0 {
			maxTrig = defaultRuleMaxTriggers
		}
		var toolSet map[string]bool
		if len(r.ToolNames) > 0 {
			toolSet = make(map[string]bool, len(r.ToolNames))
			for _, name := range r.ToolNames {
				if trimmed := strings.ToLower(strings.TrimSpace(name)); trimmed != "" {
					toolSet[trimmed] = true
				}
			}
		}
		compiled = append(compiled, &compiledStreamRule{
			rule:    r,
			re:      re,
			scope:   scope,
			toolSet: toolSet,
			maxTrig: maxTrig,
		})
	}
	return &streamRuleEngine{
		rules:        compiled,
		maxRollbacks: maxRollbacks,
	}, nil
}

func (e *streamRuleEngine) canRollbackLocked() bool {
	return e != nil && e.totalRollbacks < e.maxRollbacks
}

func (e *streamRuleEngine) newAttempt() *ttsrAttemptMonitor {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.canRollbackLocked() {
		return nil
	}
	return &ttsrAttemptMonitor{
		engine:   e,
		toolArgs: map[string]*strings.Builder{},
	}
}

type ttsrAttemptMonitor struct {
	engine   *streamRuleEngine
	mu       sync.Mutex
	textBuf  strings.Builder
	toolArgs map[string]*strings.Builder
	hit      *StreamRuleMatch
}

func (m *ttsrAttemptMonitor) Hit() *StreamRuleMatch {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hit == nil {
		return nil
	}
	cp := *m.hit
	return &cp
}

func (m *ttsrAttemptMonitor) FeedDelta(delta llm.StreamDelta) *StreamRuleMatch {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hit != nil {
		cp := *m.hit
		return &cp
	}
	if delta.Content != "" {
		appendBoundedWindow(&m.textBuf, delta.Content)
		if hit := m.engine.matchText(m.textBuf.String()); hit != nil {
			m.hit = hit
			cp := *hit
			return &cp
		}
	}
	if delta.ToolArgsDelta != "" || delta.ToolName != "" {
		toolName := strings.TrimSpace(delta.ToolName)
		key := strings.ToLower(toolName)
		buf := m.toolArgs[key]
		if buf == nil {
			buf = &strings.Builder{}
			m.toolArgs[key] = buf
		}
		if delta.ToolArgsDelta != "" {
			appendBoundedWindow(buf, delta.ToolArgsDelta)
		}
		if hit := m.engine.matchToolArgs(toolName, buf.String()); hit != nil {
			m.hit = hit
			cp := *hit
			return &cp
		}
	}
	return nil
}

func (m *ttsrAttemptMonitor) CheckTurn(turn *llm.Turn) *StreamRuleMatch {
	if m == nil || turn == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hit != nil {
		cp := *m.hit
		return &cp
	}
	if turn.Content != "" {
		if hit := m.engine.matchText(turn.Content); hit != nil {
			m.hit = hit
			cp := *hit
			return &cp
		}
	}
	for _, call := range turn.ToolCalls {
		if hit := m.engine.matchToolArgs(call.Name, call.Arguments); hit != nil {
			m.hit = hit
			cp := *hit
			return &cp
		}
	}
	return nil
}

func (e *streamRuleEngine) matchText(text string) *StreamRuleMatch {
	if e == nil || text == "" {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.canRollbackLocked() {
		return nil
	}
	for _, cr := range e.rules {
		if cr.triggered >= cr.maxTrig {
			continue
		}
		if cr.scope != "text" && cr.scope != "all" {
			continue
		}
		if loc := cr.re.FindStringIndex(text); loc != nil {
			cr.triggered++
			e.totalRollbacks++
			return &StreamRuleMatch{
				Rule:    cr.rule,
				Scope:   "text",
				Snippet: clamp(text[loc[0]:loc[1]], 120),
			}
		}
	}
	return nil
}

func (e *streamRuleEngine) matchToolArgs(toolName, args string) *StreamRuleMatch {
	if e == nil || args == "" {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.canRollbackLocked() {
		return nil
	}
	lowerName := strings.ToLower(strings.TrimSpace(toolName))
	for _, cr := range e.rules {
		if cr.triggered >= cr.maxTrig {
			continue
		}
		if cr.scope != "tool_args" && cr.scope != "all" {
			continue
		}
		if len(cr.toolSet) > 0 && !cr.toolSet[lowerName] {
			continue
		}
		if loc := cr.re.FindStringIndex(args); loc != nil {
			cr.triggered++
			e.totalRollbacks++
			return &StreamRuleMatch{
				Rule:     cr.rule,
				Scope:    "tool_args",
				ToolName: toolName,
				Snippet:  clamp(args[loc[0]:loc[1]], 120),
			}
		}
	}
	return nil
}

func (e *streamRuleEngine) rollbacks() int {
	if e == nil {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.totalRollbacks
}

func appendBoundedWindow(buf *strings.Builder, chunk string) {
	buf.WriteString(chunk)
	if buf.Len() > maxTTSRScanWindowBytes {
		s := buf.String()
		keep := ttsrTailKeepBytes
		if len(chunk)+2048 > keep {
			keep = min(len(s), len(chunk)+2048)
		}
		tail := s[len(s)-keep:]
		buf.Reset()
		buf.WriteString(tail)
	}
}

func formatTTSRRetryInstruction(match *StreamRuleMatch) string {
	target := "assistant output"
	if match.Scope == "tool_args" {
		target = fmt.Sprintf("tool %q arguments", match.ToolName)
	}
	return fmt.Sprintf(
		"[TTSR stream rollback: rule=%s] Your previous in-flight %s was aborted and discarded before execution because it matched forbidden pattern %q (matched: %q). Obey this corrective rule and regenerate cleanly from scratch:\n%s",
		match.Rule.ID, target, match.Rule.Pattern, match.Snippet, match.Rule.Instruction,
	)
}
