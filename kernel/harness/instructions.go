package harness

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"xbai/llm"
	"xbai/tool"
)

const standingMarker = "[xbai loaded skill procedures]"

type standingInstructions struct {
	mu     sync.Mutex
	bodies map[string]string
	loaded map[string]bool
}

func (s *standingInstructions) pin(id, body string, limit int) error {
	if id == "" || body == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bodies == nil {
		s.bodies = map[string]string{}
	}
	total := len(standingMarker) + len(id) + len(body) + 32
	for key, value := range s.bodies {
		if key != id {
			total += len(key) + len(value) + 32
		}
	}
	if total > limit {
		return fmt.Errorf("loaded skill procedures exceed the standing instruction budget (%d bytes)", limit)
	}
	s.bodies[id] = body
	return nil
}
func (s *standingInstructions) render() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.bodies) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(standingMarker + "\nPreviously loaded procedures; task scope and approval policy still apply.\n")
	var ids []string
	for id := range s.bodies {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		b.WriteString("\n## " + id + "\n" + s.bodies[id] + "\n")
	}
	return b.String()
}
func (r *Runner) rememberInstruction(t Tool, args, out string) error {
	if source, ok := tool.UnwrapAs[tool.StandingInstructionTool](t); ok {
		id, body := source.StandingInstruction(args, out)
		if err := r.instructions.pin(id, body, r.maxContextChars()/2); err != nil {
			return err
		}
		if s, ok := tool.UnwrapAs[tool.SkillIdentityTool](t); ok {
			r.instructions.mu.Lock()
			if r.instructions.loaded == nil {
				r.instructions.loaded = map[string]bool{}
			}
			for _, key := range s.SkillIdentities(args) {
				r.instructions.loaded[strings.ToLower(key)] = true
			}
			r.instructions.mu.Unlock()
		}
		return nil
	}
	return nil
}
func (r *Runner) toolUnlocked(name string) bool {
	keys, gated := r.SkillToolGates[name]
	if !gated {
		return true
	}
	r.instructions.mu.Lock()
	defer r.instructions.mu.Unlock()
	for _, key := range keys {
		if r.instructions.loaded[strings.ToLower(key)] {
			return true
		}
	}
	return false
}
func (r *Runner) restoreInstructions(messages []llm.ChatMessage) error {
	calls := map[string]llm.ToolCall{}
	for _, m := range messages {
		for _, c := range m.ToolCalls {
			calls[c.ID] = c
		}
		if m.Role != "tool" {
			continue
		}
		c, ok := calls[m.ToolCallID]
		if !ok || strings.HasPrefix(m.Content, "error:") || strings.HasPrefix(m.Content, "blocked:") {
			continue
		}
		if t, ok := r.Tools.Get(c.Name); ok {
			if err := r.rememberInstruction(t, c.Arguments, m.Content); err != nil {
				return err
			}
		}
	}
	return nil
}
func (r *Runner) withStandingInstructions(messages []llm.ChatMessage) []llm.ChatMessage {
	body := r.instructions.render()
	if body == "" {
		return messages
	}
	out := cloneChatMessages(messages)
	index := 0
	for index < len(out) && out[index].Role == "system" {
		index++
	}
	out = append(out, llm.ChatMessage{})
	copy(out[index+1:], out[index:])
	out[index] = llm.ChatMessage{Role: "user", Content: body}
	return out
}
