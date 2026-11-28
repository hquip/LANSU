package agent

import (
	"encoding/json"
	"strings"

	"xbai/llm"
	actool "xbai/tool"
)

// deferredSystem builds an agent's system-prompt segments and cache boundary from
// its DeferredInfo. When globally-available MCP tools are present, their names + a
// "prefer core tools" instruction render into a <available-deferred-tools> block
// placed as the LAST static system-prompt segment, with DynamicBoundary set so
// the whole static prefix is cached.
func deferredSystem(sysText string, def DeferredInfo) (system []string, boundary int) {
	return deferredSystemPinned(sysText, def)
}

// deferredSystemPinned separates an immutable, cross-intent/cross-round static
// system prefix from per-task or per-intent dynamic tail segments (runDir,
// task_constraints, workflow state, intent payload, anchored assets).
//
// Layout:
//   - Segment 0: staticPrefix + static DeferredInfo guidance blocks
//   - Segment 1 (optional): static <available-deferred-tools> catalog
//   - DynamicBoundary = len(staticSegments)  <-- KV prefix cache breakpoint
//   - Segment N..: non-empty dynamicTail segments (preserved in SystemPrompt so
//     compaction never drops the worker's mandate, yet excluded from the cached
//     static prefix so consecutive intents/rounds hit ~80%+ KV prefix cache).
func deferredSystemPinned(staticPrefix string, def DeferredInfo, dynamicTail ...string) (system []string, boundary int) {
	staticPrefix += def.FindingGuidance + def.CaseGuidance + def.IntelligenceGuidance + def.ReconGuidance + def.ResearchGuidance + def.MemoryGuidance + def.IdentityGuidance + def.DelegationGuidance
	system = []string{staticPrefix}
	if block := actool.RenderDeferredToolsBlock(def.GlobalNames); block != "" {
		system = append(system, block)
	}
	staticLen := len(system)

	hasDynamic := false
	for _, seg := range dynamicTail {
		if strings.TrimSpace(seg) != "" {
			system = append(system, seg)
			hasDynamic = true
		}
	}
	// Pin the cache boundary strictly at the end of the static prefix whenever
	// there is either a deferred-tools block or a dynamic tail; when there is
	// only a single static segment, boundary=0 lets the provider cache it directly.
	if hasDynamic || staticLen > 1 {
		boundary = staticLen
	}
	return system, boundary
}

// seedUnlockFromHistory replays prior Skill() invocations in the conversation so
// their skill-gated MCPs are re-unlocked on a resumed session (design doc C2). The
// main agent builds a fresh session each turn; its in-memory unlock set would
// otherwise reset, leaving the model able to see a skill-revealed tool name yet
// unable to call it. No-op when unlockSkill is nil (no deferred tools).
func seedUnlockFromHistory(msgs []llm.ChatMessage, unlockSkill func(string)) {
	if unlockSkill == nil {
		return
	}
	for _, m := range msgs {
		for _, b := range m.ToolUses() {
			if b.Name != "Skill" {
				continue
			}
			var in struct {
				Name string `json:"name"`
			}
			if json.Unmarshal(b.Input, &in) == nil && in.Name != "" {
				unlockSkill(in.Name)
			}
		}
	}
}
