package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"lansu/db"
	"xbai/llm"
)

func TestRenderWorkerTargetBriefingFiltersByAnchorAndHost(t *testing.T) {
	mkFact := func(id int64, summary, conf string, anchors []int64) *db.Node {
		raw, _ := json.Marshal(map[string]any{"summary": summary, "confidence": conf})
		return &db.Node{ID: id, Kind: db.KindFact, State: "active", Payload: raw, Anchors: anchors}
	}
	facts := []*db.Node{
		mkFact(101, "unrelated.example.com 返回 404", "observed", []int64{99}),
		mkFact(102, "api.target.example 的 /v2/export 返回 200 JSON", "observed", nil),
		mkFact(103, "锚定资产登录接口接受 JWT HS256", "inferred", []int64{42}),
		{ID: 100, Kind: db.KindFact, State: db.StateOrigin, Payload: json.RawMessage(`{"summary":"origin"}`), Anchors: []int64{42}},
	}
	refs := []db.Reflection{
		{Category: "waf_block", HitCount: 2, Target: "api.target.example", RootCause: "裸 curl 无 UA 被 403", NextStrategy: "改用浏览器或带真实 UA"},
		{Category: "dead_end", HitCount: 1, Target: "other.example.com", RootCause: "静态站点", NextStrategy: "跳过"},
	}

	got := renderWorkerTargetBriefing(facts, refs, map[int64]bool{42: true}, map[string]bool{"api.target.example": true})
	if !strings.Contains(got, "fact#102") || !strings.Contains(got, "fact#103") {
		t.Fatalf("expected matching host & anchor facts in briefing, got:\n%s", got)
	}
	if strings.Contains(got, "fact#101") || strings.Contains(got, "fact#100") {
		t.Fatalf("unrelated or origin facts must be excluded, got:\n%s", got)
	}
	if !strings.Contains(got, "waf_block") || strings.Contains(got, "other.example.com") {
		t.Fatalf("expected only matching host reflections, got:\n%s", got)
	}
}

func TestSpinGuardReadOnlyStreakNudgeAndReset(t *testing.T) {
	g := newSpinGuard(SpinGuardOptions{ReadOnlyTurnLimit: 3})
	h := g.Hooks()

	// Simulate 3 consecutive turns with only list_facts / traffic_search calls.
	var lastOut string
	for turn := 1; turn <= 4; turn++ {
		h.BeforeModel(t.Context(), turn)
		call := llm.ToolCall{ID: "c", Name: "list_facts", Arguments: `{}`}
		if blocked, _ := h.BeforeToolCall(t.Context(), call); blocked {
			t.Fatalf("read-only tool must never be hard-blocked at turn %d", turn)
		}
		lastOut = h.RewriteToolResult(t.Context(), call, `{"facts":[]}`)
	}
	if !strings.Contains(lastOut, "防只读空转提醒") {
		t.Fatalf("expected soft read-only nudge after 3 consecutive read-only turns, got: %q", lastOut)
	}

	// An active probe resets the streak immediately.
	h.BeforeModel(t.Context(), 5)
	probe := llm.ToolCall{ID: "p1", Name: "Bash", Arguments: `{"command":"curl -s https://app.example/api"}`}
	h.BeforeToolCall(t.Context(), probe)
	h.RewriteToolResult(t.Context(), probe, `{"ok":true}`)

	h.BeforeModel(t.Context(), 6)
	read := llm.ToolCall{ID: "c2", Name: "list_facts", Arguments: `{}`}
	outAfterReset := h.RewriteToolResult(t.Context(), read, `{"facts":[]}`)
	if strings.Contains(outAfterReset, "防只读空转提醒") {
		t.Fatalf("expected read-only streak reset after active work, got: %q", outAfterReset)
	}
}
