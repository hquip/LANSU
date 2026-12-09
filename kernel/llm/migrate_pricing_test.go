package llm

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"xbai/config"
)

func TestMigrateMessagesCrossModelToolIDsThinkingAndImages(t *testing.T) {
	longID := "call_abc|item:with/slashes.and.very.long.identifier.exceeding.forty.chars.123456"
	originCfg := config.LLMConfig{
		Provider: "anthropic",
		Model:    "claude-sonnet-4-5",
		BaseURL:  "https://api.anthropic.com",
	}
	turn, err := decodeAnthropicTurn([]byte(`{"stop_reason":"tool_use","content":[{"type":"thinking","thinking":"secret chain","signature":"sig_anthropic"},{"type":"text","text":"calling tool"},{"type":"tool_use","id":"` + longID + `","name":"read","input":{"path":"a.go"}}]}`))
	if err != nil {
		t.Fatalf("decode turn: %v", err)
	}
	bindProtocol(turn, originCfg)
	asst := AssistantMessage(turn)
	asst.State = &DocumentState{
		Legacy: true,
		Records: []Part{
			{Type: BlockThinking, Thinking: "secret chain", Signature: "sig_anthropic"},
			{Type: BlockText, Text: "calling tool"},
			{Type: BlockToolUse, ID: longID, Name: "read", Input: json.RawMessage(`{"path":"a.go"}`)},
		},
	}

	history := []ChatMessage{
		{
			Role:    RoleUser,
			Content: "inspect this screenshot",
			Images:  []VisionImage{{MIME: "image/png", Data: []byte{0x89, 'P', 'N', 'G', 1, 2, 3}}},
		},
		asst,
		{
			Role:       RoleTool,
			ToolCallID: longID,
			Content:    "file contents",
			Results:    []ToolResult{{ID: longID, Text: "file contents"}},
		},
	}

	// Migrate to DeepSeek (OpenAI chat_completions: 40-char tool ID limit, text-only, different origin)
	target := config.LLMConfig{
		Provider: "deepseek",
		WireAPI:  "chat_completions",
		Model:    "deepseek-chat",
		BaseURL:  "https://api.deepseek.com/v1",
	}
	migrated := MigrateMessages(history, target, MigrateOptions{PreserveThinkingText: true})

	// 1. Vision image downgraded to text placeholder
	if len(migrated[0].Images) != 0 {
		t.Fatalf("expected images downgraded for deepseek-chat, still got %d", len(migrated[0].Images))
	}
	if !strings.Contains(migrated[0].Content, "[image omitted: image/png, 7 bytes") {
		t.Fatalf("expected image placeholder in user message, got %q", migrated[0].Content)
	}

	// 2. Foreign protocol & signed thinking stripped, optional reasoning preserved
	if migrated[1].Protocol != nil {
		t.Fatalf("expected foreign Protocol stripped")
	}
	if !strings.Contains(migrated[1].Content, "<prior_reasoning>\nsecret chain\n</prior_reasoning>") {
		t.Fatalf("expected preserved reasoning text, got %q", migrated[1].Content)
	}
	for _, p := range migrated[1].State.Records {
		if p.Type == BlockThinking {
			t.Fatalf("expected foreign signed thinking part removed, found %+v", p)
		}
	}

	// 3. Tool call ID rewritten to <=40 safe chars AND pairing preserved across assistant + tool + records
	newID := migrated[1].ToolCalls[0].ID
	if newID == longID {
		t.Fatalf("expected invalid tool call ID to be rewritten")
	}
	if len(newID) > 40 || !validToolCallID(newID, targetWireSpec(target)) {
		t.Fatalf("rewritten ID %q violates OpenAI chat constraints", newID)
	}
	if migrated[2].ToolCallID != newID {
		t.Fatalf("tool_result ToolCallID mismatch: assistant=%q tool=%q", newID, migrated[2].ToolCallID)
	}
	if migrated[2].Results[0].ID != newID {
		t.Fatalf("Results[0].ID mismatch: assistant=%q res=%q", newID, migrated[2].Results[0].ID)
	}
	for _, p := range migrated[1].State.Records {
		if p.Type == BlockToolUse && p.ID != newID {
			t.Fatalf("State record BlockToolUse ID mismatch: %q != %q", p.ID, newID)
		}
	}

	// Verify idempotency: migrating a second time keeps the same valid IDs unchanged.
	migrated2 := MigrateMessages(migrated, target)
	if migrated2[1].ToolCalls[0].ID != newID || migrated2[2].ToolCallID != newID {
		t.Fatalf("migration was not idempotent: %q vs %q", migrated2[1].ToolCalls[0].ID, newID)
	}
}

func TestCalculateUsageCostSplitsCacheReadWriteAndFallback(t *testing.T) {
	u := TokenUsage{
		Input:      1_000_000, // uncached input
		Output:     500_000,
		CacheRead:  2_000_000,
		CacheWrite: 1_000_000,
	}
	p := config.Pricing{
		InputPerMillion:      3.0,
		OutputPerMillion:     15.0,
		CacheReadPerMillion:  0.30,
		CacheWritePerMillion: 3.75,
	}
	b := CalculateUsageCost(u, p)
	// Expected: input=3.0 + output=7.5 + cacheRead=0.60 + cacheWrite=3.75 = 14.85
	if math.Abs(b.InputUSD-3.0) > 1e-9 ||
		math.Abs(b.OutputUSD-7.5) > 1e-9 ||
		math.Abs(b.CacheReadUSD-0.60) > 1e-9 ||
		math.Abs(b.CacheWriteUSD-3.75) > 1e-9 ||
		math.Abs(b.TotalUSD-14.85) > 1e-9 {
		t.Fatalf("unexpected cost breakdown: %+v", b)
	}

	// Legacy pricing without cache rates falls back to InputPerMillion
	legacy := CalculateUsageCost(u, config.Pricing{InputPerMillion: 3.0, OutputPerMillion: 15.0})
	// Expected: (1M+2M+1M)*3 + 0.5M*15 = 12 + 7.5 = 19.5
	if math.Abs(legacy.TotalUSD-19.5) > 1e-9 {
		t.Fatalf("expected legacy fallback 19.5, got %+v", legacy)
	}

	// Free pricing bills 0
	if free := CalculateUsageCost(u, config.Pricing{Free: true}); free.TotalUSD != 0 {
		t.Fatalf("expected free route cost 0, got %+v", free)
	}
}

func TestRoutingProviderLedgerUsesSplitCachePricing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{
			"id":"resp_1",
			"model":"claude-sonnet-4-5",
			"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],
			"usage":{
				"prompt_tokens":1000000,
				"completion_tokens":100000,
				"prompt_tokens_details":{"cached_tokens":900000}
			}
		}`))
	}))
	defer srv.Close()

	cfg := config.LLMConfig{
		Provider:            "openai",
		WireAPI:             "chat_completions",
		BaseURL:             srv.URL,
		Model:               "claude-sonnet-4-5",
		MaxTokens:           1000,
		ContextWindowTokens: 200000,
		Routing: &config.RoutingConfig{
			MaxAttempts: 1,
			MaxCostUSD:  10.0,
			PrimaryPricing: config.Pricing{
				InputPerMillion:     3.0,
				OutputPerMillion:    15.0,
				CacheReadPerMillion: 0.30,
			},
		},
	}
	prov, err := NewRoutingProvider(cfg)
	if err != nil {
		t.Fatalf("NewRoutingProvider: %v", err)
	}
	rp := prov.(*RoutingProvider)
	if _, err := rp.Complete(context.Background(), []ChatMessage{UserText("hi")}, nil); err != nil {
		t.Fatalf("Complete: %v", err)
	}
	// uncached input: 100k * 3/1M = 0.30
	// cache read:     900k * 0.30/1M = 0.27
	// output:         100k * 15/1M = 1.50
	// total: 2.07 (vs old unsplit bug: 1M*3 + 100k*15 = 4.50)
	if math.Abs(rp.Cost.Spent-2.07) > 1e-6 {
		t.Fatalf("expected split cache cost 2.07, got %.6f", rp.Cost.Spent)
	}

	// Negative cache pricing rejected
	bad := cfg
	bad.Routing = &config.RoutingConfig{
		PrimaryPricing: config.Pricing{InputPerMillion: 1, OutputPerMillion: 2, CacheReadPerMillion: -0.1},
	}
	if _, err := NewRoutingProvider(bad); err == nil {
		t.Fatalf("expected error for negative cache_read_per_million")
	}
}
