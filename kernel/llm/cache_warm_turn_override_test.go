package llm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"xbai/config"
)

func TestCacheWarmingDecisionCostBenefitAndBounds(t *testing.T) {
	anthropicPricing := config.Pricing{
		InputPerMillion:      3.0,
		OutputPerMillion:     15.0,
		CacheReadPerMillion:  0.30,
		CacheWritePerMillion: 3.75,
	}

	// Inside pre-expiry window (4m30s of 5m TTL) with 50k prefix -> net positive savings -> warm!
	yes := EvaluateCacheWarming(CacheWarmingInput{
		PrefixTokens:        50000,
		IdleDuration:        4*time.Minute + 30*time.Second,
		CacheTTL:            5 * time.Minute,
		WarmBeforeExpiry:    45 * time.Second,
		ExpectedFutureTurns: 3,
		Pricing:             anthropicPricing,
	})
	if !yes.ShouldWarm || yes.NetSavingsUSD <= 0 {
		t.Fatalf("expected profitable cache warm, got %+v", yes)
	}

	// Too early (2m idle) -> do not warm yet, report NextCheckIn
	early := EvaluateCacheWarming(CacheWarmingInput{
		PrefixTokens:        50000,
		IdleDuration:        2 * time.Minute,
		CacheTTL:            5 * time.Minute,
		WarmBeforeExpiry:    45 * time.Second,
		ExpectedFutureTurns: 3,
		Pricing:             anthropicPricing,
	})
	if early.ShouldWarm || early.NextCheckIn <= 0 {
		t.Fatalf("expected wait until pre-expiry window, got %+v", early)
	}

	// Already expired (6m idle) -> do not warm
	expired := EvaluateCacheWarming(CacheWarmingInput{
		PrefixTokens:        50000,
		IdleDuration:        6 * time.Minute,
		CacheTTL:            5 * time.Minute,
		ExpectedFutureTurns: 3,
		Pricing:             anthropicPricing,
	})
	if expired.ShouldWarm {
		t.Fatalf("expected no warm after expiry, got %+v", expired)
	}

	// Unsplit pricing (cache read == input) -> warming cannot save money
	unsplit := EvaluateCacheWarming(CacheWarmingInput{
		PrefixTokens:        50000,
		IdleDuration:        4*time.Minute + 30*time.Second,
		CacheTTL:            5 * time.Minute,
		ExpectedFutureTurns: 3,
		Pricing:             config.Pricing{InputPerMillion: 3.0, OutputPerMillion: 15.0},
	})
	if unsplit.ShouldWarm {
		t.Fatalf("expected no warm when cache_read is not discounted, got %+v", unsplit)
	}

	// Warmer callback fires once and respects MaxWarms=1
	warmed := 0
	warmer := NewCacheWarmer(CacheWarmerConfig{
		Pricing:  anthropicPricing,
		CacheTTL: 5 * time.Minute,
		MaxWarms: 1,
		Warm: func(context.Context) error {
			warmed++
			return nil
		},
	})
	warmer.RecordModelTurn(50000)
	dec, err := warmer.CheckNow(context.Background(), time.Now().Add(4*time.Minute+30*time.Second), 2)
	if err != nil || !dec.ShouldWarm || warmed != 1 {
		t.Fatalf("expected single warm call, dec=%+v warmed=%d err=%v", dec, warmed, err)
	}
	dec2, _ := warmer.CheckNow(context.Background(), time.Now().Add(4*time.Minute+30*time.Second), 2)
	if dec2.ShouldWarm || warmed != 1 {
		t.Fatalf("expected MaxWarms=1 cap enforced, dec2=%+v warmed=%d", dec2, warmed)
	}
}

func TestTurnOverrideSwitchesModelAndDowngradesImagesWithoutMutatingProvider(t *testing.T) {
	var seenBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		_ = json.NewDecoder(r.Body).Decode(&seenBody)
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"model":"deepseek-chat"}`))
	}))
	defer srv.Close()

	baseCfg := config.LLMConfig{
		Provider: "openai",
		WireAPI:  "chat_completions",
		BaseURL:  srv.URL,
		Model:    "gpt-4o",
	}
	p := NewOpenAICompatibleProvider(baseCfg)

	ctx := WithTurnOverride(context.Background(), TurnOverride{
		Model: "deepseek-chat",
	})
	msgs := []ChatMessage{{
		Role:    RoleUser,
		Content: "check image",
		Images:  []VisionImage{{MIME: "image/png", Data: []byte{1, 2, 3, 4}}},
	}}
	if _, err := p.Complete(ctx, msgs, nil); err != nil {
		t.Fatalf("Complete with TurnOverride err: %v", err)
	}
	if p.Config.Model != "gpt-4o" {
		t.Fatalf("provider config was mutated: %q", p.Config.Model)
	}
	if seenBody["model"] != "deepseek-chat" {
		t.Fatalf("expected wire model deepseek-chat, got %v", seenBody["model"])
	}
	rawBody, _ := json.Marshal(seenBody)
	if !strings.Contains(string(rawBody), "[image omitted:") {
		t.Fatalf("expected vision image downgraded for deepseek-chat, body=%s", string(rawBody))
	}
}
