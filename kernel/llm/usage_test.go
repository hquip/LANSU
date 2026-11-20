package llm

import "testing"

func TestNormalizeUsageAnthropic(t *testing.T) {
	u := NormalizeUsage(map[string]any{
		"input_tokens":                float64(100),
		"output_tokens":               float64(50),
		"cache_read_input_tokens":     float64(400),
		"cache_creation_input_tokens": float64(20),
	})
	if u.Input != 100 || u.Output != 50 || u.CacheRead != 400 || u.CacheWrite != 20 {
		t.Fatalf("unexpected usage: %+v", u)
	}
	if u.TotalInput() != 520 {
		t.Fatalf("TotalInput=%d want 520", u.TotalInput())
	}
	if u.Total != 570 {
		t.Fatalf("Total=%d want 570", u.Total)
	}
	if r := u.CacheHitRatio(); r < 0.76 || r > 0.77 {
		t.Fatalf("CacheHitRatio=%f want ~0.769", r)
	}
}

func TestNormalizeUsageOpenAI(t *testing.T) {
	u := NormalizeUsage(map[string]any{
		"prompt_tokens":         float64(1000),
		"completion_tokens":     float64(200),
		"total_tokens":          float64(1200),
		"prompt_tokens_details": map[string]any{"cached_tokens": float64(800)},
	})
	if u.Input != 200 || u.CacheRead != 800 || u.Output != 200 || u.Total != 1200 {
		t.Fatalf("unexpected usage: %+v", u)
	}
}

func TestNormalizeUsageGemini(t *testing.T) {
	u := NormalizeUsage(map[string]any{
		"promptTokenCount":        float64(500),
		"candidatesTokenCount":    float64(120),
		"totalTokenCount":         float64(620),
		"cachedContentTokenCount": float64(300),
	})
	if u.Input != 200 || u.CacheRead != 300 || u.Output != 120 || u.Total != 620 {
		t.Fatalf("unexpected usage: %+v", u)
	}
}

func TestNormalizeUsageEmpty(t *testing.T) {
	if u := NormalizeUsage(nil); u.Total != 0 {
		t.Fatalf("nil usage should be zero, got %+v", u)
	}
}

func TestTokenUsageAdd(t *testing.T) {
	a := TokenUsage{Input: 10, Output: 5, CacheRead: 2, Total: 17}
	b := TokenUsage{Input: 20, Output: 10, CacheWrite: 3, Total: 33}
	if sum := a.Add(b); sum.Input != 30 || sum.Output != 15 || sum.CacheRead != 2 || sum.CacheWrite != 3 || sum.Total != 50 {
		t.Fatalf("unexpected sum: %+v", sum)
	}
}
