package llm

import "testing"

func TestEstimateTokensASCII(t *testing.T) {
	// 12 ASCII chars -> ceil(12/4) = 3
	if got := EstimateTokens("hello world!"); got != 3 {
		t.Fatalf("want 3, got %d", got)
	}
}

func TestEstimateTokensCJK(t *testing.T) {
	// 4 Han runes -> 4 tokens
	if got := EstimateTokens("你好世界"); got != 4 {
		t.Fatalf("want 4, got %d", got)
	}
}

func TestEstimateTokensMixed(t *testing.T) {
	// "hi 你好": ascii 'h','i',' ' = 3 -> ceil(3/4)=1; wide=2 -> total 3
	if got := EstimateTokens("hi 你好"); got != 3 {
		t.Fatalf("want 3, got %d", got)
	}
}

func TestEstimateTokensEmpty(t *testing.T) {
	if got := EstimateTokens(""); got != 0 {
		t.Fatalf("want 0, got %d", got)
	}
}

func TestEstimateMessagesTokens(t *testing.T) {
	msgs := []ChatMessage{{Role: "user", Content: "hello world!"}} // 3 + 4 = 7
	if got := EstimateMessagesTokens(msgs); got != 7 {
		t.Fatalf("want 7, got %d", got)
	}
}
