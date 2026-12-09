package mcphttp

import (
	"strings"
	"testing"
)

func TestParseSSERejectsOversizedMultiLineEvent(t *testing.T) {
	const chunk = 64 * 1024
	var b strings.Builder
	// 129 * 64 KiB > 8 MiB without any blank line delimiter.
	line := "data: " + strings.Repeat("x", chunk) + "\n"
	for i := 0; i < 129; i++ {
		b.WriteString(line)
	}
	_, err := parseSSE(strings.NewReader(b.String()), 1)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected SSE event size limit error, got %v", err)
	}
}
