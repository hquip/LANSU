package claudesdk

import (
	"strings"
	"testing"
)

func TestBoundedTailScrubsSecretAndCapsSize(t *testing.T) {
	tail := newBoundedTail(64, "secret-relay-token")
	_, _ = tail.Write([]byte(strings.Repeat("a", 50)))
	_, _ = tail.Write([]byte("err: secret-relay-token failed"))
	got := tail.String()
	if strings.Contains(got, "secret-relay-token") {
		t.Fatalf("relay token leaked in stderr tail: %q", got)
	}
	if !strings.Contains(got, "[relay credential] failed") {
		t.Fatalf("expected scrubbed failure message, got %q", got)
	}
	if len(got) > 64 {
		t.Fatalf("tail exceeded bound: len=%d", len(got))
	}
}
