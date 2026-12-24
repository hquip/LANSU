package tool

import (
	"context"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNormalizeBashTimeoutAndIsolatedDescription(t *testing.T) {
	cases := []struct {
		raw  int
		want time.Duration
	}{
		{0, 120 * time.Second},
		{-5, 120 * time.Second},
		{1, 1 * time.Second},
		{20, 20 * time.Second},
		{30, 30 * time.Second},
		{600, 600 * time.Second},
		{601, 1 * time.Second}, // sub-second ms clamped to 1s floor
		{5000, 5 * time.Second},
		{120000, 120 * time.Second},
		{900000, 600 * time.Second},
	}
	for _, tc := range cases {
		if got := normalizeBashTimeout(tc.raw, 120000); got != tc.want {
			t.Errorf("normalizeBashTimeout(%d) = %s, want %s", tc.raw, got, tc.want)
		}
	}

	isoDesc := BashDescription(true)
	for _, want := range []string{"run_in_background=true", "TaskOutput", "shell_open", "live progress", "milliseconds"} {
		if !strings.Contains(isoDesc, want) {
			t.Fatalf("expected isolated Bash description to document %q, got %q", want, isoDesc)
		}
	}
}

func TestProcessManagerStartWithEmitStreamsProgress(t *testing.T) {
	pm := NewProcessManager("stream-test")
	defer pm.Close()

	var mu sync.Mutex
	var events []string
	emit := func(info ProgressInfo) {
		mu.Lock()
		events = append(events, info.Message)
		mu.Unlock()
	}

	cmd := "echo chunk-one; sleep 0.45; echo chunk-two"
	if runtime.GOOS == "windows" {
		cmd = "Write-Output 'chunk-one'; Start-Sleep -Milliseconds 450; Write-Output 'chunk-two'"
	}
	id, err := pm.StartWithEmit(context.Background(), cmd, t.TempDir(), nil, false, emit)
	if err != nil {
		t.Fatalf("StartWithEmit failed: %v", err)
	}
	res, err := pm.Wait(context.Background(), id, 15*time.Second)
	if err != nil {
		t.Fatalf("Wait failed: %v", err)
	}
	if done, _ := res["done"].(bool); !done {
		t.Fatalf("expected job done, got %+v", res)
	}

	mu.Lock()
	joined := strings.Join(events, "\n")
	count := len(events)
	mu.Unlock()
	if count == 0 || !strings.Contains(joined, "chunk-one") || !strings.Contains(joined, "chunk-two") {
		t.Fatalf("expected streamed progress containing both chunks, count=%d events=%q", count, events)
	}
}
