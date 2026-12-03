//go:build darwin

package wxhostmac

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestEmbedderWorkerCancellation(t *testing.T) {
	dir := t.TempDir()
	pidPath := filepath.Join(dir, "pid")
	t.Setenv("CAPX_TEST_WORKER_PID", pidPath)
	worker := filepath.Join(dir, "worker")
	if err := os.WriteFile(worker, []byte("#!/bin/sh\necho $$ > \"$CAPX_TEST_WORKER_PID\"\nexec /bin/sleep 30\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan EmbedderAttempt, 1)
	go func() { done <- runEmbedderWorker(ctx, worker, Runtime{}, time.Second) }()
	var pid int
	for pid == 0 {
		if err := ctx.Err(); err != nil {
			t.Fatal("worker did not start")
		}
		raw, _ := os.ReadFile(pidPath)
		pid, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
		if pid == 0 {
			time.Sleep(10 * time.Millisecond)
		}
	}
	cancel()
	select {
	case attempt := <-done:
		if attempt.TimedOut || attempt.WorkerError != context.Canceled.Error() {
			t.Fatalf("unexpected cancellation result: %+v", attempt)
		}
		if err := syscall.Kill(pid, 0); err != syscall.ESRCH {
			t.Fatalf("worker was not reaped: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("worker did not exit after cancellation")
	}
}

func TestDirectAppExChildren(t *testing.T) {
	output := `  10  90 /Volumes/微信 WeChat/WeChat.app/Contents/MacOS/WeChatAppEx.app/Contents/MacOS/WeChatAppEx
  11  80 /Applications/WeChat.app/Contents/MacOS/WeChatAppEx
  12  90 /Applications/NotWeChatAppEx
  13  10 /Applications/WeChatAppEx Helper
  invalid line`
	if got := directAppExChildren(output, 90); !reflect.DeepEqual(got, []int{10}) {
		t.Fatalf("unexpected children: %v", got)
	}
	if got := directAppExChildren(output, 99); len(got) != 0 {
		t.Fatalf("expected no children: %v", got)
	}
}

func TestRunEmbedderWorkerMissingExecutable(t *testing.T) {
	attempt := runEmbedderWorker(context.Background(), filepath.Join(t.TempDir(), "missing"), Runtime{}, time.Second)
	if attempt.WorkerError == "" || attempt.Connected || attempt.TimedOut {
		t.Fatalf("unexpected observation: %+v", attempt)
	}
}
