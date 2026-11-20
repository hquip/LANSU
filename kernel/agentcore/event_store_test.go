package agentcore

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestEventStoreRedactsAndPreservesConcurrentAppends(t *testing.T) {
	store := NewEventStore(t.TempDir())
	const workers = 32
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := store.Append(Event{ThreadID: "thread", Type: EventToolResult, Text: "Authorization: Bearer event-secret", Args: map[string]any{"password": "arg-secret"}})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	events, err := store.List("thread", workers+1)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != workers {
		t.Fatalf("concurrent event appends were lost: got=%d want=%d", len(events), workers)
	}
	for _, event := range events {
		if strings.Contains(event.Text, "event-secret") || strings.Contains(event.Args["password"].(string), "arg-secret") {
			t.Fatalf("event store leaked secret: %+v", event)
		}
	}
}

func TestEventStoreRejectsSymlinkLog(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "events")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "target.jsonl")
	if err := os.WriteFile(target, []byte("outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "thread.jsonl")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, err := NewEventStore(root).Append(Event{ThreadID: "thread", Type: EventTaskStarted}); err == nil || !strings.Contains(err.Error(), "non-symlink") {
		t.Fatalf("symlink event log was appended: %v", err)
	}
	if _, err := NewEventStore(root).List("thread", 10); err == nil || !strings.Contains(err.Error(), "non-symlink") {
		t.Fatalf("symlink event log was read: %v", err)
	}
}

func TestEventStoreRejectsLinkedEventsDirectory(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outsideLog := filepath.Join(outside, "thread.jsonl")
	if err := os.WriteFile(outsideLog, []byte(`{"thread_id":"thread","type":"task_started"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	requireXBaiTestDirectoryLink(t, outside, filepath.Join(root, "events"))

	store := NewEventStore(root)
	if _, err := store.Append(Event{ThreadID: "thread", Type: EventTaskStarted}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("linked events directory was accepted for append: %v", err)
	}
	body, err := os.ReadFile(outsideLog)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(body), "\n") != 1 {
		t.Fatalf("append escaped through events directory link: %q", body)
	}
	if events, err := store.List("thread", 10); err == nil || len(events) != 0 || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("linked events directory was accepted for read: events=%v err=%v", events, err)
	}
}

func requireXBaiTestDirectoryLink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err == nil {
		return
	} else if runtime.GOOS != "windows" {
		t.Skipf("directory symlink unavailable: %v", err)
	}
	out, err := exec.Command("cmd.exe", "/d", "/c", "mklink", "/J", link, target).CombinedOutput()
	if err != nil {
		t.Skipf("directory junction unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}
}
