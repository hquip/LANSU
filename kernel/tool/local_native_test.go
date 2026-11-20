package tool

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"xbai/scope"
)

func TestNativeManagedProcessesAreOwnedAndDrained(t *testing.T) {
	m := NewProcessManager("owner")
	defer m.Close()
	command := "printf native-process"
	if runtime.GOOS == "windows" {
		command = "Write-Output native-process"
	}
	id, err := m.Start(context.Background(), command, t.TempDir(), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	value, err := m.Wait(context.Background(), id, 10*time.Second)
	if err != nil || !strings.Contains(value["output"].(string), "native-process") {
		t.Fatalf("%v %v", value, err)
	}
	if _, err := NewProcessManager("other").Read(id); err == nil {
		t.Fatal("process leaked between owners")
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(context.Background(), command, t.TempDir(), nil, false); err == nil {
		t.Fatal("closed owner admitted process")
	}
}
func TestNativeTodoAcceptsHistoricalShapeAndReplacesStore(t *testing.T) {
	store := NewTodoStore()
	tool := store.Tool()
	for _, raw := range []string{`{"todos":[{"content":"read","status":"in_progress","activeForm":"reading"}]}`, `{"items":[{"content":"read","status":"completed"}]}`} {
		if _, err := Invoke(context.Background(), tool, raw, scope.Scope{}); err != nil {
			t.Fatal(err)
		}
	}
	if items := store.List(); len(items) != 1 || items[0].Status != "completed" {
		t.Fatal("canonical todo state lost")
	}
}
func TestPrivateOverflowOutputStaysReadable(t *testing.T) {
	root := t.TempDir()
	text := strings.Repeat("evidence-", 300)
	out := CaptureOnce(&ExecutionContext{WorkingDir: root, OutputDir: root, MaxOutputChars: 80}, text)
	if !strings.Contains(out, "full tool output:") {
		t.Fatal("overflow reference missing")
	}
	files, _ := os.ReadDir(root)
	found := false
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join(root, f.Name()))
		if err == nil && string(raw) == text {
			found = true
		}
	}
	if !found {
		t.Fatal("original output lost")
	}
}
