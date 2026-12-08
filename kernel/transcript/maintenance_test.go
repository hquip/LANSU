package transcript

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestArchivePreservesEveryTranscriptSegment(t *testing.T) {
	root := t.TempDir()
	store := NewStore(root)
	files := map[string]string{
		"session-one.jsonl":                "corrupt active\n",
		"session-one.part-000001.jsonl":    "corrupt rotated\n",
		"session-one.part-000001.jsonl.gz": "\x1f\x8bcompressed twin",
		"session-one.part-000002.jsonl.gz": "\x1f\x8bcompressed only",
		"one.jsonl":                        "legacy transcript\n",
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	unrelated := filepath.Join(root, "session-other.jsonl")
	if err := os.WriteFile(unrelated, []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	dir, err := store.Archive("one")
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range files {
		if _, err := os.Stat(filepath.Join(root, name)); !os.IsNotExist(err) {
			t.Errorf("source %s remains: %v", name, err)
		}
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(got) != want {
			t.Errorf("archived file %s was not preserved: %v", name, err)
		}
	}
	if got, err := os.ReadFile(unrelated); err != nil || string(got) != "unrelated" {
		t.Fatalf("unrelated transcript changed: %v", err)
	}
}

func TestRotationRepairAndLeases(t *testing.T) {
	s := NewStore(t.TempDir())
	s.SegmentBytes = 250
	for i := 0; i < 6; i++ {
		if e := s.Append("one", Record{Kind: "message", Text: "fixture record"}); e != nil {
			t.Fatal(e)
		}
	}
	paths, _ := s.segmentPaths("one")
	if len(paths) < 2 {
		t.Fatal("log did not rotate")
	}
	rows, e := s.Load("one", "")
	if e != nil || len(rows) != 6 {
		t.Fatalf("rotated replay rows=%d err=%v", len(rows), e)
	}
	path := filepath.Join(s.Root, "session-one.jsonl")
	f, e := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	f.WriteString(`{"kind":"message"`)
	f.Close()
	if _, e = s.Load("one", ""); !errors.Is(e, ErrTornTail) {
		t.Fatal("torn tail silently ignored")
	}
	preview, e := s.RepairTail("one", "", false)
	if e != nil || preview.DroppedBytes == 0 || preview.Applied {
		t.Fatalf("repair preview %+v %v", preview, e)
	}
	repaired, e := s.RepairTail("one", "", true)
	if e != nil || !repaired.Applied {
		t.Fatalf("repair %+v %v", repaired, e)
	}
	if _, e = os.Stat(repaired.Backup); e != nil {
		t.Fatal("repair has no backup")
	}
	rows, e = s.Load("one", "")
	if e != nil || len(rows) != 6 {
		t.Fatal("repair lost committed history")
	}
	release, e := s.Acquire("one")
	if e != nil {
		t.Fatal(e)
	}
	other := NewStore(s.Root)
	if _, e = other.Acquire("one"); e == nil {
		t.Fatal("separate store bypassed process lock")
	}
	if _, e = other.RepairTail("one", "", true); e == nil {
		t.Fatal("repair modified an active session")
	}
	release()
}
func TestRetentionProtectsReferencesAndDryRun(t *testing.T) {
	s := NewStore(t.TempDir())
	for _, r := range []struct{ id, parent string }{{"old", ""}, {"parent", ""}, {"child", "parent"}, {"active", ""}} {
		s.Append(r.id, Record{Kind: "start", ParentID: r.parent})
		s.Append(r.id, Record{Kind: "end", ParentID: r.parent})
	}
	release, e := s.Acquire("active")
	if e != nil {
		t.Fatal(e)
	}
	defer release()
	preview, e := s.Prune(RetentionPolicy{TTL: time.Nanosecond}, false)
	if e != nil || len(preview) != 1 || preview[0].SessionID != "old" {
		t.Fatalf("unsafe retention plan %+v %v", preview, e)
	}
	if _, e = s.Load("old", ""); e != nil {
		t.Fatal("dry run deleted log")
	}
	result, e := s.Prune(RetentionPolicy{MaxBytes: 1}, true)
	if e != nil || len(result) != 1 || !result[0].Applied {
		t.Fatal("explicit prune failed")
	}
	if _, e = s.Load("parent", ""); e != nil {
		t.Fatal("referenced parent deleted")
	}
}
