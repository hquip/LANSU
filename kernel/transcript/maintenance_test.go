package transcript

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestArchivePreservesEveryTranscriptSegment(t *testing.T) {
	root := t.TempDir()
	store := NewStore(root)
	rotated := "{\"session_id\":\"one\"}\ncorrupt rotated\n"
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write([]byte(rotated)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"session-one.jsonl":                "corrupt active\n",
		"session-one.part-000001.jsonl":    rotated,
		"session-one.part-000001.jsonl.gz": compressed.String(),
		"session-one.part-000002.jsonl.gz": compressed.String(),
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

func TestArchiveDoesNotMoveCollidingSession(t *testing.T) {
	for _, tc := range []struct {
		id, owner string
		wantErr   bool
	}{
		{id: "demo", owner: "demo.part-000001"},
		{id: "demo.part-000001", owner: "demo", wantErr: true},
		{id: "demo", wantErr: true},
	} {
		t.Run(tc.id+"/"+tc.owner, func(t *testing.T) {
			root := t.TempDir()
			store := NewStore(root)
			active := store.MainPath("demo")
			if err := os.WriteFile(active, []byte("corrupt active\n"), 0600); err != nil {
				t.Fatal(err)
			}
			collision := store.MainPath("demo.part-000001")
			raw := []byte("corrupt log\n")
			if tc.owner != "" {
				raw = []byte("{\"session_id\":\"" + tc.owner + "\"}\n")
			}
			if err := os.WriteFile(collision, raw, 0600); err != nil {
				t.Fatal(err)
			}
			_, err := store.Archive(tc.id)
			if (err != nil) != tc.wantErr {
				t.Fatalf("archive error = %v, want error %v", err, tc.wantErr)
			}
			if got, err := os.ReadFile(collision); err != nil || !bytes.Equal(raw, got) {
				t.Fatalf("ambiguous segment changed: %v", err)
			}
			if _, err := os.Stat(active); os.IsNotExist(err) == tc.wantErr {
				t.Fatalf("unexpected active transcript state: %v", err)
			}
		})
	}
}

func TestLoadSegmentsAfterCompressionReplacesListedFile(t *testing.T) {
	store := NewStore(t.TempDir())
	raw := filepath.Join(store.Root, "session-one.part-000001.jsonl")
	record := []byte("{\"session_id\":\"one\",\"kind\":\"message\"}\n")
	if err := os.WriteFile(raw, record, 0600); err != nil {
		t.Fatal(err)
	}
	paths, err := store.segmentPaths("one")
	if err != nil || len(paths) != 2 || paths[0] != raw {
		t.Fatalf("expected raw rotation in the listing: %v, %v", paths, err)
	}
	f, err := os.Create(raw + ".gz")
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	if _, err := gz.Write(record); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(raw); err != nil {
		t.Fatal(err)
	}
	if records, err := loadSegments(paths, "one", ""); err != nil || len(records) != 1 || records[0].SessionID != "one" {
		t.Fatalf("loading stale rotation listing: %v, %v", records, err)
	}
	if err := os.WriteFile(raw, []byte("corrupt raw record\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSegments(paths, "one", ""); err == nil {
		t.Fatal("corrupt raw record was masked by the gzip copy")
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
