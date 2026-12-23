package transcript

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTranscriptInBracketedDirectory(t *testing.T) {
	s := NewStore(filepath.Join(t.TempDir(), "data[blue"))
	s.SegmentBytes = 1
	for _, kind := range []string{"start", "message", "end"} {
		if err := s.Append("run", Record{Kind: kind}); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := s.Load("run", "")
	if err != nil || len(rows) != 3 {
		t.Fatalf("load rotated transcript: %d records, %v", len(rows), err)
	}
	for i, kind := range []string{"start", "message", "end"} {
		if rows[i].Kind != kind {
			t.Fatalf("record %d: got %q, want %q", i, rows[i].Kind, kind)
		}
	}
	if rows, err := s.Prune(RetentionPolicy{MaxBytes: 1}, false); err != nil || len(rows) != 1 {
		t.Fatalf("prune preview: %+v, %v", rows, err)
	}
}

func TestSegmentSizeFollowsCompressedReplacement(t *testing.T) {
	s := NewStore(t.TempDir())
	s.SegmentBytes = 1
	for i := 0; i < 2; i++ {
		if err := s.Append("run", Record{Kind: "message"}); err != nil {
			t.Fatal(err)
		}
	}
	paths, err := s.segmentPaths("run")
	if err != nil || len(paths) != 2 {
		t.Fatalf("expected archive and active segment, got %v: %v", paths, err)
	}
	raw := paths[0]
	data, err := os.ReadFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(raw + ".gz")
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	_, err = gz.Write(data)
	if err = errors.Join(err, gz.Close(), f.Close()); err != nil {
		t.Fatal(err)
	}
	paths, err = s.segmentPaths("run")
	if err != nil || len(paths) != 2 || paths[0] != raw {
		t.Fatalf("expected raw archive to take precedence, got %v: %v", paths, err)
	}
	if err := os.Remove(raw); err != nil {
		t.Fatal(err)
	}
	if size, err := segmentSize(paths[0]); err != nil || size != int64(len(data)) {
		t.Fatalf("size from gzip replacement: got %d, %v; want %d", size, err, len(data))
	}
	if err := os.Remove(raw + ".gz"); err != nil {
		t.Fatal(err)
	}
	if _, err := segmentSize(paths[0]); !os.IsNotExist(err) {
		t.Fatalf("expected missing-file error with neither form present, got %v", err)
	}
}

func TestSegmentSizeRejectsInvalidGzipSize(t *testing.T) {
	for _, fixture := range []struct {
		name string
		data []byte
	}{
		{"short", make([]byte, 19)},
		{"oversized", binary.LittleEndian.AppendUint32(make([]byte, 16), maxTranscriptBytes+1)},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "segment.jsonl.gz")
			if err := os.WriteFile(path, fixture.data, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := segmentSize(path); err == nil || err.Error() != "invalid transcript file" {
				t.Fatalf("expected invalid gzip size error, got %v", err)
			}
		})
	}
}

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
	if records, err := store.loadSegments(paths, "one", ""); err != nil || len(records) != 1 || records[0].SessionID != "one" {
		t.Fatalf("loading stale rotation listing: %v, %v", records, err)
	}
	if err := os.WriteFile(raw, []byte("corrupt raw record\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := store.loadSegments(paths, "one", ""); err == nil {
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

func TestPruneConcurrentDeletionNoPanic(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir)
	for i := 0; i < 40; i++ {
		id := fmt.Sprintf("sess-%02d", i)
		if err := s.Append(id, Record{Kind: "start"}); err != nil {
			t.Fatal(err)
		}
		if err := s.Append(id, Record{Kind: "end"}); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 40; i++ {
			_ = os.Remove(filepath.Join(dir, fmt.Sprintf("session-sess-%02d.jsonl", i)))
		}
	}()
	for i := 0; i < 15; i++ {
		if _, err := s.Prune(RetentionPolicy{TTL: time.Nanosecond}, false); err != nil {
			t.Fatalf("Prune failed on concurrent deletion (iter %d): %v", i, err)
		}
	}
	<-done
}
