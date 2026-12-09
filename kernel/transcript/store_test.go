package transcript

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"xbai/llm"
)

func TestAppendAndLoadShareTotalLimit(t *testing.T) {
	for _, name := range []string{"raw", "gzip"} {
		t.Run(name, func(t *testing.T) {
			s := NewStore(t.TempDir())
			s.SegmentBytes = 250
			s.totalBytesLimit = 1800
			const id = "session"
			record := Record{Kind: "message", Text: strings.Repeat("x", 512)}
			for i := 0; i < 2; i++ {
				if err := s.Append(id, record); err != nil {
					t.Fatal(err)
				}
			}
			paths, err := s.segmentPaths(id)
			if err != nil || len(paths) != 2 {
				t.Fatalf("expected archive and active segment, got %v: %v", paths, err)
			}
			archive, err := os.ReadFile(paths[0])
			if err != nil {
				t.Fatal(err)
			}
			active, err := os.ReadFile(paths[1])
			if err != nil {
				t.Fatal(err)
			}
			if name == "gzip" {
				var compressed bytes.Buffer
				gz := gzip.NewWriter(&compressed)
				if _, err := gz.Write(archive); err != nil {
					t.Fatal(err)
				}
				if err := gz.Close(); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(paths[0]+".gz", compressed.Bytes(), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(paths[0]); err != nil {
					t.Fatal(err)
				}
			}
			if err := s.Append(id, record); err == nil || !strings.Contains(err.Error(), "transcript total exceeds") {
				t.Fatalf("over-limit append: %v", err)
			}
			unchanged, err := os.ReadFile(paths[1])
			if err != nil || !bytes.Equal(active, unchanged) {
				t.Fatalf("rejected append changed the active segment: %v", err)
			}
			s.totalBytesLimit = int64(len(archive) + len(active))
			if rows, err := s.Load(id, ""); err != nil || len(rows) != 2 {
				t.Fatalf("load at total limit: %d records, %v", len(rows), err)
			}
			s.totalBytesLimit--
			if _, err := s.Load(id, ""); err == nil || !strings.Contains(err.Error(), "transcript total exceeds") {
				t.Fatalf("load one byte over total limit: %v", err)
			}
		})
	}
}

func TestAppendReservesSpaceForEndRecord(t *testing.T) {
	s := NewStore(t.TempDir())
	s.totalBytesLimit = 128 << 10
	const id = "run"
	paddedRecord := func(kind string, maxBytes int) Record {
		r := Record{Kind: kind, SessionID: id, Time: time.Unix(0, 123456789).UTC(), Text: "x"}
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		r.Text = strings.Repeat("x", maxBytes-len(b))
		return r
	}
	if err := s.Append(id, paddedRecord("start", (124<<10)-256)); err != nil {
		t.Fatal(err)
	}
	terminal := Record{Kind: "end", Text: "completed"}
	ordinary := Record{Kind: "msg", Text: terminal.Text}
	if err := s.Append(id, ordinary); err == nil || !strings.Contains(err.Error(), "transcript total exceeds") {
		t.Fatalf("ordinary record should not use the reserve: %v", err)
	}
	oversizedEnd := paddedRecord("end", (4<<10)+16)
	if err := s.Append(id, oversizedEnd); err == nil || !strings.Contains(err.Error(), "transcript total exceeds") {
		t.Fatalf("oversized end record should not use the reserve: %v", err)
	}
	if err := s.Append(id, terminal); err != nil {
		t.Fatalf("bounded end record should use the reserve: %v", err)
	}
	rows, err := s.Load(id, "")
	if err != nil || len(rows) != 2 || rows[1].Kind != "end" {
		t.Fatalf("expected start and end records: %d records, %v", len(rows), err)
	}
	pruned, err := s.Prune(RetentionPolicy{MaxBytes: 1}, false)
	if err != nil || len(pruned) != 1 || pruned[0].SessionID != id {
		t.Fatalf("expected completed run in prune preview: %+v, %v", pruned, err)
	}
}

func TestAppendAuditRecordsRedactsAndRejectsCrossParent(t *testing.T) {
	s := NewStore(t.TempDir())
	w := s.Writer("child.1", "parent", "fixture")
	if err := w.Append("start", "password=hunter222"); err != nil {
		t.Fatal(err)
	}
	if err := w.Checkpoint([]llm.ChatMessage{{Role: "user", Content: "Authorization: Bearer secret-token"}}); err != nil {
		t.Fatal(err)
	}
	if err := w.Model(ModelTrace{Model: "fixture", Messages: []llm.ChatMessage{{Role: "user", Content: "password=hunter222"}}}, llm.TokenUsage{Total: 4}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(s.Root, "session-child.1.jsonl"))
	if err != nil || strings.Contains(string(b), "hunter222") || strings.Contains(string(b), "secret-token") {
		t.Fatalf("audit secret persisted: %v", err)
	}
	if _, err := s.Load("child.1", "wrong"); err == nil {
		t.Fatal("parent boundary bypass")
	}
	if err := s.Append("../escape", Record{}); err == nil {
		t.Fatal("path traversal accepted")
	}
	out, err := s.Load("child.1", "parent")
	if err != nil || len(Messages(out)) != 1 {
		t.Fatalf("audit replay %d %v", len(out), err)
	}
}
