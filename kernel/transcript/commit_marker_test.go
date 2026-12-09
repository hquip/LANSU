package transcript

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

func segmentFile(t *testing.T, s *Store, id string) string {
	t.Helper()
	paths, err := s.segmentPaths(id)
	if err != nil {
		t.Fatalf("segmentPaths: %v", err)
	}
	return paths[len(paths)-1]
}

func rec(kind, text string) Record { return Record{Kind: kind, Text: text} }

// A crash mid-batch can leave a prefix of a batch's lines fully written (each
// newline-terminated) with no following commit marker. Those records must be
// dropped on load.
func TestCommitMarkerDropsIncompleteTrailingBatch(t *testing.T) {
	s := NewStore(t.TempDir())
	const id = "sess"
	if err := s.AppendBatch(id, rec("message", "a"), rec("message", "b")); err != nil {
		t.Fatal(err)
	}
	path := segmentFile(t, s, id)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Simulate a crash: append two fully written lines of a second batch with
	// no commit marker.
	partial := []byte(`{"kind":"message","session_id":"sess","text":"c","time":"2020-01-01T00:00:00Z"}` + "\n" +
		`{"kind":"message","session_id":"sess","text":"d","time":"2020-01-01T00:00:00Z"}` + "\n")
	if err := os.WriteFile(path, append(b, partial...), 0600); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load(id, "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(got) != 2 || got[0].Text != "a" || got[1].Text != "b" {
		t.Fatalf("expected first committed batch only, got %+v", got)
	}
	for _, r := range got {
		if r.Kind == commitKind {
			t.Fatal("commit markers must not be returned to callers")
		}
	}
}

// A torn final line still requires explicit tail repair; once repaired, the
// uncommitted records of the interrupted batch are dropped by the markers.
func TestCommitMarkerTornTailRepairsThenRollsBack(t *testing.T) {
	s := NewStore(t.TempDir())
	const id = "sess"
	if err := s.AppendBatch(id, rec("message", "a")); err != nil {
		t.Fatal(err)
	}
	path := segmentFile(t, s, id)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	// Crash mid-batch: one complete record of the next batch, then a half
	// written line and no commit marker.
	crash := append(b, []byte(`{"kind":"message","session_id":"sess","text":"c","time":"2020-01-01T00:00:00Z"}`+"\n")...)
	crash = append(crash, []byte(`{"kind":"message","session`)...)
	if err := os.WriteFile(path, crash, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(id, ""); !errors.Is(err, ErrTornTail) {
		t.Fatalf("torn tail must still require repair, got %v", err)
	}
	if _, err := s.RepairTail(id, "", true); err != nil {
		t.Fatalf("RepairTail: %v", err)
	}
	got, err := s.Load(id, "")
	if err != nil {
		t.Fatalf("Load after repair: %v", err)
	}
	if len(got) != 1 || got[0].Text != "a" {
		t.Fatalf("uncommitted batch must be rolled back, got %+v", got)
	}
}

// Files written before commit markers existed have no marker; they must load in
// full unchanged.
func TestLegacySegmentWithoutMarkerLoadsFully(t *testing.T) {
	s := NewStore(t.TempDir())
	const id = "sess"
	path := segmentFile(t, s, id)
	if err := os.MkdirAll(dirOf(path), 0700); err != nil {
		t.Fatal(err)
	}
	legacy := []byte(`{"kind":"message","session_id":"sess","text":"a","time":"2020-01-01T00:00:00Z"}` + "\n" +
		`{"kind":"message","session_id":"sess","text":"b","time":"2020-01-01T00:00:00Z"}` + "\n")
	if err := os.WriteFile(path, legacy, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load(id, "")
	if err != nil {
		t.Fatalf("Load legacy: %v", err)
	}
	if len(got) != 2 || got[0].Text != "a" || got[1].Text != "b" {
		t.Fatalf("legacy file must load fully, got %+v", got)
	}
}

func TestCommitMarkerRoundTripMultipleBatches(t *testing.T) {
	s := NewStore(t.TempDir())
	const id = "sess"
	for _, txt := range []string{"a", "b", "c"} {
		if err := s.AppendBatch(id, rec("message", txt), rec("usage", "")); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.Load(id, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 6 {
		t.Fatalf("expected 6 records, got %d: %+v", len(got), got)
	}
	for _, r := range got {
		if r.Kind == commitKind {
			t.Fatal("marker leaked into results")
		}
	}
}

func dirOf(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			return p[:i]
		}
	}
	return "."
}

var _ = bytes.MinRead
