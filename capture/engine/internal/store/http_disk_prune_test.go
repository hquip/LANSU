package store

import (
	"path/filepath"
	"testing"
	"time"

	"lansu/captureengine/internal/model"
)

func TestHTTPDiskPruneKeepLatestPreservesHighwater(t *testing.T) {
	path := filepath.Join(t.TempDir(), "http_history.sqlite")
	disk, err := OpenHTTPDisk(path)
	if err != nil {
		t.Fatalf("OpenHTTPDisk: %v", err)
	}
	defer disk.Close()

	now := time.Now().UTC()
	for i := uint64(1); i <= 15; i++ {
		if err := disk.Upsert(&model.HTTPTx{
			ID:       i,
			TS:       now.Add(time.Duration(i) * time.Second),
			LastSeen: now.Add(time.Duration(i) * time.Second),
			Scheme:   "https",
			Method:   "GET",
			Host:     "example.test",
			Path:     "/p",
			URL:      "https://example.test/p",
			Status:   200,
			RespRaw:  "ok",
		}); err != nil {
			t.Fatalf("Upsert %d: %v", i, err)
		}
	}

	deleted, err := disk.PruneKeepLatest(5)
	if err != nil {
		t.Fatalf("PruneKeepLatest: %v", err)
	}
	if deleted != 10 {
		t.Fatalf("expected 10 deleted, got %d", deleted)
	}
	if got := disk.MaxID(); got != 15 {
		t.Fatalf("expected MaxID highwater=15 preserved, got %d", got)
	}
	_, total, err := disk.QueryPage(HTTPQuery{Limit: 20, Summary: true})
	if err != nil || total != 5 {
		t.Fatalf("expected 5 remaining rows, got total=%d err=%v", total, err)
	}
}
