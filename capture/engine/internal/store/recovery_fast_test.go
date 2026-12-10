package store

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lansu/captureengine/internal/model"
)

func TestSummaryQueryOmitsRawBytesAndRecoveryRefsStreamFast(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "http_history.sqlite")
	s := New(32)
	if err := s.EnableHTTPDisk(dbPath); err != nil {
		t.Fatal(err)
	}
	defer s.CloseHTTPDisk()

	payload := bytes.Repeat([]byte("A"), 4096)
	tx1 := s.AddHTTPTx(&model.HTTPTx{
		Scheme:       "https",
		Method:       "POST",
		Host:         "api.example.test",
		Path:         "/v1",
		URL:          "https://api.example.test/v1",
		Status:       200,
		ReqRaw:       "POST /v1 HTTP/1.1\r\n\r\n" + string(payload),
		RespRaw:      "HTTP/1.1 200 OK\r\n\r\n" + string(payload),
		ReqRawBytes:  payload,
		RespRawBytes: payload,
	})
	tx2 := s.AddHTTPTx(&model.HTTPTx{
		Scheme: "https",
		Method: "GET",
		Host:   "api.example.test",
		Path:   "/v2",
		URL:    "https://api.example.test/v2",
		Status: 200,
	})

	// Summary query must omit ReqRaw/RespRaw AND ReqRawBytes/RespRawBytes.
	items, total, ok, err := s.QueryHTTPPage(HTTPQuery{Limit: 10, Summary: true})
	if err != nil || !ok || total != 2 || len(items) != 2 {
		t.Fatalf("QueryHTTPPage failed: ok=%v total=%d len=%d err=%v", ok, total, len(items), err)
	}
	for _, it := range items {
		if it.ReqRaw != "" || it.RespRaw != "" || len(it.ReqRawBytes) != 0 || len(it.RespRawBytes) != 0 {
			t.Fatalf("summary query leaked raw bodies for tx %d", it.ID)
		}
	}

	// Detail lookup still returns full binary bodies.
	full, found := s.GetHTTPTx(tx1.ID)
	if !found || !bytes.Equal(full.RespRawBytes, payload) {
		t.Fatalf("GetHTTPTx lost raw bytes: found=%v len=%d", found, len(full.RespRawBytes))
	}

	// Recovery refs return exact (id, ts) in primary-key ascending order.
	refs, ok, err := s.ListHTTPRecoveryRefs()
	if err != nil || !ok || len(refs) != 2 {
		t.Fatalf("ListHTTPRecoveryRefs failed: ok=%v len=%d err=%v", ok, len(refs), err)
	}
	if refs[0].ID != tx1.ID || refs[1].ID != tx2.ID {
		t.Fatalf("unexpected ref ordering: %+v", refs)
	}
	if refs[0].TS.UnixNano() != tx1.TS.UnixNano() {
		t.Fatalf("ref timestamp drift: got %v want %v", refs[0].TS, tx1.TS)
	}
}

func TestPersistCompactWhenHTTPDiskEnabledAndStripsEventBytes(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "http_history.sqlite")
	s := New(32)
	stop, err := s.EnablePersistence(PersistConfig{Dir: dir, Interval: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.EnableHTTPDisk(dbPath); err != nil {
		stop()
		t.Fatal(err)
	}

	big := bytes.Repeat([]byte("Z"), 64*1024)
	saved := s.AddHTTPTx(&model.HTTPTx{
		Scheme:       "https",
		Method:       "POST",
		Host:         "compact.example.test",
		Path:         "/upload",
		URL:          "https://compact.example.test/upload",
		Status:       201,
		ReqRaw:       "POST /upload HTTP/1.1\r\n\r\n" + string(big),
		RespRaw:      "HTTP/1.1 201 Created\r\n\r\n" + string(big),
		ReqRawBytes:  big,
		RespRawBytes: big,
	})
	stop()
	s.CloseHTTPDisk()

	raw, err := os.ReadFile(filepath.Join(dir, "capx_state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 16*1024 {
		t.Fatalf("capx_state.json remained bloated (%d bytes) when httpDisk was enabled", len(raw))
	}
	var snap snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	if len(snap.HTTPTxs) != 0 {
		t.Fatalf("expected capx_state.json to omit redundant http_txs when httpDisk enabled, got %d", len(snap.HTTPTxs))
	}

	// Reopening with persistence + HTTP disk still serves full HTTP history via GetHTTPTx & ListHTTPTx.
	fresh := New(32)
	stop2, err := fresh.EnablePersistence(PersistConfig{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer stop2()
	if err := fresh.EnableHTTPDisk(dbPath); err != nil {
		t.Fatal(err)
	}
	defer fresh.CloseHTTPDisk()

	got, found := fresh.GetHTTPTx(saved.ID)
	if !found || !bytes.Equal(got.RespRawBytes, big) {
		t.Fatalf("reopened store failed to load full tx from SQLite: found=%v", found)
	}
	if rows := fresh.ListHTTPTx(""); len(rows) != 1 || rows[0].ID != saved.ID {
		t.Fatalf("ListHTTPTx disk fallback failed after compact restart: %+v", rows)
	}
}
