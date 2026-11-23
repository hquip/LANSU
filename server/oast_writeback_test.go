package server

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lansu/oast"
)

func oastWritebackFixture(t *testing.T) (*Server, int64, int64) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	task, err := m.CreateTask("oast writeback", "local", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, tid); m.pg.DeleteTask(tid) })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	s.archiveWG.Wait()
	<-s.side.done
	return s, tid, task.ExpID
}

func seedOASTToken(t *testing.T, s *Server, tid, expID, intentID int64) (oast.TokenRecord, oast.InteractionRecord) {
	t.Helper()
	ctx := context.Background()
	tok := oast.TokenRecord{Token: "wb" + strconv.FormatInt(time.Now().UnixNano(), 36), TaskID: tid, ExplorationID: expID, IntentID: intentID, VulnClass: "SSRF"}
	id, err := s.m.pg.InsertOASTToken(ctx, tok)
	if err != nil {
		t.Fatal(err)
	}
	tok.ID = id
	rec := oast.InteractionRecord{TokenID: id, Token: tok.Token, Protocol: "http", Host: tok.Token + ".oast.local", Path: "/cb", QueryType: "GET", ReceivedAt: time.Now().UTC()}
	rid, err := s.m.pg.InsertOASTInteraction(ctx, rec)
	if err != nil {
		t.Fatal(err)
	}
	rec.ID = rid
	return tok, rec
}

func countFindingNodes(t *testing.T, s *Server, expID int64) int {
	t.Helper()
	var n int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='finding'`, expID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Concurrent callbacks for one token must not each pass the idempotency check
// and create duplicate findings.
func TestOASTWritebackIdempotentUnderConcurrency(t *testing.T) {
	s, tid, expID := oastWritebackFixture(t)
	intentID, err := s.m.pg.Exploration(expID).AddNode("intent", map[string]any{"summary": "blind ssrf"}, 5, "open", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	tok, rec := seedOASTToken(t, s, tid, expID, intentID)
	before := countFindingNodes(t, s, expID)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); s.oastWriteback(context.Background(), tok, rec) }()
	}
	wg.Wait()
	if got := countFindingNodes(t, s, expID) - before; got != 1 {
		t.Fatalf("expected exactly 1 finding from concurrent callbacks, got %d", got)
	}
}

// A callback for an archived (non-writable) task must not write back into the graph.
func TestOASTWritebackSkipsArchivedTask(t *testing.T) {
	s, tid, expID := oastWritebackFixture(t)
	intentID, err := s.m.pg.Exploration(expID).AddNode("intent", map[string]any{"summary": "blind ssrf"}, 5, "open", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	tok, rec := seedOASTToken(t, s, tid, expID, intentID)
	if err := s.m.SetTaskPaused(strconv.FormatInt(tid, 10), true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.QueueTaskArchive(tid); err != nil {
		t.Fatal(err)
	}
	before := countFindingNodes(t, s, expID)
	s.oastWriteback(context.Background(), tok, rec)
	if got := countFindingNodes(t, s, expID) - before; got != 0 {
		t.Fatalf("archived task must not get writeback findings, got %d", got)
	}
}

func TestOASTSyntheticExchangeMarksTruncation(t *testing.T) {
	tok := oast.TokenRecord{Token: "tok", IntentID: 1}
	trunc := oast.InteractionRecord{Protocol: "http", Host: "h", Path: "/", QueryType: "POST", Meta: map[string]any{"body_preview": "abc", "body_truncated": true}}
	ex := oastSyntheticExchange(tok, trunc)
	if !strings.Contains(ex.ReqHead, "X-OAST-Body-Truncated: true") {
		t.Fatalf("truncated callback must mark the evidence head: %q", ex.ReqHead)
	}
	if !strings.Contains(string(ex.ReqBody), "truncated") {
		t.Fatalf("truncated body must carry a marker: %q", ex.ReqBody)
	}
	full := oast.InteractionRecord{Protocol: "http", Host: "h", Path: "/", QueryType: "POST", Meta: map[string]any{"body_preview": "abc", "body_truncated": false}}
	if ex := oastSyntheticExchange(tok, full); strings.Contains(ex.ReqHead, "Truncated") {
		t.Fatalf("complete body must not be marked truncated: %q", ex.ReqHead)
	}
}
