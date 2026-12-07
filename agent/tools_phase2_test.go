package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"lansu/db"
	actool "xbai/tool"
)

type stubKBStore struct {
	entries map[int64]*db.KBEntry
	used    map[int64]int
}

func (s *stubKBStore) Search(q db.KBSearchQuery) ([]*db.KBSearchHit, error) {
	var hits []*db.KBSearchHit
	for _, e := range s.entries {
		if strings.Contains(strings.ToLower(e.Title), strings.ToLower(q.Query)) {
			hits = append(hits, &db.KBSearchHit{KBEntry: e, Score: 1.0})
		}
	}
	return hits, nil
}

func (s *stubKBStore) Get(id int64) (*db.KBEntry, error) {
	if e, ok := s.entries[id]; ok {
		return e, nil
	}
	return nil, db.ErrKBEntryNotFound
}

func (s *stubKBStore) MarkUsed(id int64) error {
	if _, ok := s.entries[id]; !ok {
		return db.ErrKBEntryNotFound
	}
	s.used[id]++
	return nil
}

func TestPhase2ToolsRegisteredAndCallable(t *testing.T) {
	seeds := BuiltinToolSeeds()
	byKey := map[string]ToolSeed{}
	for _, s := range seeds {
		byKey[s.Key] = s
	}
	for _, key := range []string{"search_vulns", "get_vuln", "search_recent_critical", "get_poc", "kb_search", "kb_get", "kb_mark_used"} {
		if _, ok := byKey[key]; !ok {
			t.Fatalf("missing Phase 2 tool seed %q", key)
		}
	}

	// Nil stores degrade gracefully without panicking.
	SetVulnIntelStore(nil)
	SetKBStore(nil)
	ts := NewToolSet(nil, "worker")
	res, err := actool.CallResult(context.Background(), ts.searchVulns(), json.RawMessage(`{"product":"nginx"}`), nil)
	if err != nil || !res.IsError {
		t.Fatalf("expected error result when vulnintel store is nil, got res=%+v err=%v", res, err)
	}
	res, err = actool.CallResult(context.Background(), ts.kbSearch(), json.RawMessage(`{"q":"jwt"}`), nil)
	if err != nil || !strings.Contains(res.Flatten(), `"enabled":false`) {
		t.Fatalf("expected disabled JSON when kb store is nil, got res=%+v err=%v", res, err)
	}

	// Wired KB store returns hits, full entry, and records mark_used.
	st := &stubKBStore{
		entries: map[int64]*db.KBEntry{
			7: {ID: 7, Title: "JWT 校验核查", Description: "检查 alg/none", Detail: "完整步骤", Status: db.KBStatusApproved},
		},
		used: map[int64]int{},
	}
	SetKBStore(st)
	defer SetKBStore(nil)

	res, err = actool.CallResult(context.Background(), ts.kbSearch(), json.RawMessage(`{"q":"jwt"}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "JWT 校验核查") {
		t.Fatalf("kb_search failed: res=%+v err=%v", res, err)
	}
	res, err = actool.CallResult(context.Background(), ts.kbGet(), json.RawMessage(`{"id":7}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), "完整步骤") {
		t.Fatalf("kb_get failed: res=%+v err=%v", res, err)
	}
	res, err = actool.CallResult(context.Background(), ts.kbMarkUsed(), json.RawMessage(`{"id":7}`), nil)
	if err != nil || res.IsError || st.used[7] != 1 {
		t.Fatalf("kb_mark_used failed: res=%+v err=%v used=%d", res, err, st.used[7])
	}
}
