package memory

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"xbai/scope"
	"xbai/tool"
)

func TestEntryLifecycleDraftPromoteDeprecateAndRollback(t *testing.T) {
	t.Parallel()
	store := New(t.TempDir())

	if err := store.Append(Entry{
		ID:       "draft-1",
		Project:  "proj",
		Category: "security",
		Status:   StatusDraft,
		Title:    "candidate rule",
		Content:  "check cache headers before replay",
		Tags:     []string{"http"},
		Trust:    0.6,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(Entry{
		ID:       "active-1",
		Project:  "proj",
		Category: "security",
		Title:    "legacy active rule", // empty status normalizes to active
		Content:  "verify status code and body diff",
		Trust:    0.7,
	}); err != nil {
		t.Fatal(err)
	}

	// Default Query returns only active entries; draft must not leak.
	active := store.Query(QueryOptions{Project: "proj", StrictProject: true, Limit: 10})
	if len(active) != 1 || active[0].ID != "active-1" || active[0].Status != StatusActive {
		t.Fatalf("expected only active-1 in default query, got %#v", active)
	}

	// Explicit status filter sees drafts.
	drafts, err := store.QueryWithError(QueryOptions{Project: "proj", StrictProject: true, Statuses: []string{StatusDraft}})
	if err != nil || len(drafts) != 1 || drafts[0].ID != "draft-1" {
		t.Fatalf("draft query failed: rows=%#v err=%v", drafts, err)
	}

	// Invalid status filter fails loudly.
	if _, err := store.QueryWithError(QueryOptions{Statuses: []string{"bogus"}}); err == nil {
		t.Fatal("expected error for unknown status filter")
	}

	// Promote draft -> active bumps Version and records reviewer.
	pStats, err := store.Promote([]string{"draft-1", "missing-id"}, "proj", "evaluator-v1")
	if err != nil || pStats.Updated != 1 || len(pStats.Missing) != 1 || pStats.Missing[0] != "missing-id" {
		t.Fatalf("promote failed: stats=%#v err=%v", pStats, err)
	}
	got, ok, err := store.Get("draft-1", "proj")
	if err != nil || !ok || got.Status != StatusActive || got.Version != 2 || got.Metadata["reviewed_by"] != "evaluator-v1" {
		t.Fatalf("promoted entry mismatch: ok=%v err=%v entry=%#v", ok, err, got)
	}
	if len(store.Query(QueryOptions{Project: "proj", StrictProject: true, Limit: 10})) != 2 {
		t.Fatal("promoted entry did not appear in default active query")
	}

	// Deprecate (rollback) removes it from default queries while preserving record history.
	dStats, err := store.Deprecate([]string{"draft-1"}, "proj", "regression in benchmark")
	if err != nil || dStats.Updated != 1 || dStats.Status != StatusDeprecated {
		t.Fatalf("deprecate failed: stats=%#v err=%v", dStats, err)
	}
	afterRollback := store.Query(QueryOptions{Project: "proj", StrictProject: true, Limit: 10})
	if len(afterRollback) != 1 || afterRollback[0].ID != "active-1" {
		t.Fatalf("deprecated entry still leaked into default query: %#v", afterRollback)
	}
	retired, ok, err := store.Get("draft-1", "proj")
	if err != nil || !ok || retired.Status != StatusDeprecated || retired.Version != 3 || retired.Metadata["status_reason"] != "regression in benchmark" {
		t.Fatalf("deprecated entry history mismatch: ok=%v err=%v entry=%#v", ok, err, retired)
	}
	all, err := store.QueryWithError(QueryOptions{Project: "proj", StrictProject: true, IncludeAllStatuses: true})
	if err != nil || len(all) != 2 {
		t.Fatalf("IncludeAllStatuses should return all entries, got %d err=%v", len(all), err)
	}
}

func TestGovernSoftDeprecateByFailureRatePreservesHistory(t *testing.T) {
	t.Parallel()
	store := New(t.TempDir())

	if err := store.Append(Entry{ID: "good", Project: "p", Category: "tool", Title: "good", Content: "works", Trust: 0.7}); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(Entry{ID: "noisy", Project: "p", Category: "tool", Title: "noisy", Content: "often fails", Trust: 0.7}); err != nil {
		t.Fatal(err)
	}
	if err := store.Append(Entry{ID: "pending", Project: "p", Category: "tool", Status: StatusDraft, Title: "draft", Content: "untested", Trust: 0.5}); err != nil {
		t.Fatal(err)
	}

	for i := 0; i < 3; i++ {
		if _, err := store.FeedbackWithOptions(FeedbackOptions{IDs: []string{"noisy"}, Project: "p", Outcome: "failure", TrustDelta: 0.05}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.FeedbackWithOptions(FeedbackOptions{IDs: []string{"good"}, Project: "p", Outcome: "success"}); err != nil {
		t.Fatal(err)
	}

	gov, err := store.GovernWithOptions(GovernanceOptions{
		Project:            "p",
		MinTrust:           0.1,
		MinFeedbackSamples: 3,
		MaxFailureRate:     0.75,
		SoftDeprecate:      true,
	})
	if err != nil || gov.Deprecated != 1 || gov.Removed != 0 {
		t.Fatalf("expected 1 soft-deprecated and 0 removed, got %#v err=%v", gov, err)
	}
	active := store.Query(QueryOptions{Project: "p", StrictProject: true, Limit: 10})
	if len(active) != 1 || active[0].ID != "good" {
		t.Fatalf("expected only good active, got %#v", active)
	}
	noisy, ok, err := store.Get("noisy", "p")
	if err != nil || !ok || noisy.Status != StatusDeprecated || noisy.Metadata["status_reason"] != "govern_high_failure_rate" {
		t.Fatalf("noisy should be soft-deprecated with reason, got ok=%v err=%v entry=%#v", ok, err, noisy)
	}
	pending, ok, err := store.Get("pending", "p")
	if err != nil || !ok || pending.Status != StatusDraft {
		t.Fatalf("draft should remain untouched, got ok=%v err=%v entry=%#v", ok, err, pending)
	}
}

func TestNativeToolsDraftProposalQueryTrackingAndFeedback(t *testing.T) {
	t.Parallel()
	store := New(t.TempDir())
	var tracked []string
	tools := NativeTools(store, NativeToolOptions{
		Project:         "proj-x",
		AllowPropose:    true,
		AllowDirectSave: true,
		AllowFeedback:   true,
		DefaultSource:   "session-test",
		OnQueryIDs: func(ids []string) {
			tracked = append(tracked, ids...)
		},
	})
	byName := map[string]tool.Tool{}
	for _, tl := range tools {
		byName[tl.Spec().Name] = tl
	}
	for _, name := range []string{"query_memory", "propose_memory", "save_memory", "feedback_memory"} {
		if byName[name] == nil {
			t.Fatalf("missing native tool %s", name)
		}
	}

	// propose_memory writes draft-only and cannot pollute active query.
	propOut, err := byName["propose_memory"].Call(context.Background(), `{"title":"idea","content":"try draft heuristic","category":"security","tags":["api"]}`, scope.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var propRes map[string]any
	if err := json.Unmarshal([]byte(propOut), &propRes); err != nil || propRes["status"] != StatusDraft || propRes["saved"] != true {
		t.Fatalf("unexpected propose_memory output: %s err=%v", propOut, err)
	}
	// Duplicate proposal deduplicates cleanly.
	dupOut, err := byName["propose_memory"].Call(context.Background(), `{"title":"idea","content":"try draft heuristic","category":"security"}`, scope.Scope{})
	if err != nil || !strings.Contains(dupOut, `"deduped":true`) {
		t.Fatalf("expected deduped proposal, got %s err=%v", dupOut, err)
	}

	// save_memory writes active lesson.
	saveOut, err := byName["save_memory"].Call(context.Background(), `{"title":"verified","content":"confirmed lesson","category":"security"}`, scope.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var saveRes map[string]any
	if err := json.Unmarshal([]byte(saveOut), &saveRes); err != nil || saveRes["status"] != StatusActive {
		t.Fatalf("unexpected save_memory output: %s err=%v", saveOut, err)
	}
	activeID, _ := saveRes["id"].(string)

	// query_memory returns only active lesson and invokes OnQueryIDs callback.
	qOut, err := byName["query_memory"].Call(context.Background(), `{"category":"security"}`, scope.Scope{})
	if err != nil || !strings.Contains(qOut, "confirmed lesson") || strings.Contains(qOut, "try draft heuristic") {
		t.Fatalf("query_memory isolation mismatch: %s err=%v", qOut, err)
	}
	if len(tracked) != 1 || tracked[0] != activeID {
		t.Fatalf("OnQueryIDs tracked=%v want [%s]", tracked, activeID)
	}

	// feedback_memory updates outcome counters.
	fbOut, err := byName["feedback_memory"].Call(context.Background(), `{"ids":["`+activeID+`"],"outcome":"success"}`, scope.Scope{})
	if err != nil || !strings.Contains(fbOut, `"updated":1`) {
		t.Fatalf("feedback_memory failed: %s err=%v", fbOut, err)
	}
	updated, ok, err := store.Get(activeID, "proj-x")
	if err != nil || !ok || updated.Success != 1 {
		t.Fatalf("feedback not stored: ok=%v err=%v entry=%#v", ok, err, updated)
	}
}

func TestTokenizedWeightedRetrievalCJKAndMultiTerm(t *testing.T) {
	t.Parallel()
	store := New(t.TempDir())
	entries := []Entry{
		{
			ID:       "gateway-title",
			Project:  "pentest",
			Category: "security",
			Title:    "Spring Cloud Gateway 403 路径绕过",
			Content:  "尝试使用 X-Forwarded-Prefix 与分号路径规范化测试后台管理接口",
			Tags:     []string{"spring", "gateway", "authz"},
			Trust:    0.7,
		},
		{
			ID:       "sqli-only",
			Project:  "pentest",
			Category: "security",
			Title:    "MySQL 布尔盲注排查",
			Content:  "当报错回显关闭时对比页面长度与响应时间差",
			Tags:     []string{"sqli", "mysql"},
			Trust:    0.9,
		},
		{
			ID:       "gateway-body",
			Project:  "pentest",
			Category: "security",
			Title:    "反向代理配置核对",
			Content:  "某些 gateway 403 响应会放行大小写或前缀重写",
			Tags:     []string{"proxy"},
			Trust:    0.7,
		},
	}
	for _, e := range entries {
		if err := store.Append(e); err != nil {
			t.Fatal(err)
		}
	}

	// Non-contiguous mixed Chinese + English query should match gateway lessons
	// and rank the title+tag match first, while excluding unrelated sqli-only.
	got := store.Query(QueryOptions{
		Project:       "pentest",
		Keyword:       "Spring 绕过 403",
		StrictProject: true,
		Limit:         10,
	})
	if len(got) != 2 {
		t.Fatalf("expected 2 gateway matches, got %d: %#v", len(got), got)
	}
	if got[0].ID != "gateway-title" {
		t.Fatalf("expected title+tag match ranked first, got %q", got[0].ID)
	}
}
