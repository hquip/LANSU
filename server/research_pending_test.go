package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"lansu/db"
	"os"
	"testing"
)

func TestResearchPendingProjectionAndCompletionGuard(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, request := trafficEvidenceServer(t)
	f, _ := s.m.pg.GetFinding(record.FindingID)
	task, _ := s.m.pg.GetTask(*f.TaskID)
	store := s.m.pg.Exploration(task.ExplorationID)
	old, err := store.AddNode("intent", map[string]any{"summary": "old unresolved chain"}, 5, "exhausted", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 320; i++ {
		if _, err = store.AddNode("intent", map[string]any{"summary": fmt.Sprintf("new finished work %d", i)}, 5, "done", "fixture", nil); err != nil {
			t.Fatal(err)
		}
	}
	page, err := store.ListResearchPending(t.Context(), "", 10, true)
	if err != nil {
		t.Fatal(err)
	}
	if page.Summary.Blocking != 1 || len(page.Items) != 1 || page.Items[0].SourceID != old {
		t.Fatal("old unfinished chain hidden by recent window", page)
	}
	if err = s.m.SetTaskStatus(fmt.Sprint(task.ID), "done"); !errors.Is(err, db.ErrResearchPending) {
		t.Fatal("unfinished chain allowed task completion", err)
	}
	if _, err = s.m.SetTaskStatusGuarded(fmt.Sprint(task.ID), "done"); !errors.Is(err, db.ErrResearchPending) {
		t.Fatal("guarded completion bypassed pending audit", err)
	}
	source := page.Items[0]
	page, err = store.DispatchResearchPending(t.Context(), db.ResearchDispatchInput{ItemID: source.ID, Version: source.Version, Action: "defer", Reason: "明确保留待后续授权阶段验证，不作为安全结论"})
	if err != nil {
		t.Fatal(err)
	}
	if page.Summary.Blocking != 0 || page.Summary.Deferred != 1 {
		t.Fatal("explicit deferral not tracked", page)
	}
	if err = s.m.SetTaskStatus(fmt.Sprint(task.ID), "done"); err != nil {
		t.Fatal("disclosed deferral did not permit bounded task closure", err)
	}
	response := request("GET", fmt.Sprintf("/api/tasks/%d/research/pending", task.ID), "")
	if response.Code != 200 {
		t.Fatal(response.Code, response.Body.String())
	}
}
func TestResearchPendingPaginationAndAtomicHandoff(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	f, _ := s.m.pg.GetFinding(record.FindingID)
	task, _ := s.m.pg.GetTask(*f.TaskID)
	store := s.m.pg.Exploration(task.ExplorationID)
	from, _ := store.AddNode("intent", map[string]any{"summary": "source question awaiting consumer"}, 5, "exhausted", "fixture", nil)
	fact, err := store.AddNode("fact", map[string]any{"summary": "owned local fixture result"}, 0, "confirmed", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	page, err := store.ListResearchPending(t.Context(), "", 1, true)
	if err != nil {
		t.Fatal(err)
	}
	source := page.Items[0]
	child := &db.ResearchNewIntent{Summary: "核对消费者边界", BusinessPurpose: "本人对象查询", NormalBehavior: "只有所有者读取", SecurityBoundary: "消费者的对象归属检查", Hypothesis: "另一消费者路径是否执行同一权限约束", VerificationPlan: []string{"读取已保存的正常对照与结果"}, CompletionCriteria: []string{"区分公开资源与越权"}}
	page, err = store.DispatchResearchPending(t.Context(), db.ResearchDispatchInput{ItemID: source.ID, Version: source.Version, Action: "handoff", Reason: "消费本事项已取得的对象归属证据", FactIDs: []int64{fact}, NewIntent: child})
	if err != nil {
		t.Fatal(err)
	}
	var owner int64
	for _, item := range page.Items {
		if item.SourceID == from && item.Kind == "intent" {
			owner = item.OwnerIntentID
			if item.DispatchState != "handed_off" {
				t.Fatal("owner acknowledgement missing", item)
			}
		}
	}
	if owner <= 0 {
		t.Fatal("new owner not persisted")
	}
	node, err := store.GetNode(owner)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	json.Unmarshal(node.Payload, &payload)
	if node.State != "open" || len(payload["research_inputs"].([]any)) != 1 {
		t.Fatal("child visible before typed inputs were attached")
	}
	if err = store.CheckResearchCompletion(context.Background()); !errors.Is(err, db.ErrResearchPending) {
		t.Fatal("handoff falsely closed whole chain", err)
	}
	next, err := store.ListResearchPending(t.Context(), "", 1, false)
	if err != nil || !next.HasMore || next.NextCursor == "" {
		t.Fatal("pagination truncated queue", next, err)
	}
	tail, err := store.ListResearchPending(t.Context(), next.NextCursor, 1, false)
	if err != nil || len(tail.Items) != 1 || tail.Items[0].ID == next.Items[0].ID {
		t.Fatal("cursor lost source or owner", tail, err)
	}
	if _, err = store.DispatchResearchPending(t.Context(), db.ResearchDispatchInput{ItemID: source.ID, Version: source.Version, Action: "defer", Reason: "stale"}); err == nil {
		t.Fatal("stale dispatch overwrote handoff")
	}
}

func TestResearchPendingHandoffReconciliationAndScope(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	f, _ := s.m.pg.GetFinding(record.FindingID)
	task, _ := s.m.pg.GetTask(*f.TaskID)
	store := s.m.pg.Exploration(task.ExplorationID)
	parent, _ := store.AddNode("intent", map[string]any{"summary": "original unfinished consumer question"}, 5, "exhausted", "fixture", nil)
	fact, _ := store.AddNode("fact", map[string]any{"summary": "actual local fixture input"}, 0, "confirmed", "fixture", nil)
	page, err := store.ListResearchPending(t.Context(), "", 20, true)
	if err != nil {
		t.Fatal(err)
	}
	source := page.Items[0]
	child, _ := store.AddIntent(map[string]any{"summary": "explicit successor reads input"}, 5, nil, "fixture")
	if _, err = store.DispatchResearchPending(t.Context(), db.ResearchDispatchInput{ItemID: source.ID, Version: source.Version, Action: "handoff", Reason: "read source's actual input", SuccessorIntentID: child, FactIDs: []int64{fact}}); err != nil {
		t.Fatal(err)
	}
	store.SetIntentState(child, "running")
	run, err := store.BeginInvestigation(t.Context(), child)
	if err != nil {
		t.Fatal(err)
	}
	review := db.InvestigationProgress{Status: "complete", Validated: true, Summary: "owned local result reviewed", Fingerprint: "local-output", Evidence: []db.InvestigationEvidence{{ID: "owned-output", Tool: "LocalFixture", Digest: "local-output"}}}
	if err = store.SaveInvestigation(t.Context(), child, run.RunID, review); err != nil {
		t.Fatal(err)
	}
	store.SetIntentState(child, "done")
	page, err = store.ListResearchPending(t.Context(), "", 20, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 1 || page.Items[0].SourceID != parent || page.Items[0].DispatchState != "awaiting_reconciliation" {
		t.Fatal("successor completion silently closed source chain", page)
	}
	source = page.Items[0]
	if _, err = store.DispatchResearchPending(t.Context(), db.ResearchDispatchInput{ItemID: source.ID, Version: source.Version, Action: "resume", Reason: "read successor's original output before finishing source"}); err != nil {
		t.Fatal(err)
	}
	node, _ := store.GetNode(parent)
	var payload map[string]any
	json.Unmarshal(node.Payload, &payload)
	if node.State != "open" || len(payload["research_results"].([]any)) != 1 {
		t.Fatal("source did not receive typed result")
	}
	store.SetIntentState(child, "exhausted")
	page, _ = store.ListResearchPending(t.Context(), "", 20, true)
	var childItem db.ResearchPendingItem
	for _, item := range page.Items {
		if item.Kind == "intent" && item.SourceID == child {
			childItem = item
		}
	}
	if _, err = store.DispatchResearchPending(t.Context(), db.ResearchDispatchInput{ItemID: childItem.ID, Version: childItem.Version, Action: "handoff", Reason: "must reject dependency loop", SuccessorIntentID: parent, FactIDs: []int64{fact}}); err == nil {
		t.Fatal("dependency cycle accepted")
	}
	other, err := s.m.pg.CreateTask("foreign pending fixture", "owned local", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.m.pg.DeleteTask(other.ID)
	foreign, _ := s.m.pg.Exploration(other.ExplorationID).AddIntent(map[string]any{"summary": "foreign receiver"}, 5, nil, "fixture")
	if _, err = store.DispatchResearchPending(t.Context(), db.ResearchDispatchInput{ItemID: childItem.ID, Version: childItem.Version, Action: "handoff", Reason: "must reject foreign owner", SuccessorIntentID: foreign, FactIDs: []int64{fact}}); err == nil {
		t.Fatal("cross-task handoff accepted")
	}
}
func TestResearchPendingResearchLedgerAndWaitingRemainQueryable(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	f, _ := s.m.pg.GetFinding(record.FindingID)
	task, _ := s.m.pg.GetTask(*f.TaskID)
	store := s.m.pg.Exploration(task.ExplorationID)
	feature, err := s.m.pg.SaveResearchItem(t.Context(), task.ID, "feature", "pending-feature", 0, db.ResearchPayload{Title: "业务模型", State: "open", Purpose: "读取本人资源", NormalFlow: []string{"登录后读取本人对象"}})
	if err != nil {
		t.Fatal(err)
	}
	researchCase, err := s.m.pg.SaveResearchItem(t.Context(), task.ID, "case", "pending-case", 0, db.ResearchPayload{Title: "缺少对照身份", State: "blocked", FeatureID: feature.ID, Hypothesis: "对象归属是否被校验", Expected: "其他身份被拒绝", Blocker: "缺第二个受控账号", ResumeCondition: "取得授权测试账号", NextAction: "使用受控双身份对照"})
	if err != nil {
		t.Fatal(err)
	}
	page, err := store.ListResearchPending(t.Context(), "", 10, true)
	if err != nil {
		t.Fatal(err)
	}
	if page.Summary.Blocking != 1 || len(page.Items) != 1 {
		t.Fatal("research case missing", page)
	}
	item := page.Items[0]
	if item.SourceID != researchCase.ID || item.Kind != "case" {
		t.Fatal("wrong source", item)
	}
	page, err = store.DispatchResearchPending(t.Context(), db.ResearchDispatchInput{ItemID: item.ID, Version: item.Version, Action: "ack_blocked", Reason: "明确记录缺少授权身份，不判定目标安全"})
	if err != nil || page.Summary.Waiting != 1 || page.Summary.Blocking != 0 {
		t.Fatal("explicit waiting lost", page, err)
	}
	if err = s.m.SetTaskStatus(fmt.Sprint(task.ID), "done"); err != nil {
		t.Fatal(err)
	}
	page, err = store.ListResearchPending(t.Context(), "", 10, false)
	if err != nil || len(page.Items) != 1 || page.Items[0].ResumeCondition != "取得授权测试账号" {
		t.Fatal("waiting disappeared on task closure", page, err)
	}
}

func TestResearchPendingCompletionSerializesWithNewCase(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	f, _ := s.m.pg.GetFinding(record.FindingID)
	task, _ := s.m.pg.GetTask(*f.TaskID)
	feature, err := s.m.pg.SaveResearchItem(t.Context(), task.ID, "feature", "race-feature", 0, db.ResearchPayload{Title: "source", State: "open", Purpose: "owned fixture", NormalFlow: []string{"normal local path"}})
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan struct {
		kind string
		err  error
	}, 2)
	go func() {
		<-start
		results <- struct {
			kind string
			err  error
		}{"completion", s.m.SetTaskStatus(fmt.Sprint(task.ID), "done")}
	}()
	go func() {
		<-start
		_, err := s.m.pg.SaveResearchItem(t.Context(), task.ID, "case", "race-case", 0, db.ResearchPayload{Title: "new pending question", State: "open", FeatureID: feature.ID, Hypothesis: "compare owned fixture behavior", Expected: "normal authorization"})
		results <- struct {
			kind string
			err  error
		}{"case", err}
	}()
	close(start)
	a, b := <-results, <-results
	if a.err == nil && b.err == nil {
		t.Fatal("completion and new unfinished case both committed")
	}
	snapshot, _ := s.m.pg.GetTask(task.ID)
	summary, err := s.m.pg.Exploration(task.ExplorationID).ResearchPendingSummary(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.Status == "done" && summary.Blocking != 0 {
		t.Fatal("done task gained an undisclosed pending case")
	}
}

func TestResearchPendingOpenIntentTransfersWithoutDuplicateExecution(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	f, _ := s.m.pg.GetFinding(record.FindingID)
	task, _ := s.m.pg.GetTask(*f.TaskID)
	store := s.m.pg.Exploration(task.ExplorationID)
	parent, _ := store.AddIntent(map[string]any{"summary": "queued source to split"}, 5, nil, "fixture")
	fact, _ := store.AddNode("fact", map[string]any{"summary": "owned source input"}, 0, "confirmed", "fixture", nil)
	page, err := store.ListResearchPending(t.Context(), "", 10, false)
	if err != nil {
		t.Fatal(err)
	}
	source := page.Items[0]
	child, _ := store.AddIntent(map[string]any{"summary": "new owned receiver"}, 5, nil, "fixture")
	_, err = store.DispatchResearchPending(t.Context(), db.ResearchDispatchInput{ItemID: source.ID, Version: source.Version, Action: "handoff", Reason: "explicitly replace queued coarse direction with a precise consumer check", SuccessorIntentID: child, FactIDs: []int64{fact}})
	if err != nil {
		t.Fatal(err)
	}
	node, _ := store.GetNode(parent)
	if node.State == "open" || node.State == "running" {
		t.Fatal("original and successor could be claimed together")
	}
	store.SetIntentState(parent, "paused")
	page, _ = store.ListResearchPending(t.Context(), "", 20, false)
	for _, item := range page.Items {
		if item.ID == source.ID {
			source = item
		}
	}
	if _, err = store.DispatchResearchPending(t.Context(), db.ResearchDispatchInput{ItemID: source.ID, Version: source.Version, Action: "handoff", Reason: "must not bypass user pause", SuccessorIntentID: child, FactIDs: []int64{fact}}); err == nil {
		t.Fatal("paused source was silently reassigned")
	}
}
