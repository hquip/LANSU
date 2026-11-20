package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"lansu/agent"
	"lansu/db"
)

func TestWorkflowRemainingGoalOwnership(t *testing.T) {
	_, _, _, task, _, _ := workflowFixture(t)
	for _, tc := range []struct {
		text       string
		controller bool
	}{
		{"验证订单接口的 phase=accepted 状态转换", false},
		{"Verify the order API phase=accepted transition", false},
		{"单元测试代码中的 phase=accepted 分支", false},
		{"Unit test task status=accepted parsing in source code", false},
		{"Do not read source code; wait for this task phase=accepted", true},
		{"Do not read source code and wait for this task phase=accepted", true},
		{"Do not read source code and wait for task status=accepted", true},
		{"不得读取源码；等待本任务 phase=accepted", true},
		{"不得读取 source code，当前任务 phase=accepted", true},
		{"任务最终 phase=accepted", true},
		{"Complete independent task review without reading source code", true},
		{"request_agent_task_review 后结束", true},
		{"report 步骤生成 DOCX", true},
	} {
		t.Run(tc.text, func(t *testing.T) {
			if got := db.ControllerCompletionGoal(tc.text); got != tc.controller {
				t.Fatalf("ownership=%v, want %v", got, tc.controller)
			}
			_, err := task.Store.AddGoal(map[string]any{"text": tc.text, "owner": "executor"}, "fixture")
			if (err != nil) != tc.controller {
				t.Fatalf("goal admission does not match ownership: %v", err)
			}
		})
	}
}

func TestWorkflowRemainingRetryPreservesOriginalAcrossVersionsAndCompletion(t *testing.T) {
	for _, executor := range []bool{false, true} {
		t.Run(fmt.Sprint("executor=", executor), func(t *testing.T) {
			s, _, row, task, ctx, record := workflowFixture(t)
			s.workflowMu.Lock()
			defer s.workflowMu.Unlock()
			var intent *int64
			if executor {
				id, err := task.Store.AddIntent(map[string]any{"text": "Owned fixture"}, 1, nil, "fixture")
				if err != nil {
					t.Fatal(err)
				}
				intent = &id
			}
			args := taskStepArgs{Kind: "reproduce", FindingID: record.FindingID, Notes: "Owned local fixture only", RequestKey: "stable-retry"}
			first, err := s.createTaskStep(ctx, row, task, args, intent)
			if err != nil {
				t.Fatal(err)
			}
			defer s.m.pg.FinishTaskStep(ctx, first.ID, "cancelled", map[string]any{"reason": "Fixture finished"})
			// Simulate a step persisted by .11, which used a different fingerprint.
			legacyFingerprint := fmt.Sprintf("%x", sha256.Sum256([]byte("legacy snapshot fingerprint")))
			if _, err = s.m.pg.Exec(`UPDATE agent_task_steps SET fingerprint=$2 WHERE id=$1`, first.ID, legacyFingerprint); err != nil {
				t.Fatal(err)
			}
			if _, err = s.m.pg.Exec(`UPDATE findings SET evidence_version=evidence_version+1,verification_version=verification_version+1 WHERE id=$1`, record.FindingID); err != nil {
				t.Fatal(err)
			}
			assertRetry := func() {
				t.Helper()
				got, e := s.createTaskStep(ctx, row, task, args, intent)
				if e != nil || got == nil || got.ID != first.ID || got.InputEvidenceVersion != first.InputEvidenceVersion || got.InputVerificationVersion != first.InputVerificationVersion || got.Fingerprint != legacyFingerprint {
					t.Fatalf("retry changed original: %+v, %v", got, e)
				}
			}
			assertRetry()
			changed := args
			changed.Notes += " changed"
			if _, err = s.createTaskStep(ctx, row, task, changed, intent); err == nil {
				t.Fatal("changed request reused original key")
			}
			if intent != nil {
				if err = task.Store.SetNodeState(*intent, "done"); err != nil {
					t.Fatal(err)
				}
			}
			if err = s.m.SetTaskStatus(task.ID, "done"); err != nil {
				t.Fatal(err)
			}
			assertRetry()
			changed = args
			changed.RequestKey = "new-work-after-completion"
			if _, err = s.createTaskStep(ctx, row, task, changed, intent); err == nil {
				t.Fatal("retry authorized new work after completion")
			}
			steps, err := s.m.pg.TaskSteps(ctx, row.TaskID)
			if err != nil || len(steps) != 1 {
				t.Fatalf("retry duplicated steps: %d, %v", len(steps), err)
			}
		})
	}
}

func TestWorkflowRemainingConcurrentRetryUsesOneStep(t *testing.T) {
	s, _, row, task, ctx, record := workflowFixture(t)
	s.workflowMu.Lock()
	defer s.workflowMu.Unlock()
	args := taskStepArgs{Kind: "reproduce", FindingID: record.FindingID, Notes: "Owned concurrent fixture", RequestKey: "concurrent"}
	var wg sync.WaitGroup
	ids := make(chan int64, 8)
	for range 8 {
		wg.Go(func() {
			step, err := s.createTaskStep(ctx, row, task, args, nil)
			if err != nil {
				t.Error(err)
				return
			}
			ids <- step.ID
		})
	}
	wg.Wait()
	close(ids)
	var first int64
	for id := range ids {
		if first == 0 {
			first = id
		}
		if first != id {
			t.Fatal("concurrent retry duplicated work")
		}
	}
	if first == 0 {
		t.Fatal("no step created")
	}
	defer s.m.pg.FinishTaskStep(ctx, first, "cancelled", map[string]any{"reason": "Fixture finished"})
}

func TestWorkflowRemainingAnalysisHashAndLegacyReceipts(t *testing.T) {
	s, c, row, task, ctx, _ := workflowFixture(t)
	_, frame, err := s.delegationCaller(ctx)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := task.Store.AddIntent(map[string]any{"text": "Owned analysis fixture"}, 1, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	job, err := s.m.pg.CreateAgentDelegation(ctx, c.ID, c.ID, frame.RunID, 1, "js_analyst", "native", "Owned hash fixture", nil, []string{"audit.md"}, db.DelegationRequest{AnalysisTaskID: &row.TaskID, RequestedByIntentID: &intent})
	if err != nil {
		t.Fatal(err)
	}
	source := t.TempDir()
	if err = os.WriteFile(filepath.Join(source, "audit.md"), []byte("ORIGINAL"), 0600); err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("delegations/%d/audit.md", job.ID)
	parent := s.reviewArtifactRoot(row, "controller")
	if err = os.MkdirAll(parent, 0700); err != nil {
		t.Fatal(err)
	}
	size, digest, err := copyDelegationArtifact(source, "audit.md", parent, filepath.FromSlash(path), "")
	if err != nil || size != 8 || digest != fmt.Sprintf("%x", sha256.Sum256([]byte("ORIGINAL"))) {
		t.Fatalf("invalid delivery receipt: %d %s %v", size, digest, err)
	}
	artifacts, _ := json.Marshal([]map[string]any{{"path": path, "size": size, "sha256": digest}})
	if err = s.m.pg.FinishAgentDelegation(job.ID, "completed", "Owned fixture", "", artifacts); err != nil {
		t.Fatal(err)
	}
	job, err = s.m.pg.AgentDelegation(job.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, before, err := s.taskReviewManifest(ctx, row, task)
	if err != nil || len(before) != 1 || !before[0].MatchesExpected || before[0].IntegrityStatus != "verified" {
		t.Fatalf("original not verified: %+v %v", before, err)
	}
	forwarded, err := s.copyExecutorAnalysisFiles(job)
	if err != nil || len(forwarded) != 1 || forwarded[0]["sha256"] != digest || forwarded[0]["integrity_verified"] != true {
		t.Fatalf("executor receipt missing: %+v %v", forwarded, err)
	}
	if err = os.WriteFile(filepath.Join(parent, filepath.FromSlash(path)), []byte("MUTATED!"), 0600); err != nil {
		t.Fatal(err)
	}
	_, after, err := s.taskReviewManifest(ctx, row, task)
	if err != nil || len(after) != 1 || after[0].MatchesExpected || after[0].IntegrityStatus != "mismatch" || after[0].SHA256 == before[0].SHA256 {
		t.Fatalf("same-size replacement accepted: %+v %v", after, err)
	}
	if _, err = s.copyExecutorAnalysisFiles(job); err == nil {
		t.Fatal("mutated content forwarded to executor")
	}
	if _, err = os.Stat(filepath.Join(s.m.dir, "tasks", task.ID, fmt.Sprintf("i%d", intent), "analysis-results", fmt.Sprint(job.ID), "audit.md")); !os.IsNotExist(err) {
		t.Fatal("failed copy left a usable artifact")
	}
	// The backend must also reject acceptance, even if a reviewer ignores the
	// manifest mismatch and tries to submit an accepted verdict directly.
	reviewer, err := s.m.pg.CreateAgentDelegation(ctx, c.ID, c.ID, frame.RunID, 1, "review_assistant", "native", "Owned readonly fixture", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.m.pg.StartAgentDelegation(reviewer.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.m.pg.Exec(`UPDATE agent_task_runs SET review_delegation_id=$2,capture_required=false WHERE task_id=$1`, row.TaskID, reviewer.ID); err != nil {
		t.Fatal(err)
	}
	goal, err := task.Store.AddGoal(map[string]any{"text": "Verify actual fixture artifact"}, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err = task.Store.SetNodeState(goal, "met"); err != nil {
		t.Fatal(err)
	}
	if err = task.Store.SetNodeState(intent, "done"); err != nil {
		t.Fatal(err)
	}
	if err = s.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	s.engine.emitActivity(task, db.Activity{Kind: "tool_result", Tool: "owned_fixture", Summary: "Owned fixture observation"})
	var evidenceID int64
	if err = s.m.pg.QueryRow(`SELECT max(id) FROM activity WHERE exploration_id=$1 AND kind='tool_result' AND NOT is_error`, task.ExpID).Scan(&evidenceID); err != nil {
		t.Fatal(err)
	}
	child, err := s.m.pg.GetConversation(reviewer.ChildConversationID)
	if err != nil {
		t.Fatal(err)
	}
	reviewCtx := agent.WithTaskEvidenceReview(s.prepareDelegationContext(ctx, child), row.TaskID)
	if err = s.recordAgentTaskReview(reviewCtx, "accepted", "Owned fixture", []int64{evidenceID}); err == nil || !strings.Contains(err.Error(), "文件缺失或校验不一致") {
		t.Fatalf("backend did not reject same-size mutation for integrity mismatch: %v", err)
	}
	legacy, _ := json.Marshal([]map[string]any{{"path": path, "size": size}})
	if _, err = s.m.pg.Exec(`UPDATE agent_delegations SET artifacts=$2 WHERE id=$1`, job.ID, string(legacy)); err != nil {
		t.Fatal(err)
	}
	_, files, err := s.taskReviewManifest(ctx, row, task)
	if err != nil || len(files) != 1 || files[0].MatchesExpected || files[0].IntegrityStatus != "unrecorded" {
		t.Fatalf("legacy receipt falsely verified: %+v %v", files, err)
	}
	if err = s.recordAgentTaskReview(reviewCtx, "accepted", "Legacy receipt requires manual content review; no delivery hash recorded", []int64{evidenceID}); err != nil {
		t.Fatalf("legacy review compatibility changed: %v", err)
	}
}
