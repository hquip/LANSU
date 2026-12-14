package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"lansu/agent"
	"lansu/db"
	"xbai/llm"
)

func TestConvergeAfterStaticFindingValidationWithoutPlanner(t *testing.T) {
	const first, second = "path traversal", "open redirect"
	for _, tt := range []struct {
		name           string
		goalClasses    []string
		findingClasses []string
		wantDone       bool
	}{
		{name: "all goals matched", goalClasses: []string{first, second}, findingClasses: []string{first, second}, wantDone: true},
		{name: "different vulnclass", goalClasses: []string{first, second}, findingClasses: []string{first}},
		{name: "no vulnclass", goalClasses: []string{first, ""}, findingClasses: []string{first}},
		{name: "two goals share a vulnclass", goalClasses: []string{first, first}, findingClasses: []string{first}},
		{name: "two findings share a vulnclass", goalClasses: []string{first}, findingClasses: []string{first, first}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := NewManager(t.TempDir(), "")
			if err != nil {
				t.Skipf("postgres unavailable (%v) - skipping", err)
			}
			defer m.Close()
			s := newAdmissionTestServer(m, func(*Task) bool { return false })
			task, err := m.CreateTaskWithOptions("static-validation", "check known findings", db.TaskCreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
			if err := m.SetTaskStatus(task.ID, "running"); err != nil {
				t.Fatal(err)
			}
			taskID, err := strconv.ParseInt(task.ID, 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			var goalIDs []int64
			for i, class := range tt.goalClasses {
				id, err := task.Store.AddGoal(map[string]any{"text": fmt.Sprintf("validate target %d", i), "vulnclass": class}, "fixture")
				if err != nil {
					t.Fatal(err)
				}
				goalIDs = append(goalIDs, id)
			}
			var findingNodes []int64
			for _, class := range tt.findingClasses {
				findingNodes = append(findingNodes, insertStaticFindingValidation(t, m, task, taskID, class))
			}
			if tt.wantDone {
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				loopDone := make(chan struct{})
				go func() {
					defer close(loopDone)
					s.engine.plannerLoop(ctx, task)
				}()
				defer func() { cancel(); <-loopDone }()
				s.notifyTaskValidationProgress(ctx, taskID)
				poll := time.NewTicker(10 * time.Millisecond)
				defer poll.Stop()
				for task.lifecycleSnapshot().Status != "done" {
					select {
					case <-ctx.Done():
						t.Fatalf("task did not converge without a planner: %+v", task.lifecycleSnapshot())
					case <-poll.C:
					}
				}
				for _, id := range goalIDs {
					g, err := task.Store.GetNode(id)
					if err != nil || g == nil || g.State != "abandoned" || !strings.Contains(string(g.Payload), "未判定达成") {
						t.Fatalf("expected recorded validation settlement, got %+v, %v", g, err)
					}
				}
				for _, node := range findingNodes {
					if task.Store.IsVerifiedFinding(node) {
						t.Fatal("static finding was promoted")
					}
				}
				if task.lifecycleSnapshot().StopReason != db.StopReasonFrontierEmpty {
					t.Fatal("task used the wrong stop reason")
				}
				return
			}
			if revision, matches, err := task.Store.ValidatedGoalMatches(t.Context(), taskID); err != nil || revision != "" || len(matches) != 0 {
				t.Fatalf("unexpected settlement match: %q, %+v, %v", revision, matches, err)
			}
			if s.engine.trySettleValidationGoals(t.Context(), task, "") || task.lifecycleSnapshot().Status != "running" {
				t.Fatal("unmatched goal must prevent fallback convergence")
			}
			for _, id := range goalIDs {
				g, err := task.Store.GetNode(id)
				if err != nil || g == nil || g.State != "open" {
					t.Fatalf("goal %d was changed despite an unmatched goal: %+v, %v", id, g, err)
				}
			}
		})
	}
}

func insertStaticFindingValidation(t *testing.T, m *Manager, task *Task, taskID int64, class string) int64 {
	t.Helper()
	node, err := task.Store.AddNode(db.KindFinding, map[string]any{"verification_state": "candidate"}, 0, "candidate", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	var findingID int64
	if err := m.pg.QueryRow(`INSERT INTO findings(task_id,node_id,name,severity,vulnclass,verification_state,verification_version)
		VALUES($1,$2,'fixture','medium',$3,'candidate',1) RETURNING id`, taskID, node, class).Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`INSERT INTO finding_validations(finding_id,version,evidence_version,payload,snapshots,fingerprint)
		VALUES($1,1,0,'{"mode":"static"}','[]','fixture')`, findingID); err != nil {
		t.Fatal(err)
	}
	return node
}

func TestFindingValidationFollowUpReentersPlannerBeforeSettlement(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	s := newAdmissionTestServer(m, nil)
	task, err := m.CreateTaskWithOptions("validation-follow-up", "validate known findings", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	const class = "path traversal"
	goal, err := task.Store.AddGoal(map[string]any{"text": "validate the reported file access", "vulnclass": class}, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	insertStaticFindingValidation(t, m, task, taskID, class)

	const followUp = "follow-up result without a new finding version"
	seen := make(chan error, 1)
	calls := 0
	provider := retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		calls++
		if calls == 1 {
			if !strings.Contains(strings.Join(req.System, "\n"), "覆盖常规必须派单规则") {
				seen <- errors.New("first round did not receive the validation-complete trigger")
			} else if intent, err := task.Store.AddIntent(map[string]any{"summary": followUp}, 0, nil, "fixture"); err != nil {
				seen <- err
			} else if err := task.Store.SetIntentState(intent, "done"); err != nil {
				seen <- err
			} else {
				task.NotifyDone(intent)
			}
		} else if calls == 2 {
			want := "（" + followUp + "）的 worker 结束"
			for _, msg := range req.Messages {
				if strings.Contains(msg.Text(), want) {
					seen <- nil
					return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("reviewed")}), "end_turn", llm.TokenUsage{}, nil
				}
			}
			seen <- errors.New("second round did not receive the follow-up completion trigger")
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("reviewed")}), "end_turn", llm.TokenUsage{}, nil
	}}
	planner := agent.NewPlanner(provider, "fixture", m.dir, nil, 200000, 3)
	planner.SetNonStreaming(func() bool { return true })
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, nil })
	s.engine.debounce = time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		s.engine.plannerLoop(ctx, task)
	}()
	defer func() { cancel(); <-loopDone }()
	s.notifyTaskValidationProgress(ctx, taskID)
	select {
	case err := <-seen:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatalf("planner missed the follow-up; task status = %q", task.lifecycleSnapshot().Status)
	}
	if n, err := task.Store.GetNode(goal); err != nil || n == nil || n.State != "open" {
		t.Fatalf("goal settled before the planner could process the follow-up: %+v, %v", n, err)
	}
}

func TestConvergeAfterFindingValidationsIfReady(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	s := newAdmissionTestServer(m, nil)

	task, err := m.CreateTaskWithOptions("validation-convergence", "discover and validate all findings", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	if _, err := m.SetTaskStatusGuardedReason(task.ID, "running", ""); err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}

	// 1. No findings yet -> must not converge.
	if s.engine.convergeAfterFindingValidationsIfReady(context.Background(), task, db.ResearchPendingSummary{}) {
		t.Fatal("expected no convergence when task has 0 findings")
	}

	// Insert two findings for this task.
	var f1, f2 int64
	if err := m.pg.QueryRow(`INSERT INTO findings(task_id, name, severity, verification_state, verification_version) VALUES($1, 'sqli-1', 'high', 'candidate', 1) RETURNING id`, taskID).Scan(&f1); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.QueryRow(`INSERT INTO findings(task_id, name, severity, verification_state, verification_version) VALUES($1, 'xss-2', 'medium', 'candidate', 1) RETURNING id`, taskID).Scan(&f2); err != nil {
		t.Fatal(err)
	}

	// 2. Only 1/2 findings validated -> must not converge, and notifyTaskValidationProgress must not wake.
	if _, err := m.pg.Exec(`INSERT INTO finding_validations(finding_id, version, evidence_version, payload, snapshots, fingerprint) VALUES($1, 1, 0, '{}'::jsonb, '[]'::jsonb, 'fp-1')`, f1); err != nil {
		t.Fatal(err)
	}
	// Drain any existing notification on task.notify.
	select {
	case <-task.notify:
	default:
	}
	s.notifyTaskValidationProgress(context.Background(), taskID)
	select {
	case <-task.notify:
		t.Fatal("expected no notify while findings remain unvalidated")
	default:
	}
	if s.engine.convergeAfterFindingValidationsIfReady(context.Background(), task, db.ResearchPendingSummary{}) {
		t.Fatal("expected no convergence while 1/2 findings remain unvalidated")
	}

	// 3. Validate second finding (2/2), but an active intent still exists -> must not converge or notify.
	if _, err := m.pg.Exec(`INSERT INTO finding_validations(finding_id, version, evidence_version, payload, snapshots, fingerprint) VALUES($1, 1, 0, '{}'::jsonb, '[]'::jsonb, 'fp-2')`, f2); err != nil {
		t.Fatal(err)
	}
	intentID, err := task.Store.AddIntent(map[string]any{"title": "deep-dive-endpoint"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	s.notifyTaskValidationProgress(context.Background(), taskID)
	select {
	case <-task.notify:
		t.Fatal("expected no notify while active intent exists")
	default:
	}
	if s.engine.convergeAfterFindingValidationsIfReady(context.Background(), task, db.ResearchPendingSummary{}) {
		t.Fatal("expected no convergence while active intent exists")
	}

	// 4. Close the intent, but blocking pending research exists -> must not converge.
	if err := task.Store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	if s.engine.convergeAfterFindingValidationsIfReady(context.Background(), task, db.ResearchPendingSummary{Blocking: 1}) {
		t.Fatal("expected no convergence while blocking research is pending")
	}

	// 5. All intents closed + all 2/2 findings validated -> notifyTaskValidationProgress wakes planner.
	s.notifyTaskValidationProgress(context.Background(), taskID)
	select {
	case <-task.notify:
	default:
		t.Fatal("expected notify when all intents are closed and all findings have validations")
	}

	// 6. Stale validation (verification_version or evidence_version bumped) -> must not notify or converge.
	if _, err := m.pg.Exec(`UPDATE findings SET verification_version = 2 WHERE id = $1`, f2); err != nil {
		t.Fatal(err)
	}
	s.notifyTaskValidationProgress(context.Background(), taskID)
	select {
	case <-task.notify:
		t.Fatal("expected no notify when a finding validation is stale (verification_version bumped)")
	default:
	}
	if s.engine.convergeAfterFindingValidationsIfReady(context.Background(), task, db.ResearchPendingSummary{}) {
		t.Fatal("expected no convergence when a finding validation is stale (verification_version bumped)")
	}
	if _, err := m.pg.Exec(`UPDATE findings SET verification_version = 1, evidence_version = 2 WHERE id = $1`, f2); err != nil {
		t.Fatal(err)
	}
	if s.engine.convergeAfterFindingValidationsIfReady(context.Background(), task, db.ResearchPendingSummary{}) {
		t.Fatal("expected no convergence when a finding validation is stale (evidence_version bumped)")
	}
	// Restore current versions on f2.
	if _, err := m.pg.Exec(`UPDATE findings SET verification_version = 1, evidence_version = 0 WHERE id = $1`, f2); err != nil {
		t.Fatal(err)
	}

	// 7. Unmet open goal -> must not auto-close task even when all intents are closed and findings validated.
	goalID, err := task.Store.AddGoal(map[string]any{"text": "produce final report", "vulnclass": ""}, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if s.engine.convergeAfterFindingValidationsIfReady(context.Background(), task, db.ResearchPendingSummary{}) {
		t.Fatal("expected no convergence while an open goal remains unmet")
	}

	// 8. Mark the open goal as met -> now converges to done.
	if err := task.Store.SetNodeState(goalID, "met"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`INSERT INTO finding_review_queue(finding_id, version) VALUES($1, 1)`, f2); err != nil {
		t.Fatal(err)
	}
	if s.engine.convergeAfterFindingValidationsIfReady(t.Context(), task, db.ResearchPendingSummary{}) {
		t.Fatal("task must not converge while a current review is pending, even with no open goals")
	}
	if err := m.pg.ReviewFindingVerification(t.Context(), f2, 1, "human", "inconclusive", "Evidence was insufficient.", "The ordinary response was not ruled out."); err != nil {
		t.Fatal(err)
	}
	if !s.engine.convergeAfterFindingValidationsIfReady(context.Background(), task, db.ResearchPendingSummary{}) {
		t.Fatal("expected convergence when all goals are met, all intents are closed, and all findings are validated")
	}
	state := task.lifecycleSnapshot()
	if state.Status != "done" || state.StopReason != db.StopReasonFrontierEmpty {
		t.Fatalf("unexpected task state after convergence: status=%q stop_reason=%q", state.Status, state.StopReason)
	}
}

func TestPlannerSettlesExhaustedValidationGoals(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	s := newAdmissionTestServer(m, nil)
	task, err := m.CreateTaskWithOptions("validation-dispositions", "validate known findings", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	const text = "validate the reported response issue"
	goal, err := task.Store.AddGoal(map[string]any{"text": text}, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	const reason = "Relevant validation is complete; its limitations leave no distinct follow-up."
	settle := func(finding int64, goalText string) error {
		return task.Store.SettleValidatedGoal(ctx, taskID, goal, finding, goalText, "", reason)
	}
	if _, ok := s.engine.findingValidationTrigger(ctx, task); ok || settle(1, text) == nil {
		t.Fatal("post-validation disposition must not be available with no findings")
	}
	var staticNode, thirdFinding, reviewFinding, reviewNode int64
	for _, verdict := range []string{"confirmed", "inconclusive", "candidate"} {
		nodeState, mode := "candidate", "live"
		if verdict == "confirmed" {
			nodeState = "confirmed"
		} else if verdict == "candidate" {
			mode = "static"
		}
		node, err := task.Store.AddNode(db.KindFinding, map[string]any{"summary": verdict, "verification_state": verdict}, 0, nodeState, "fixture", nil)
		if err != nil {
			t.Fatal(err)
		}
		var id int64
		if err := m.pg.QueryRow(`INSERT INTO findings(task_id,node_id,name,severity,verification_state,verification_version)
			VALUES($1,$2,$3,'medium',$3,1) RETURNING id`, taskID, node, verdict).Scan(&id); err != nil {
			t.Fatal(err)
		}
		if _, err := m.pg.Exec(`INSERT INTO finding_validations(finding_id,version,evidence_version,payload,snapshots,fingerprint)
			VALUES($1,1,$2,jsonb_build_object('mode',$3::text),'[]','fixture')`, id, 0, mode); err != nil {
			t.Fatal(err)
		}
		if mode == "static" {
			staticNode, thirdFinding = node, id
		} else if verdict == "inconclusive" {
			reviewFinding, reviewNode = id, node
		}
	}
	if _, err := m.pg.Exec(`UPDATE findings SET evidence_version=1 WHERE id=$1`, thirdFinding); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.engine.findingValidationTrigger(ctx, task); ok || settle(staticNode, text) == nil {
		t.Fatal("stale evidence validation must suppress disposition")
	}
	if _, err := m.pg.Exec(`UPDATE findings SET evidence_version=0 WHERE id=$1`, thirdFinding); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "recorded observation"}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	intent, err := task.Store.AddIntent(map[string]any{"summary": "repeat existing validation"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-task.notify:
	default:
	}
	s.notifyTaskValidationProgress(ctx, taskID)
	select {
	case <-task.notify:
	default:
		t.Fatal("current validations must wake the Planner even with open goals and queued intents")
	}
	trigger, ok := s.engine.findingValidationTrigger(ctx, task)
	if !ok || trigger.Kind != agent.TriggerFindingValidationsComplete || !strings.Contains(trigger.Detail, "3/3") {
		t.Fatalf("missing post-validation trigger: %+v", trigger)
	}
	if err := settle(staticNode, text); !errors.Is(err, db.ErrResearchPending) {
		t.Fatalf("queued work must independently block settlement: %v", err)
	}
	page, err := task.Store.ListResearchPending(ctx, "", 10, false)
	if err != nil || len(page.Items) != 1 || page.Items[0].SourceID != intent {
		t.Fatalf("could not find the queued tail intent: %+v, %v", page, err)
	}
	pending := page.Items[0]
	page, err = task.Store.DispatchResearchPending(ctx, db.ResearchDispatchInput{
		ItemID: pending.ID, Version: pending.Version, Action: "defer", Reason: "Duplicates the completed validation.",
	})
	if err != nil || page.Summary.Blocking != 0 {
		t.Fatalf("tail intent was not explicitly deferred: %+v, %v", page.Summary, err)
	}
	if err := settle(staticNode, "edited goal"); err == nil || settle(intent, text) == nil {
		t.Fatal("settlement accepted mismatched goal text or a non-finding citation")
	}
	if _, err := m.pg.Exec(`UPDATE findings SET verification_state='evidence_ready' WHERE id=$1`, reviewFinding); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`INSERT INTO finding_review_queue(finding_id,version) VALUES($1,1)`, reviewFinding); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"pending", "starting", "running"} {
		if _, err := m.pg.Exec(`UPDATE finding_review_queue SET state=$2 WHERE finding_id=$1`, reviewFinding, state); err != nil {
			t.Fatal(err)
		}
		if _, ok := s.engine.findingValidationTrigger(ctx, task); ok {
			t.Fatalf("review state %s exposed wrap-up trigger", state)
		}
		if err := settle(reviewNode, text); err == nil || !strings.Contains(err.Error(), "独立复核") {
			t.Fatalf("review state %s did not block settlement: %v", state, err)
		}
	}
	if err := m.pg.ReviewFindingVerification(ctx, reviewFinding, 1, "human", "inconclusive", "Evidence was insufficient.", "The ordinary response was not ruled out."); err != nil {
		t.Fatal(err)
	}
	if settled, err := task.Store.GetNode(goal); err != nil || settled == nil || settled.State != "open" {
		t.Fatalf("rejected settlement changed the goal: %+v, %v", settled, err)
	}
	trigger, ok = s.engine.findingValidationTrigger(ctx, task)
	if !ok {
		t.Fatal("completed inconclusive review did not restore the wrap-up trigger")
	}

	input, _ := json.Marshal(map[string]any{"goal_id": goal, "goal_text": text, "finding_node_id": staticNode, "reason": reason})
	var calls int
	provider := retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		calls++
		if calls == 1 {
			var offered bool
			for _, tool := range req.Tools {
				offered = offered || tool.Name == "settle_validated_goal"
			}
			if !offered || !strings.Contains(strings.Join(req.System, "\n"), "覆盖常规必须派单规则") {
				return llm.ChatMessage{}, "", llm.TokenUsage{}, errors.New("settlement tool or priority instruction missing")
			}
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "settle", Name: "settle_validated_goal", Input: input}}), "tool_use", llm.TokenUsage{}, nil
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("settled")}), "end_turn", llm.TokenUsage{}, nil
	}}
	planner := agent.NewPlanner(provider, "fixture", m.dir, nil, 200000, 3)
	planner.SetNonStreaming(func() bool { return true })
	var toolErrors []string
	emit := func(a db.Activity) {
		if a.Kind == "tool_result" && a.IsError {
			toolErrors = append(toolErrors, a.Summary)
		}
	}
	if met, _, err := planner.Plan(ctx, taskID, m.Assets(), task.Store, task.Goal, []agent.TriggerEvent{trigger}, emit); err != nil || met {
		t.Fatalf("planner must settle without claiming goal met: met=%t err=%v", met, err)
	}
	n, err := task.Store.GetNode(goal)
	if err != nil || n == nil || n.State != "abandoned" || !strings.Contains(string(n.Payload), reason) {
		t.Fatalf("goal disposition was not recorded: %+v, %v (tool errors: %v)", n, err, toolErrors)
	}
	if task.Store.IsVerifiedFinding(staticNode) {
		t.Fatal("static validation was incorrectly promoted to confirmed")
	}
	if err := task.Store.UpdateGoalPayload(goal, text, ""); err != nil {
		t.Fatal(err)
	}
	if open, err := task.Store.HasOpenGoal(); err != nil || open {
		t.Fatalf("unchanged goal should stay settled: open=%t err=%v", open, err)
	}
	const revisedClass = "information_disclosure"
	if err := task.Store.UpdateGoalPayload(goal, text, revisedClass); err != nil {
		t.Fatal(err)
	}
	edited, err := task.Store.GetNode(goal)
	if err != nil || edited == nil || edited.State != "open" {
		t.Fatalf("goal did not reopen after class edit: %+v, %v", edited, err)
	}
	var payload struct {
		VulnClass string          `json:"vulnclass"`
		Active    json.RawMessage `json:"validation_settlement"`
		History   []struct {
			FindingNodeID int64  `json:"finding_node_id"`
			Reason        string `json:"reason"`
			GoalText      string `json:"goal_text"`
		} `json:"validation_settlement_history"`
	}
	if err := json.Unmarshal(edited.Payload, &payload); err != nil || payload.VulnClass != revisedClass ||
		len(payload.Active) != 0 || len(payload.History) != 1 || payload.History[0].FindingNodeID != staticNode ||
		payload.History[0].Reason != reason || payload.History[0].GoalText != text {
		t.Fatalf("old settlement was not archived or new payload was lost: %s, %v", edited.Payload, err)
	}
	if s.engine.convergeAfterFindingValidationsIfReady(ctx, task, page.Summary) {
		t.Fatal("edited goal must block convergence until reevaluated")
	}
	// A completion that already observed no open goals must also lose at the write.
	for _, stopReason := range []string{db.StopReasonFrontierEmpty, db.StopReasonWorkflowFinished} {
		if won, err := m.SetTaskStatusGuardedReason(task.ID, "done", stopReason); err != nil || won {
			t.Fatalf("%s completion accepted a reopened goal: won=%t err=%v", stopReason, won, err)
		}
	}
	if status := task.lifecycleSnapshot().Status; status != "running" {
		t.Fatalf("reopened goal changed task status to %q", status)
	}
	if err := settle(staticNode, text); err == nil {
		t.Fatal("settlement generated for the old class must be rejected")
	}
	if err := task.Store.SettleValidatedGoal(ctx, taskID, goal, reviewNode, text, revisedClass, reason); err != nil {
		t.Fatalf("current goal must be able to settle after independent verdict: %v", err)
	}
	if !s.engine.convergeAfterFindingValidationsIfReady(ctx, task, page.Summary) {
		t.Fatal("all work was disposed and all findings validated, but task did not converge")
	}
}
