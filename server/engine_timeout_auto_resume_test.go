package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"lansu/agent"
	"lansu/db"
)

func newTimeoutAutoResumeTestServer(t *testing.T, m *Manager) *Server {
	t.Helper()
	s := newAdmissionTestServer(m, nil)
	provider := &scriptedLLMProvider{err: errors.New("test final planner unavailable")}
	planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 1)
	worker := &agent.Worker{}
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		return planner, worker
	})
	s.engine.SetTimeoutAutoResumeHandler(s.autoResumeTimedOutTask)
	return s
}

func restoreTimeoutAutoResumeSetting(t *testing.T, m *Manager) func() {
	t.Helper()
	prev := m.TimeoutAutoResumeMax()
	return func() {
		if err := m.SetTimeoutAutoResumeMax(prev); err != nil {
			t.Errorf("restore timeout auto-resume setting: %v", err)
		}
	}
}

func TestWindowMadeProgress(t *testing.T) {
	base := db.TimeoutProgressBaseline{
		Captured:          true,
		DistinctFacts:     2,
		AttackSurface:     3,
		SurfaceKnown:      true,
		EvidenceReady:     1,
		ConfirmedFindings: 0,
		FindingCursor:     10,
	}
	for _, tc := range []struct {
		name     string
		current  progressSample
		baseline db.TimeoutProgressBaseline
		want     bool
	}{
		{
			name:     "zero progress",
			current:  progressSample{distinctFacts: 2, attackSurface: 3, surfaceKnown: true, evidenceReady: 1, confirmedFindings: 0, newFindings: 0},
			baseline: base,
			want:     false,
		},
		{
			name:     "new distinct fact",
			current:  progressSample{distinctFacts: 3, attackSurface: 3, surfaceKnown: true, evidenceReady: 1},
			baseline: base,
			want:     true,
		},
		{
			name:     "new finding",
			current:  progressSample{distinctFacts: 2, attackSurface: 3, surfaceKnown: true, evidenceReady: 1, newFindings: 1},
			baseline: base,
			want:     true,
		},
		{
			name:     "promoted evidence ready",
			current:  progressSample{distinctFacts: 2, attackSurface: 3, surfaceKnown: true, evidenceReady: 2},
			baseline: base,
			want:     true,
		},
		{
			name:     "promoted confirmed finding",
			current:  progressSample{distinctFacts: 2, attackSurface: 3, surfaceKnown: true, evidenceReady: 1, confirmedFindings: 1},
			baseline: base,
			want:     true,
		},
		{
			name:     "expanded attack surface when known",
			current:  progressSample{distinctFacts: 2, attackSurface: 4, surfaceKnown: true, evidenceReady: 1},
			baseline: base,
			want:     true,
		},
		{
			name:     "uncaptured baseline ignores historical facts and findings",
			current:  progressSample{distinctFacts: 3, attackSurface: 4, surfaceKnown: true, evidenceReady: 2, confirmedFindings: 1, newFindings: 2},
			baseline: db.TimeoutProgressBaseline{},
			want:     false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := windowMadeProgress(tc.current, tc.baseline); got != tc.want {
				t.Fatalf("windowMadeProgress=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestTimeoutAutoResumeSettingsAndDefault(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	defer restoreTimeoutAutoResumeSetting(t, m)()

	if err := m.SetTimeoutAutoResumeMax(-1); err == nil {
		t.Fatal("expected negative task_timeout_auto_resume_max to be rejected")
	}
	if err := m.SetTimeoutAutoResumeMax(defaultTimeoutAutoResumeMax); err != nil {
		t.Fatal(err)
	}
	if got := m.TimeoutAutoResumeMax(); got != 2 {
		t.Fatalf("default TimeoutAutoResumeMax=%d, want 2", got)
	}

	s := newAdmissionTestServer(m, nil)
	body, _ := json.Marshal(map[string]any{"task_timeout_auto_resume_max": 4})
	req := httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.putSettings(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("putSettings status=%d body=%s", w.Code, w.Body.String())
	}
	if got := m.TimeoutAutoResumeMax(); got != 4 {
		t.Fatalf("updated TimeoutAutoResumeMax=%d, want 4", got)
	}
	if got := s.settingsPayload()["task_timeout_auto_resume_max"]; got != 4 {
		t.Fatalf("settingsPayload[task_timeout_auto_resume_max]=%v, want 4", got)
	}

	badBody, _ := json.Marshal(map[string]any{"task_timeout_auto_resume_max": -2})
	badReq := httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader(badBody))
	badW := httptest.NewRecorder()
	s.putSettings(badW, badReq)
	if badW.Code != http.StatusBadRequest {
		t.Fatalf("negative putSettings status=%d, want 400", badW.Code)
	}
}

func TestTimeoutAutoResumeProgressAndCap(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	defer restoreTimeoutAutoResumeSetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTimeoutAutoResumeMax(2); err != nil {
		t.Fatal(err)
	}

	task, err := m.CreateTaskWithOptions("auto-resume cap", "goal", db.TaskCreateOptions{TimeoutSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	if _, err := task.Store.AddIntent(map[string]any{"title": "keep exploring"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}

	s := newTimeoutAutoResumeTestServer(t, m)

	// Window 1: real new fact + open intent -> auto-resume #1.
	s.engine.stampFirstRun(task)
	if _, err := task.Store.AddNode("fact", map[string]any{"title": "fact-1", "text": "discovered endpoint /a"}, 0, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}
	s.engine.settleTask(context.Background(), task, db.StopReasonDeadline)
	state := task.lifecycleSnapshot()
	if state.Status != "running" || state.TimeoutAutoResumeCount != 1 || state.DeadlineAt != 0 {
		t.Fatalf("after auto-resume #1: status=%q count=%d deadline=%d", state.Status, state.TimeoutAutoResumeCount, state.DeadlineAt)
	}
	if s.engine.isSettling(task.ID) {
		t.Fatal("settling marker should be cleared after auto-resume #1")
	}

	// Window 2: another real new fact -> auto-resume #2 (reaches cap 2).
	s.engine.stampFirstRun(task)
	if _, err := task.Store.AddNode("fact", map[string]any{"title": "fact-2", "text": "discovered endpoint /b"}, 0, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}
	s.engine.settleTask(context.Background(), task, db.StopReasonDeadline)
	state = task.lifecycleSnapshot()
	if state.Status != "running" || state.TimeoutAutoResumeCount != 2 {
		t.Fatalf("after auto-resume #2: status=%q count=%d", state.Status, state.TimeoutAutoResumeCount)
	}

	// Window 3: even with another new fact, cap (2/2) is exhausted -> terminal timeout.
	s.engine.stampFirstRun(task)
	if _, err := task.Store.AddNode("fact", map[string]any{"title": "fact-3", "text": "discovered endpoint /c"}, 0, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}
	s.engine.settleTask(context.Background(), task, db.StopReasonDeadline)
	state = task.lifecycleSnapshot()
	if state.Status != "timeout" || state.StopReason != db.StopReasonDeadline || state.TimeoutAutoResumeCount != 2 {
		t.Fatalf("after cap exhausted: status=%q reason=%q count=%d", state.Status, state.StopReason, state.TimeoutAutoResumeCount)
	}
}

func TestTimeoutAutoResumeZeroProgressStaysTimeout(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	defer restoreTimeoutAutoResumeSetting(t, m)()
	if err := m.SetTimeoutAutoResumeMax(2); err != nil {
		t.Fatal(err)
	}

	task, err := m.CreateTaskWithOptions("zero progress", "goal", db.TaskCreateOptions{TimeoutSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	if _, err := task.Store.AddIntent(map[string]any{"title": "stalled intent"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}

	s := newTimeoutAutoResumeTestServer(t, m)
	s.engine.stampFirstRun(task)

	// No progress added during window -> must settle to terminal timeout.
	s.engine.settleTask(context.Background(), task, db.StopReasonDeadline)
	state := task.lifecycleSnapshot()
	if state.Status != "timeout" || state.TimeoutAutoResumeCount != 0 {
		t.Fatalf("zero-progress task should stay timeout: status=%q count=%d", state.Status, state.TimeoutAutoResumeCount)
	}
}

func TestTimeoutAutoResumeNoUnfinishedIntentsStaysTimeout(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	defer restoreTimeoutAutoResumeSetting(t, m)()
	if err := m.SetTimeoutAutoResumeMax(2); err != nil {
		t.Fatal(err)
	}

	task, err := m.CreateTaskWithOptions("no intents", "goal", db.TaskCreateOptions{TimeoutSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	s := newTimeoutAutoResumeTestServer(t, m)
	s.engine.stampFirstRun(task)
	if _, err := task.Store.AddNode("fact", map[string]any{"title": "fact-only", "text": "progress without intents"}, 0, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}

	s.engine.settleTask(context.Background(), task, db.StopReasonDeadline)
	state := task.lifecycleSnapshot()
	if state.Status != "timeout" || state.TimeoutAutoResumeCount != 0 {
		t.Fatalf("task with no unfinished intents should stay timeout: status=%q count=%d", state.Status, state.TimeoutAutoResumeCount)
	}
}

func TestTimeoutAutoResumeQueuesUnderConcurrencyLimit(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	defer restoreTimeoutAutoResumeSetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTimeoutAutoResumeMax(2); err != nil {
		t.Fatal(err)
	}

	running, err := m.CreateTaskWithOptions("timed-out runner", "goal", db.TaskCreateOptions{TimeoutSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	waiting, err := m.CreateTaskWithOptions("queued waiter", "goal", db.TaskCreateOptions{TimeoutSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.DeleteTask(running.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(waiting.ID, DeleteTaskOptions{})
	}()
	if _, err := running.Store.AddIntent(map[string]any{"title": "open intent"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	if err := m.EnqueueTask(waiting.ID, "resume"); err != nil {
		t.Fatal(err)
	}

	s := newTimeoutAutoResumeTestServer(t, m)
	s.engine.stampFirstRun(running)
	if _, err := running.Store.AddNode("fact", map[string]any{"title": "fact-queue", "text": "real gain"}, 0, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}

	s.engine.settleTask(context.Background(), running, db.StopReasonDeadline)

	rState := running.lifecycleSnapshot()
	if rState.Status != "running" || !rState.Queued || rState.TimeoutAutoResumeCount != 1 || rState.DeadlineAt != 0 {
		t.Fatalf("auto-resumed task should yield to FIFO queue: status=%q queued=%v count=%d deadline=%d",
			rState.Status, rState.Queued, rState.TimeoutAutoResumeCount, rState.DeadlineAt)
	}
	// Wait briefly for the async reconcileConcurrency() to promote the queued waiter.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !waiting.lifecycleSnapshot().Queued {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if waiting.lifecycleSnapshot().Queued {
		t.Fatal("queued waiter was not promoted after timed-out runner yielded slot")
	}
}

func TestTimeoutAutoResumeRespectsManualPauseAndRestartPersistence(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	defer restoreTimeoutAutoResumeSetting(t, m)()
	if err := m.SetTimeoutAutoResumeMax(2); err != nil {
		t.Fatal(err)
	}

	task, err := m.CreateTaskWithOptions("pause and restart", "goal", db.TaskCreateOptions{TimeoutSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	if _, err := task.Store.AddIntent(map[string]any{"title": "open intent"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}

	s := newTimeoutAutoResumeTestServer(t, m)
	s.engine.stampFirstRun(task)
	if _, err := task.Store.AddNode("fact", map[string]any{"title": "fact-persist", "text": "persisted gain"}, 0, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}

	// Simulate manual pause before deadline settlement: must not auto-resume.
	s.engine.Pause(task.ID, agent.Causef("user_pause", "用户暂停", "手动暂停"))
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	if s.engine.tryTimeoutAutoResume(task) {
		t.Fatal("manually paused task must not auto-resume")
	}
	if resumed, _, err := s.autoResumeTimedOutTask(task); err != nil || resumed {
		t.Fatalf("autoResumeTimedOutTask on paused task: resumed=%v err=%v", resumed, err)
	}

	// Unpause, auto-resume once, stamp next window baseline, and verify DB persistence across reload.
	if err := m.ApplyTaskAdmission(task.ID, task.lifecycleSnapshot().Status, "running", false, "resume", false); err != nil {
		t.Fatal(err)
	}
	s.engine.Resume(task)
	if !s.engine.tryTimeoutAutoResume(task) {
		t.Fatal("expected unpaused task with progress to auto-resume")
	}
	s.engine.stampFirstRun(task)

	id, _ := strconv.ParseInt(task.ID, 10, 64)
	reloaded, err := m.pg.GetTask(id)
	if err != nil || reloaded == nil {
		t.Fatalf("GetTask(%d): %v", id, err)
	}
	if reloaded.TimeoutAutoResumeCount != 1 {
		t.Fatalf("persisted TimeoutAutoResumeCount=%d, want 1", reloaded.TimeoutAutoResumeCount)
	}
	if !reloaded.TimeoutProgressBaseline.Captured || reloaded.TimeoutProgressBaseline.DistinctFacts < 1 {
		t.Fatalf("persisted TimeoutProgressBaseline=%+v, want captured with distinct_facts>=1", reloaded.TimeoutProgressBaseline)
	}

	// Manual revival from terminal timeout resets timeout_auto_resume_count to 0.
	if _, err := m.SetTaskStatusGuardedReason(task.ID, "timeout", db.StopReasonDeadline); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyTaskAdmission(task.ID, "timeout", "running", false, "resume", false); err != nil {
		t.Fatal(err)
	}
	if got := task.lifecycleSnapshot().TimeoutAutoResumeCount; got != 0 {
		t.Fatalf("manual revival should reset TimeoutAutoResumeCount to 0, got %d", got)
	}
}

func TestNoResultStopDoesNotAutoResume(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	defer restoreTimeoutAutoResumeSetting(t, m)()
	if err := m.SetTimeoutAutoResumeMax(2); err != nil {
		t.Fatal(err)
	}

	task, err := m.CreateTaskWithOptions("no-result stop", "goal", db.TaskCreateOptions{TimeoutSeconds: 60, NoResultSeconds: 30})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	if _, err := task.Store.AddIntent(map[string]any{"title": "open intent"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}

	s := newTimeoutAutoResumeTestServer(t, m)
	s.engine.stampFirstRun(task)
	if _, err := task.Store.AddNode("fact", map[string]any{"title": "fact-nr", "text": "fact does not satisfy no-result stop"}, 0, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}

	s.engine.settleTask(context.Background(), task, db.StopReasonNoResult)
	state := task.lifecycleSnapshot()
	if state.Status != "timeout" || state.StopReason != db.StopReasonNoResult || state.TimeoutAutoResumeCount != 0 {
		t.Fatalf("no_result settle must not auto-resume: status=%q reason=%q count=%d", state.Status, state.StopReason, state.TimeoutAutoResumeCount)
	}
}

func TestStampFirstRunConcurrentCallersWaitForDeadline(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTaskWithOptions("concurrent stamp", "goal", db.TaskCreateOptions{TimeoutSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	s := newTimeoutAutoResumeTestServer(t, m)
	const callers = 8
	start := make(chan struct{})
	deadlines := make([]int64, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			s.engine.stampFirstRun(task)
			deadlines[idx] = s.engine.taskDeadline(task)
		}(i)
	}
	close(start)
	wg.Wait()

	for i, dl := range deadlines {
		if dl <= 0 {
			t.Fatalf("caller %d observed empty deadline %d after stampFirstRun", i, dl)
		}
	}
}

func TestTimeoutAutoResumeSkipsWhenInflightWorkersRemain(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	defer restoreTimeoutAutoResumeSetting(t, m)()
	if err := m.SetTimeoutAutoResumeMax(2); err != nil {
		t.Fatal(err)
	}

	task, err := m.CreateTaskWithOptions("inflight drain guard", "goal", db.TaskCreateOptions{TimeoutSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	if _, err := task.Store.AddIntent(map[string]any{"title": "open intent"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}

	s := newTimeoutAutoResumeTestServer(t, m)
	s.engine.stampFirstRun(task)
	if _, err := task.Store.AddNode("fact", map[string]any{"title": "fact-inflight", "text": "real gain"}, 0, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}

	// Simulate a cancelled worker still unwinding after drain grace.
	if !s.engine.beginTaskOperation(task.ID) {
		t.Fatal("beginTaskOperation failed")
	}
	if s.engine.tryTimeoutAutoResume(task) {
		s.engine.decInflight(task.ID)
		t.Fatal("tryTimeoutAutoResume must not reopen task while in-flight operations remain")
	}
	s.engine.decInflight(task.ID)

	if !s.engine.tryTimeoutAutoResume(task) {
		t.Fatal("tryTimeoutAutoResume should succeed once in-flight count reaches zero")
	}
}
