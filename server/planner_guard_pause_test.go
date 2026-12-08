package server

import (
	"testing"
	"time"
)

// A breaker trip must persist a real orchestrator pause (so manual resume is
// accepted), and resuming must start a fresh no-progress streak.
func TestNoProgressTripIsResumableAndResetsGuard(t *testing.T) {
	m := proxyTestManager(t)
	task, err := m.CreateTask("no-progress breaker", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	s := newAdmissionTestServer(m, nil)
	m.SetTaskControlMutex(&s.concMu)
	s.engine.SetNoProgressPauseHandler(s.handleNoProgressPause)

	g := s.engine.progressGuardFor(task.ID)
	tripped := false
	for i := 0; i < plannerNoProgressLimit; i++ {
		tripped = g.observe(0, plannerNoProgressLimit)
	}
	if !tripped {
		t.Fatal("guard did not trip at the limit")
	}
	s.engine.tripNoProgress(task, plannerNoProgressLimit)
	if !s.engine.IsPaused(task.ID) {
		t.Fatal("trip did not install the engine pause barrier")
	}
	deadline := time.Now().Add(3 * time.Second)
	for !task.lifecycleSnapshot().Paused && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := task.lifecycleSnapshot(); !got.Paused || got.PauseReason != "paused_by_orchestrator" {
		t.Fatalf("trip did not persist an orchestrator pause: %+v", got)
	}

	if _, err := s.applyTaskControl(task, "resume"); err != nil {
		t.Fatalf("manual resume after breaker trip rejected: %v", err)
	}
	if s.engine.IsPaused(task.ID) {
		t.Fatal("resume left the engine pause barrier installed")
	}
	if s.engine.progressGuardFor(task.ID).observe(0, plannerNoProgressLimit) {
		t.Fatal("resumed task re-tripped immediately on an unchanged graph")
	}
}
