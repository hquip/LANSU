package taskqueue

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"
	"xbai/operation"
)

func TestTaskCrashHelper(t *testing.T) {
	if os.Getenv("XBAI_TASK_CRASH_HELPER") != "1" {
		return
	}
	s := &Store{Root: os.Getenv("XBAI_TASK_CRASH_ROOT")}
	_, _ = s.Run(context.Background(), os.Getenv("XBAI_TASK_CRASH_ID"), func(_ context.Context, t Task, ops *operation.Store) error {
		ops.Begin(t.SessionID, "uncertain", "write", `{}`, "scope")
		os.Exit(23)
		return nil
	})
	os.Exit(24)
}
func TestRealProcessCrashRequiresReviewAndReconciliation(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	task, e := s.Add("fixture", t.TempDir(), "")
	if e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestTaskCrashHelper$")
	cmd.Env = append(os.Environ(), "XBAI_TASK_CRASH_HELPER=1", "XBAI_TASK_CRASH_ROOT="+s.Root, "XBAI_TASK_CRASH_ID="+task.ID)
	if e = cmd.Run(); e == nil {
		t.Fatal("helper did not crash")
	}
	restarted := &Store{Root: s.Root}
	recovered, e := restarted.Control(task.ID, "recover")
	if e != nil || recovered.State != "needs_review" {
		t.Fatalf("unsafe crash recovery %+v %v", recovered, e)
	}
	if e = s.Operations(task.ID).Reconcile(task.SessionID, "uncertain", "completed", "already saved"); e != nil {
		t.Fatal(e)
	}
	recovered, e = s.Control(task.ID, "resume")
	if e != nil || recovered.State != "queued" {
		t.Fatal(e)
	}
	final, e := s.Run(context.Background(), task.ID, func(_ context.Context, task Task, ops *operation.Store) error {
		out, e, replay := ops.Begin(task.SessionID, "uncertain", "write", `{}`, "scope")
		if e != nil || !replay || out != "already saved" {
			t.Fatal("reconciled effect was executed again")
		}
		return nil
	})
	if e != nil || final.State != "finished_unverified" {
		t.Fatalf("resume %+v %v", final, e)
	}
}
func TestPauseAndActiveLease(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	task, _ := s.Add("fixture", t.TempDir(), "")
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, e := s.Run(context.Background(), task.ID, func(ctx context.Context, t Task, ops *operation.Store) error {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		})
		done <- e
	}()
	<-started
	if _, e := s.Control(task.ID, "recover"); e == nil {
		t.Fatal("live task recovered by second process lease")
	}
	if _, e := s.Control(task.ID, "pause"); e != nil {
		t.Fatal(e)
	}
	select {
	case e := <-done:
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("pause did not cancel run")
	}
	row, _ := s.Get(task.ID)
	if row.State != "paused" {
		t.Fatal(row.State)
	}
}
