package taskqueue

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"strings"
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

func TestRunPreservesMetadataReadError(t *testing.T) {
	for _, missing := range []bool{false, true} {
		name := "corrupt"
		if missing {
			name = "missing"
		}
		t.Run(name, func(t *testing.T) {
			s := &Store{Root: t.TempDir()}
			task, err := s.Add("fixture", t.TempDir(), "")
			if err != nil {
				t.Fatal(err)
			}
			path, err := s.path(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			final, err := s.Run(ctx, task.ID, func(ctx context.Context, running Task, _ *operation.Store) error {
				if missing {
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				} else if err := operation.AtomicJSON(path, map[string]any{"id": task.ID, "attempts": "invalid"}); err != nil {
					t.Fatal(err)
				}
				<-ctx.Done()
				if !missing {
					if err := operation.AtomicJSON(path, running); err != nil {
						t.Fatal(err)
					}
				}
				return ctx.Err()
			})
			if final.State == "paused" || err == nil || !strings.Contains(err.Error(), task.ID) {
				t.Fatalf("metadata read error not surfaced: state=%q error=%v", final.State, err)
			}
			if missing {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("expected not-exist cause, got %v", err)
				}
			} else {
				var typeErr *json.UnmarshalTypeError
				if !errors.As(err, &typeErr) {
					t.Fatalf("expected JSON decode cause, got %v", err)
				}
				persisted, err := s.Get(task.ID)
				if err != nil || persisted.State != "running" {
					t.Fatalf("expected last valid state to remain running, got %q: %v", persisted.State, err)
				}
			}
		})
	}
}

func TestRunParentCancellationIsNotPaused(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	task, err := s.Add("fixture", t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	final, err := s.Run(ctx, task.ID, func(context.Context, Task, *operation.Store) error {
		cancel()
		return nil
	})
	if !errors.Is(err, context.Canceled) || final.State != "cancelled" {
		t.Fatalf("expected cancelled task and context error, got %q: %v", final.State, err)
	}
	persisted, err := s.Get(task.ID)
	if err != nil || persisted.State != "cancelled" {
		t.Fatalf("expected persisted cancellation, got %q: %v", persisted.State, err)
	}
}
