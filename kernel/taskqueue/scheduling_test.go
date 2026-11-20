package taskqueue

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"xbai/acceptance"
	"xbai/operation"
	"xbai/scope"
)

func TestPersistentWorkflowDependencyAcceptanceAndPriority(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	workspace := t.TempDir()
	rows, e := s.Submit([]WorkflowNode{{ID: "analysis", Goal: "analyze", Acceptance: acceptance.Spec{Files: []acceptance.Artifact{{Path: "a.json", NonEmpty: true}}}}, {ID: "repair", Goal: "repair", DependsOn: []string{"analysis"}, Priority: 100, Acceptance: acceptance.Spec{Files: []acceptance.Artifact{{Path: "b.json", NonEmpty: true}}}}, {ID: "independent", Goal: "independent", Priority: 10, Acceptance: acceptance.Spec{OutputContains: "ok"}}}, workspace, "", scope.Scope{}, "code", "auto", "", "")
	if e != nil {
		t.Fatal(e)
	}
	id, _, e := s.NextReady()
	if e != nil || id != rows[2].ID {
		t.Fatal("ready priority ignored", id, e)
	}
	_, e = s.Run(context.Background(), id, func(ctx context.Context, t Task, _ *operation.Store) error { ReportOutput(ctx, "ok"); return nil })
	if e != nil {
		t.Fatal(e)
	}
	id, _, _ = s.NextReady()
	if id != rows[0].ID {
		t.Fatal("dependent ran before predecessor")
	}
	task, e := s.Run(context.Background(), id, func(context.Context, Task, *operation.Store) error { return nil })
	if !errors.Is(e, acceptance.ErrFailed) || task.Verified {
		t.Fatal("model completion claim passed missing artifact")
	}
	_, _, e = s.NextReady()
	if e != nil {
		t.Fatal(e)
	}
	blocked, _ := s.Get(rows[1].ID)
	if blocked.State != "blocked" {
		t.Fatal("failed dependency did not block dependent")
	}
	os.WriteFile(filepath.Join(workspace, "a.json"), []byte(`{"ok":true}`), 0600)
	if _, e = s.VerifyExisting(context.Background(), rows[0].ID, rows[0].Acceptance, nil); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Control(rows[1].ID, "resume"); e != nil {
		t.Fatal(e)
	}
	id, _, _ = s.NextReady()
	if id != rows[1].ID {
		t.Fatal("verified dependency did not release task")
	}
}
func TestUnverifiedFinishAndCyclePreflight(t *testing.T) {
	s := &Store{Root: t.TempDir()}
	t1, _ := s.Add("fixture", t.TempDir(), "")
	final, e := s.Run(context.Background(), t1.ID, func(context.Context, Task, *operation.Store) error { return nil })
	if e != nil || final.State != "finished_unverified" || final.Verified {
		t.Fatal("undeclared task marked verified")
	}
	_, e = s.Submit([]WorkflowNode{{ID: "a", Goal: "a", DependsOn: []string{"b"}, Acceptance: acceptance.Spec{OutputContains: "a"}}, {ID: "b", Goal: "b", DependsOn: []string{"a"}, Acceptance: acceptance.Spec{OutputContains: "b"}}}, t.TempDir(), "", scope.Scope{}, "code", "auto", "", "")
	if e == nil {
		t.Fatal("cyclic workflow submitted")
	}
	rows, _ := s.List()
	if len(rows) != 1 {
		t.Fatal("invalid workflow partially published")
	}
}
