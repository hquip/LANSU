package taskqueue

import (
	"context"
	"fmt"
	"path/filepath"
	"sort"
	"time"
	"xbai/acceptance"
	"xbai/dispatch"
	"xbai/operation"
	"xbai/scope"
	"xbai/transcript"
)

type Options struct {
	DependsOn   []string
	Priority    int
	MaxAttempts int
	Acceptance  acceptance.Spec
	BatchID     string
}

func (o Options) Validate() error {
	if o.Priority < -1000 || o.Priority > 1000 || o.MaxAttempts < 0 || o.MaxAttempts > 3 || len(o.DependsOn) > 128 {
		return fmt.Errorf("invalid scheduling limits")
	}
	seen := map[string]bool{}
	for _, id := range o.DependsOn {
		if !transcript.IsSafeName(id) || seen[id] {
			return fmt.Errorf("invalid or duplicate dependency")
		}
		seen[id] = true
	}
	return o.Acceptance.Validate()
}

type receiptKey struct{}
type runReceipt struct {
	verification *acceptance.Result
	output       string
	check        acceptance.CheckRunner
}

func ReportOutput(ctx context.Context, output string) {
	if r, ok := ctx.Value(receiptKey{}).(*runReceipt); ok {
		r.output = output
	}
}
func ReportCheckRunner(ctx context.Context, runner acceptance.CheckRunner) {
	if r, ok := ctx.Value(receiptKey{}).(*runReceipt); ok {
		r.check = runner
	}
}
func terminal(state string) bool {
	switch state {
	case "failed", "cancelled", "needs_review", "skipped", "blocked", "finished_unverified":
		return true
	}
	return false
}
func (s *Store) batchReady(t Task) bool {
	if t.BatchID == "" {
		return true
	}
	if !transcript.IsSafeName(t.BatchID) {
		return false
	}
	var marker struct {
		Committed bool `json:"committed"`
	}
	return operation.ReadJSON(filepath.Join(s.Root, "batches", t.BatchID+".json"), &marker) == nil && marker.Committed
}
func (s *Store) dependencies(t Task) (bool, bool, error) {
	waiting := false
	for _, id := range t.DependsOn {
		v, e := s.Get(id)
		if e != nil {
			return false, false, e
		}
		if v.State == "completed" && v.Verified {
			continue
		}
		if terminal(v.State) || v.State == "completed" && !v.Verified {
			return false, true, nil
		}
		waiting = true
	}
	return !waiting, false, nil
}

// NextReady atomically inspects dependency state and excludes live task leases.
// The returned ID is still claimed by Run; concurrent workers skip a busy ID.
func (s *Store) NextReady() (string, time.Duration, error) {
	unlock, e := s.lease("queue", "dispatch")
	if e != nil {
		return "", 0, fmt.Errorf("%w: %v", ErrBusy, e)
	}
	defer unlock()
	rows, e := s.List()
	if e != nil {
		return "", 0, e
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Priority != rows[j].Priority {
			return rows[i].Priority > rows[j].Priority
		}
		return rows[i].Created.Before(rows[j].Created)
	})
	var wait time.Duration
	for _, t := range rows {
		if (t.State != "queued" && t.State != "retry_wait") || !s.batchReady(t) {
			continue
		}
		ready, blocked, e := s.dependencies(t)
		if e != nil {
			return "", 0, e
		}
		if blocked {
			_, e = s.update(t.ID, func(t *Task) error {
				t.State = "blocked"
				t.FailureKind = "dependency_failed"
				t.Error = "a dependency did not pass acceptance"
				return nil
			})
			if e != nil {
				return "", 0, e
			}
			continue
		}
		if !ready {
			continue
		}
		if delay := time.Until(t.NextRun); delay > 0 {
			if wait == 0 || delay < wait {
				wait = delay
			}
			continue
		}
		release, e := s.lease(t.ID, "run")
		if e != nil {
			continue
		}
		release()
		return t.ID, 0, nil
	}
	return "", wait, nil
}
func (s *Store) VerifyExisting(ctx context.Context, id string, spec acceptance.Spec, run acceptance.CheckRunner) (Task, error) {
	release, e := s.AcquireStopped(id)
	if e != nil {
		return Task{}, e
	}
	defer release()
	t, e := s.Get(id)
	if e != nil {
		return t, e
	}
	if s.Operations(id).Pending() {
		return t, operation.ErrUncertain
	}
	result, err := acceptance.Check(ctx, t.Workspace, t.Output, spec, run)
	if err != nil {
		return t, err
	}
	if !result.Declared {
		return t, fmt.Errorf("acceptance criteria are required")
	}
	return s.update(id, func(t *Task) error {
		if t.State == "running" || t.State == "pause_requested" {
			return fmt.Errorf("task is still running")
		}
		t.Acceptance = spec
		t.Verification = result
		t.Verified = true
		t.State = "completed"
		t.Error = ""
		return nil
	})
}

type WorkflowNode struct {
	ID          string          `json:"id"`
	Goal        string          `json:"goal"`
	DependsOn   []string        `json:"depends_on,omitempty"`
	Priority    int             `json:"priority,omitempty"`
	MaxAttempts int             `json:"max_attempts,omitempty"`
	Acceptance  acceptance.Spec `json:"acceptance"`
}

func (s *Store) Submit(nodes []WorkflowNode, workspace, configPath string, sc scope.Scope, profile, approval, auth, claude string) ([]Task, error) {
	graph := make([]dispatch.Node, len(nodes))
	for i, n := range nodes {
		graph[i] = dispatch.Node{ID: n.ID, DependsOn: n.DependsOn, Priority: n.Priority, MaxAttempts: n.MaxAttempts}
		if n.Goal == "" || !n.Acceptance.Declared() {
			return nil, fmt.Errorf("workflow nodes require goals and acceptance")
		}
		if e := n.Acceptance.Validate(); e != nil {
			return nil, e
		}
	}
	if e := dispatch.ValidateGraph(graph); e != nil {
		return nil, e
	}
	batch := transcript.NewID()
	var tasks []Task
	ids := map[string]string{}
	for _, n := range nodes {
		t, e := s.AddWithOptions(n.Goal, workspace, configPath, sc, profile, approval, auth, claude, Options{Priority: n.Priority, MaxAttempts: n.MaxAttempts, Acceptance: n.Acceptance, BatchID: batch})
		if e != nil {
			return tasks, e
		}
		ids[n.ID] = t.ID
		tasks = append(tasks, t)
	}
	for i, n := range nodes {
		var deps []string
		for _, d := range n.DependsOn {
			deps = append(deps, ids[d])
		}
		t, e := s.update(tasks[i].ID, func(t *Task) error { t.DependsOn = deps; return nil })
		if e != nil {
			return tasks, e
		}
		tasks[i] = t
	}
	unlock, e := s.lease("queue", "dispatch")
	if e != nil {
		return tasks, e
	}
	defer unlock()
	if e = operation.AtomicJSON(filepath.Join(s.Root, "batches", batch+".json"), map[string]any{"committed": true, "id": batch}); e != nil {
		return tasks, e
	}
	return tasks, nil
}
func (s *Store) IsBusy(id string) bool {
	release, e := s.lease(id, "run")
	if e != nil {
		return true
	}
	release()
	return false
}

func ReportVerification(ctx context.Context, result acceptance.Result) {
	if r, ok := ctx.Value(receiptKey{}).(*runReceipt); ok {
		r.verification = &result
	}
}
