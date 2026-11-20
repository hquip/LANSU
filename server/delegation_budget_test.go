package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"

	"lansu/agent"
	"lansu/db"
)

func TestDelegationBudgetRecyclesOnlyCollectedResults(t *testing.T) {
	s, parent, ctx := managedTaskFixture(t)
	frame := ctx.Value(delegationContextKey{}).(*delegationContext)
	create := func(index int) (*db.AgentDelegation, error) {
		return s.m.pg.CreateAgentDelegation(ctx, parent.ID, parent.ID, frame.RunID, 1, "review_assistant", "native", fmt.Sprintf("synthetic quota unit %d", index), nil, nil)
	}
	jobs := []*db.AgentDelegation{}
	for index := 0; index < db.MaxOutstandingDelegations; index++ {
		job, err := create(index)
		if err != nil {
			t.Fatal(err)
		}
		jobs = append(jobs, job)
	}
	if _, err := create(16); err == nil {
		t.Fatal("unsettled backlog limit was bypassed")
	}
	if err := s.m.pg.FinishAgentDelegation(jobs[0].ID, "completed", "synthetic result", "", nil); err != nil {
		t.Fatal(err)
	}
	_, err := create(17)
	var full *db.DelegationCapacityError
	if !errors.As(err, &full) || len(full.Budget.AwaitingResultIDs) != 1 || full.Budget.AwaitingResultIDs[0] != jobs[0].ID {
		t.Fatal("finished but uncollected result was not exposed for recovery")
	}
	if result := delegationFailure(err); !result.IsError || !json.Valid([]byte(result.Output)) {
		t.Fatal("capacity failure lacked a structured recovery response")
	}
	if err := s.m.pg.DeliverAgentDelegation(jobs[0].ID); err != nil {
		t.Fatal(err)
	}
	seventeenth, err := create(18)
	if err != nil {
		t.Fatalf("the 17th lifetime delegation stayed blocked after collection: %v", err)
	}
	jobs = append(jobs, seventeenth)
	for _, job := range jobs {
		if err := s.m.pg.FinishAgentDelegation(job.ID, "completed", "synthetic result", "", nil); err != nil {
			t.Fatal(err)
		}
		if err := s.m.pg.DeliverAgentDelegation(job.ID); err != nil {
			t.Fatal(err)
		}
	}
	for index := 19; index < 43; index++ {
		job, err := create(index)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.m.pg.FinishAgentDelegation(job.ID, "failed", "", "synthetic handled failure", nil); err != nil {
			t.Fatal(err)
		}
		if err = s.m.pg.DeliverAgentDelegation(job.ID); err != nil {
			t.Fatal(err)
		}
	}
	budget, err := s.m.pg.AgentDelegationBudget(parent.ID, frame.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if budget.TotalCreated != 41 || budget.Outstanding != 0 || budget.Available != db.MaxOutstandingDelegations {
		t.Fatalf("history was counted as consumed capacity: %+v", budget)
	}
	if history, err := s.m.pg.ListAgentDelegations(parent.ID, frame.RunID); err != nil || len(history) != 41 {
		t.Fatal("recycling deleted the audit history")
	}
	fresh, err := s.m.pg.AgentDelegationBudget(parent.ID, frame.RunID+"-new-turn")
	if err != nil || fresh.TotalCreated != 0 || fresh.Available != db.MaxOutstandingDelegations || fresh.Scope != "current_run" {
		t.Fatal("a new turn inherited the historical delegation count")
	}
	newContext := s.prepareDelegationContext(ctx, parent)
	var snapshot db.DelegationBudget
	if json.Unmarshal([]byte(agent.DelegationBudgetSnapshot(newContext)), &snapshot) != nil || snapshot.TotalCreated != 0 || snapshot.Available != db.MaxOutstandingDelegations {
		t.Fatal("new controller system context did not replace stale historical quota")
	}
}

func TestDelegationBudgetConcurrentAdmissionsStayBounded(t *testing.T) {
	s, parent, ctx := managedTaskFixture(t)
	frame := ctx.Value(delegationContextKey{}).(*delegationContext)
	for index := 0; index < db.MaxOutstandingDelegations-1; index++ {
		if _, err := s.m.pg.CreateAgentDelegation(ctx, parent.ID, parent.ID, frame.RunID, 1, "review_assistant", "native", fmt.Sprintf("queued synthetic %d", index), nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.m.pg.CreateAgentDelegation(ctx, parent.ID, parent.ID, frame.RunID, 1, "review_assistant", "native", "concurrent synthetic admission", nil, nil)
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	created, rejected := 0, 0
	for err := range results {
		if err == nil {
			created++
		} else {
			var full *db.DelegationCapacityError
			if !errors.As(err, &full) {
				t.Fatal(err)
			}
			rejected++
		}
	}
	if created != 1 || rejected != 1 {
		t.Fatalf("concurrent quota oversubscribed: created=%d rejected=%d", created, rejected)
	}
}
