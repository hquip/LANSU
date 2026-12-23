package server

import "testing"

func TestAllocateSwarmWorkerQuotasLegacyUnlimited(t *testing.T) {
	cfg := SwarmQuotaConfig{GlobalMaxWorkers: 0, MinPerTask: 1}
	demands := []SwarmTaskDemand{
		{TaskID: "7", TaskName: "Google", OpenIntents: 5, StaticWorkers: 1},
		{TaskID: "8", TaskName: "Gaming", OpenIntents: 2, StaticWorkers: 10},
	}
	got := AllocateSwarmWorkerQuotas(cfg, demands)
	if len(got) != 2 || got[0].AllocatedWorkers != 1 || got[1].AllocatedWorkers != 10 {
		t.Fatalf("global_max=0 should keep static worker counts, got %+v", got)
	}
}

func TestAllocateSwarmWorkerQuotasBacklogWeightedWithFloor(t *testing.T) {
	cfg := SwarmQuotaConfig{GlobalMaxWorkers: 10, MinPerTask: 1, MaxPerTask: 8}
	demands := []SwarmTaskDemand{
		{TaskID: "7", TaskName: "Google", OpenIntents: 8, RunningIntents: 1, StaticWorkers: 1},  // backlog=9
		{TaskID: "8", TaskName: "Gaming", OpenIntents: 1, RunningIntents: 1, StaticWorkers: 10}, // backlog=2
		{TaskID: "9", TaskName: "Cloud", OpenIntents: 0, RunningIntents: 0, StaticWorkers: 3},   // backlog=0 (idle)
	}
	got := AllocateSwarmWorkerQuotas(cfg, demands)
	if len(got) != 3 {
		t.Fatalf("expected 3 allocations, got %d", len(got))
	}
	byID := map[string]SwarmTaskAllocation{}
	sum := 0
	for _, a := range got {
		byID[a.TaskID] = a
		sum += a.AllocatedWorkers
	}
	// Task 9 keeps its floor=1, Task 8 gets 2 (matches its backlog=2), Task 7 bursts to 7 (taking spare slots!).
	if byID["9"].AllocatedWorkers != 1 {
		t.Fatalf("idle task #9 should stay at min_per_task floor=1, got %d", byID["9"].AllocatedWorkers)
	}
	if byID["8"].AllocatedWorkers != 2 {
		t.Fatalf("low-backlog task #8 should receive 2 slots, got %d", byID["8"].AllocatedWorkers)
	}
	if byID["7"].AllocatedWorkers != 7 {
		t.Fatalf("high-backlog task #7 should burst to 7 slots, got %d", byID["7"].AllocatedWorkers)
	}
	if sum != 10 {
		t.Fatalf("expected full global budget 10 utilized, got %d (%+v)", sum, got)
	}
}

func TestAllocateSwarmWorkerQuotasTightCapPrioritizesBacklog(t *testing.T) {
	cfg := SwarmQuotaConfig{GlobalMaxWorkers: 2, MinPerTask: 1}
	demands := []SwarmTaskDemand{
		{TaskID: "1", OpenIntents: 0},
		{TaskID: "2", OpenIntents: 6},
		{TaskID: "3", OpenIntents: 3},
	}
	got := AllocateSwarmWorkerQuotas(cfg, demands)
	byID := map[string]SwarmTaskAllocation{}
	for _, a := range got {
		byID[a.TaskID] = a
	}
	if byID["2"].AllocatedWorkers != 1 || byID["3"].AllocatedWorkers != 1 || byID["1"].AllocatedWorkers != 0 {
		t.Fatalf("tight global cap=2 should prioritize backlog tasks #2 and #3, got %+v", got)
	}
}
