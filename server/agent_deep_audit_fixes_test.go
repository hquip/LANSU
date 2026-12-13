package server

import (
	"testing"

	"lansu/agent"
)

func TestControllerUpdateSnapshotCursorIgnoresTransientWorkerPlannerJitter(t *testing.T) {
	base := controllerUpdateSnapshot{
		Tasks: []controllerTaskSignal{
			{
				TaskID:         "13",
				Status:         "running",
				PlannerRunning: false,
				RunningWorkers: 0,
				ResultSeq:      100,
			},
		},
	}
	jittered := controllerUpdateSnapshot{
		Tasks: []controllerTaskSignal{
			{
				TaskID:         "13",
				Status:         "running",
				PlannerRunning: true,
				RunningWorkers: 2,
				ResultSeq:      100,
			},
		},
	}
	if base.cursor() != jittered.cursor() {
		t.Fatalf("transient PlannerRunning/RunningWorkers jitter changed cursor: %s != %s", base.cursor(), jittered.cursor())
	}

	changed := jittered
	changed.Tasks = []controllerTaskSignal{jittered.Tasks[0]}
	changed.Tasks[0].ResultSeq = 101
	if base.cursor() == changed.cursor() {
		t.Fatal("expected durable ResultSeq change to advance cursor")
	}
}

func TestMergeWriteCountsAccumulatesAcrossModelErrorRetries(t *testing.T) {
	a := agent.WriteCounts{Facts: 2, Findings: 1, Assets: 3, Reflections: 1}
	b := agent.WriteCounts{Facts: 1, Loot: 2, Intelligence: 4}
	got := mergeWriteCounts(a, b)
	if got.Facts != 3 || got.Findings != 1 || got.Assets != 3 || got.Loot != 2 || got.Intelligence != 4 || got.Reflections != 1 {
		t.Fatalf("unexpected merged write counts: %+v", got)
	}
}
