package dispatch

import (
	"context"
	"sync"
	"testing"
)

func TestGraphPriorityDependenciesAndIndependentFailure(t *testing.T) {
	nodes := []Node{{ID: "a"}, {ID: "b", DependsOn: []string{"a"}}, {ID: "independent", Priority: 10}}
	var mu sync.Mutex
	var started []string
	out, e := RunGraph(context.Background(), nodes, 1, "continue", func(ctx context.Context, i int, inputs map[string]Outcome) Outcome {
		mu.Lock()
		started = append(started, nodes[i].ID)
		mu.Unlock()
		if i == 0 {
			return Outcome{State: "failed", Kind: "execution_failed", Error: "fixture failure"}
		}
		return Outcome{State: "completed", Verified: true}
	})
	if e != nil {
		t.Fatal(e)
	}
	if len(started) != 2 || started[0] != "independent" || out[1].State != "skipped" || out[2].State != "completed" {
		t.Fatalf("dependency policy failed order=%v outcomes=%+v", started, out)
	}
}
func TestGraphValidationAndSafeRetry(t *testing.T) {
	if ValidateGraph([]Node{{ID: "a", DependsOn: []string{"b"}}, {ID: "b", DependsOn: []string{"a"}}}) == nil {
		t.Fatal("cycle accepted")
	}
	calls := 0
	out, e := RunGraph(context.Background(), []Node{{ID: "read", MaxAttempts: 3}}, 1, "continue", func(context.Context, int, map[string]Outcome) Outcome {
		calls++
		if calls == 1 {
			return Outcome{State: "failed", Kind: "transient", Error: "fixture", RetrySafe: true}
		}
		return Outcome{State: "completed", Verified: true}
	})
	if e != nil || calls != 2 || out[0].Attempts != 2 {
		t.Fatalf("safe retry failed %+v %v", out, e)
	}
	calls = 0
	_, e = RunGraph(context.Background(), []Node{{ID: "write", MaxAttempts: 3}}, 1, "continue", func(context.Context, int, map[string]Outcome) Outcome {
		calls++
		return Outcome{State: "needs_review", Kind: "needs_review", Error: "uncertain", RetrySafe: false}
	})
	if e != nil || calls != 1 {
		t.Fatal("uncertain side effect retried")
	}
}
