package dispatch

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"
	"xbai/acceptance"
	"xbai/llm"
	"xbai/operation"
)

type Node struct {
	Cancelled   func() bool `json:"-"`
	ID          string      `json:"id"`
	DependsOn   []string    `json:"depends_on,omitempty"`
	Priority    int         `json:"priority,omitempty"`
	MaxAttempts int         `json:"max_attempts,omitempty"`
}
type Outcome struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	Output    string `json:"output,omitempty"`
	Error     string `json:"error,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Verified  bool   `json:"verified"`
	RetrySafe bool   `json:"retry_safe"`
	Attempts  int    `json:"attempts"`
}

func ValidateGraph(nodes []Node) error {
	if len(nodes) == 0 || len(nodes) > 128 {
		return fmt.Errorf("graph must contain 1..128 nodes")
	}
	index := map[string]int{}
	for i, n := range nodes {
		if n.ID == "" || len(n.ID) > 128 || n.Priority < -1000 || n.Priority > 1000 || n.MaxAttempts < 0 || n.MaxAttempts > 3 {
			return fmt.Errorf("invalid task graph node")
		}
		if _, ok := index[n.ID]; ok {
			return fmt.Errorf("duplicate task ID %q", n.ID)
		}
		index[n.ID] = i
	}
	colors := make([]int, len(nodes))
	var visit func(int) error
	visit = func(i int) error {
		if colors[i] == 1 {
			return fmt.Errorf("task graph contains a cycle")
		}
		if colors[i] == 2 {
			return nil
		}
		colors[i] = 1
		seen := map[string]bool{}
		for _, d := range nodes[i].DependsOn {
			j, ok := index[d]
			if !ok || seen[d] {
				return fmt.Errorf("unknown or repeated dependency %q", d)
			}
			seen[d] = true
			if e := visit(j); e != nil {
				return e
			}
		}
		colors[i] = 2
		return nil
	}
	for i := range nodes {
		if e := visit(i); e != nil {
			return e
		}
	}
	return nil
}
func FailureKind(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, operation.ErrUncertain) {
		return "needs_review"
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return "cancelled"
	}
	if errors.Is(err, acceptance.ErrFailed) {
		return "acceptance_failed"
	}
	var h *llm.HTTPFailure
	if errors.As(err, &h) && (h.Status == 401 || h.Status == 403) {
		return "configuration"
	}
	if llm.FailoverableFailure(err) {
		return "transient"
	}
	return "execution_failed"
}
func RunGraph(ctx context.Context, nodes []Node, parallel int, policy string, execute func(context.Context, int, map[string]Outcome) Outcome) ([]Outcome, error) {
	if e := ValidateGraph(nodes); e != nil {
		return nil, e
	}
	if policy == "" {
		policy = "continue"
	}
	if policy != "continue" && policy != "fail_fast" {
		return nil, fmt.Errorf("failure policy must be continue or fail_fast")
	}
	parallel = max(1, min(parallel, 16))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	out := make([]Outcome, len(nodes))
	index := map[string]int{}
	for i, n := range nodes {
		index[n.ID] = i
		out[i] = Outcome{ID: n.ID, State: "queued"}
	}
	type finished struct {
		i   int
		out Outcome
	}
	done := make(chan finished, len(nodes))
	active, remaining := 0, len(nodes)
	halted := false
	for remaining > 0 {
		var ready []int
		progress := false
		for i, n := range nodes {
			if out[i].State != "queued" {
				continue
			}
			if n.Cancelled != nil && n.Cancelled() {
				out[i].State = "cancelled"
				out[i].Kind = "cancelled"
				out[i].Error = "task cancellation requested"
				remaining--
				progress = true
				continue
			}
			blocked, waiting := false, false
			for _, d := range n.DependsOn {
				v := out[index[d]]
				if v.State == "queued" || v.State == "running" {
					waiting = true
				} else if v.State != "completed" || !v.Verified {
					blocked = true
				}
			}
			if blocked || halted || ctx.Err() != nil {
				out[i].State = "skipped"
				out[i].Kind = "dependency_failed"
				out[i].Error = "dependency was not verified, execution stopped, or cancellation requested"
				remaining--
				progress = true
			} else if !waiting {
				ready = append(ready, i)
			}
		}
		sort.SliceStable(ready, func(i, j int) bool { return nodes[ready[i]].Priority > nodes[ready[j]].Priority })
		for _, i := range ready {
			if active >= parallel || halted || ctx.Err() != nil {
				break
			}
			inputs := map[string]Outcome{}
			for _, d := range nodes[i].DependsOn {
				inputs[d] = out[index[d]]
			}
			out[i].State = "running"
			active++
			go func(i int, inputs map[string]Outcome) {
				attempts := max(1, nodes[i].MaxAttempts)
				var result Outcome
				for attempt := 1; attempt <= attempts; attempt++ {
					if ctx.Err() != nil {
						result = Outcome{State: "cancelled", Kind: "cancelled", Error: ctx.Err().Error()}
						break
					}
					func() {
						defer func() {
							if value := recover(); value != nil {
								result = Outcome{State: "failed", Kind: "execution_failed", Error: fmt.Sprintf("workflow executor panic isolated: %v", value)}
							}
						}()
						result = execute(ctx, i, inputs)
					}()
					result.Attempts = attempt
					if result.State == "" {
						if result.Error != "" {
							result.State = "failed"
						} else if result.Verified {
							result.State = "completed"
						} else {
							result.State = "finished_unverified"
						}
					}
					if !result.RetrySafe || attempt == attempts || (result.Kind != "transient" && result.Kind != "acceptance_failed") {
						break
					}
					select {
					case <-ctx.Done():
					case <-time.After(time.Duration(attempt) * 100 * time.Millisecond):
					}
				}
				done <- finished{i, result}
			}(i, inputs)
		}
		if active == 0 {
			if remaining == 0 {
				break
			}
			if !progress {
				return out, fmt.Errorf("graph has no runnable verified dependency path")
			}
			continue
		}
		var result finished
		select {
		case result = <-done:
		case <-time.After(25 * time.Millisecond):
			continue
		}
		active--
		remaining--
		result.out.ID = nodes[result.i].ID
		out[result.i] = result.out
		if policy == "fail_fast" && result.out.State != "completed" {
			halted = true
			cancel()
		}
	}
	return out, nil
}
