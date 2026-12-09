package harness

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
	"xbai/llm"
	"xbai/operation"
	"xbai/scope"
	"xbai/tool"
)

type readMemoEntry struct {
	epoch  int
	callID string
	size   int
}

const minReadMemoBytes = 512

func (r *Runner) resetReadMemo() {
	r.readMemoMu.Lock()
	r.readMemoEpoch = 0
	r.readMemo = map[string]readMemoEntry{}
	r.readMemoMu.Unlock()
}

func (r *Runner) bumpReadMemoEpoch() {
	r.readMemoMu.Lock()
	r.readMemoEpoch++
	r.readMemoMu.Unlock()
}

func (r *Runner) lookupReadMemo(name, args string) (readMemoEntry, bool) {
	key := name + "\x00" + args
	if len(key) > 16000 {
		key = key[:16000]
	}
	r.readMemoMu.Lock()
	defer r.readMemoMu.Unlock()
	if r.readMemo == nil {
		return readMemoEntry{}, false
	}
	entry, ok := r.readMemo[key]
	if !ok || entry.epoch != r.readMemoEpoch {
		return readMemoEntry{}, false
	}
	return entry, true
}

func (r *Runner) storeReadMemo(name, args, callID string, size int) {
	key := name + "\x00" + args
	if len(key) > 16000 {
		key = key[:16000]
	}
	r.readMemoMu.Lock()
	if r.readMemo == nil {
		r.readMemo = map[string]readMemoEntry{}
	}
	r.readMemo[key] = readMemoEntry{epoch: r.readMemoEpoch, callID: callID, size: size}
	r.readMemoMu.Unlock()
}

// executeBatch starts only after whole-batch preflight. Exclusive calls divide
// consecutive safe-read groups. Transcript commits always follow model order.
func (r *Runner) executeBatch(ctx context.Context, calls []llm.ToolCall, scope scope.Scope, step int, repeated map[string]int, appendResult func(string, string)) error {
	limit := r.MaxConcurrency
	if limit <= 0 {
		limit = r.Cfg.MaxConcurrency
	}
	if limit <= 0 {
		limit = 1
	}
	if limit > 16 {
		limit = 16
	}
	for start := 0; start < len(calls); {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := start + 1
		if limit > 1 && r.parallelSafe(calls[start]) {
			for end < len(calls) && r.parallelSafe(calls[end]) {
				end++
			}
		}
		results := make([]string, end-start)
		runnable := make([]bool, end-start)
		for i, c := range calls[start:end] {
			key := c.Name + "\x00" + c.Arguments
			if len(key) > 16000 {
				key = key[:16000]
			}
			repeated[key]++
			if repeated[key] > 3 && !r.repeatableTool(c.Name) {
				results[i] = "blocked: repeated identical tool call exceeded the per-run limit"
				r.emit(Step{CallID: c.ID, Kind: StepBlocked, Tool: c.Name, Args: c.Arguments, Text: results[i], StepNo: step})
				continue
			}
			runnable[i] = true
		}
		jobs := make(chan int)
		var wg sync.WaitGroup
		workers := end - start
		if workers > limit {
			workers = limit
		}
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := range jobs {
					c := calls[start+i]
					if err := ctx.Err(); err != nil {
						results[i] = "error: tool execution interrupted: " + err.Error()
						continue
					}
					results[i] = r.executeCall(ctx, c, scope, step)
				}
			}()
		}
		for i := range results {
			if runnable[i] {
				jobs <- i
			}
		}
		close(jobs)
		wg.Wait()
		for i, result := range results {
			appendResult(calls[start+i].ID, result)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if r.OperationJournal != nil && (r.OperationJournal.PendingSession(r.SessionID) || r.OperationJournal.Uncertain()) {
			return operation.ErrUncertain
		}
		start = end
		if start < len(calls) && r.Control != nil && r.Control.HasSteer() {
			const skippedMsg = "skipped: interrupted by user steering message"
			for _, pending := range calls[start:] {
				r.emit(Step{CallID: pending.ID, Kind: StepToolResult, Outcome: "skipped", Tool: pending.Name, Args: pending.Arguments, Text: skippedMsg, StepNo: step})
				appendResult(pending.ID, skippedMsg)
			}
			return nil
		}
	}
	return nil
}

func (r *Runner) repeatableTool(name string) bool {
	for _, allowed := range r.RepeatableTools {
		if allowed == name {
			return true
		}
	}
	return false
}

func (r *Runner) parallelSafe(call llm.ToolCall) bool {
	t, ok := r.Tools.Get(call.Name)
	if !ok {
		return false
	}
	args, err := tool.PrepareArguments(t, call.Arguments)
	return err == nil && tool.ConcurrencySafe(t, args)
}
func (r *Runner) executeCall(ctx context.Context, call llm.ToolCall, scope scope.Scope, step int) string {
	if t, ok := r.Tools.Get(call.Name); ok {
		args, err := tool.PrepareArguments(t, call.Arguments)
		if err != nil {
			return fmt.Sprintf("blocked: argument preparation failed: %v", err)
		}
		call.Arguments = args
	}
	ctx = tool.WithCallInfo(ctx, tool.CallInfo{ID: call.ID, Name: call.Name, SessionID: r.SessionID, Arguments: call.Arguments})
	r.shared.policy.Lock()
	visibleErr := r.requireVisibleTool(ctx, call.Name)
	r.shared.policy.Unlock()
	if visibleErr != nil {
		message := "blocked: " + visibleErr.Error()
		r.emit(Step{CallID: call.ID, Kind: StepBlocked, Tool: call.Name, Args: call.Arguments, Text: message, StepNo: step})
		return message
	}
	r.shared.hooks.Lock()
	block, reason := r.Hooks.RunBeforeTool(ctx, call)
	r.shared.hooks.Unlock()
	if block {
		message := "blocked by hook: " + reason
		r.emit(Step{CallID: call.ID, Kind: StepBlocked, Tool: call.Name, Args: call.Arguments, Text: message, StepNo: step})
		r.recordToolBlocked(call.Name)
		return message
	}
	r.emit(Step{CallID: call.ID, Kind: StepToolCall, Tool: call.Name, Args: call.Arguments, StepNo: step})
	isPureRead := false
	if t, ok := r.Tools.Get(call.Name); ok {
		isPureRead = tool.PureRead(t, call.Arguments)
	}
	memoizable := isPureRead && !r.repeatableTool(call.Name)
	if !r.DisableReadMemoization && memoizable {
		if hit, ok := r.lookupReadMemo(call.Name, call.Arguments); ok {
			result := fmt.Sprintf("[cached: identical read-only call already returned in tool_call %s (%d bytes, workspace unchanged); reuse that result or narrow your query]", hit.callID, hit.size)
			r.emit(Step{CallID: call.ID, Kind: StepToolResult, Outcome: "cached", Tool: call.Name, Args: call.Arguments, Text: result, StepNo: step})
			r.recordToolCallStep(step, call.Name, result, time.Now(), 0)
			r.shared.hooks.Lock()
			r.Hooks.RunAfterTool(ctx, call, result)
			r.shared.hooks.Unlock()
			return result
		}
	}
	start := time.Now()
	result := r.runTool(ctx, call, scope, step)
	if !isPureRead {
		r.bumpReadMemoEpoch()
	} else if memoizable && !r.DisableReadMemoization && len(result) >= minReadMemoBytes && !strings.HasPrefix(result, "error:") && !strings.HasPrefix(result, "blocked:") {
		r.storeReadMemo(call.Name, call.Arguments, call.ID, len(result))
	}
	r.shared.hooks.Lock()
	result = r.Hooks.RunRewriteToolResult(ctx, call, result)
	r.shared.hooks.Unlock()
	r.recordToolCallStep(step, call.Name, result, start, time.Since(start))
	r.shared.hooks.Lock()
	r.Hooks.RunAfterTool(ctx, call, result)
	r.shared.hooks.Unlock()
	return result
}
