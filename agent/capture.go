package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"lansu/db"
	"lansu/intercept"
	"lansu/sidequestion"
	"xbai/llm"
	session "xbai/session"
)

// captureRun drives one agent turn-to-completion over Session.Prompt and emits a
// coalesced ActivityRecord per execution step (tool_use / tool_result / text /
// thinking / result). It is shared by every LLM agent in the system (worker,
// planner, …) so their execution is visible instead of a black box — the old
// agentcore.Run discarded every event. The emitted records carry only
// Kind/Tool/ToolUseID/IsError/Summary/Detail; the caller's emit fills in
// IntentID/Worker. Returns the final assistant text + terminal error.
//
// KindText/KindThinking arrive as streaming deltas (one event per fragment); a
// contiguous run is coalesced into a single record so the trace shows whole
// messages, not dozens of fragments.
// streamPartialInterval throttles how often a still-growing assistant answer is
// emitted as a live partial so the UI can show it streaming instead of waiting
// for the whole turn. ~2 partials/second is smooth without flooding the activity
// table (each partial is a transient "progress" row the UI collapses to one).
const streamPartialInterval = 500 * time.Millisecond

// streamThrottle fires at most once per interval. The first call only arms it
// (returns false), so a short/fast turn — and every existing fixture whose deltas
// arrive within one interval — emits no partial and behaves exactly as before.
type streamThrottle struct {
	interval time.Duration
	last     time.Time
}

func (t *streamThrottle) due(now time.Time) bool {
	if t.last.IsZero() {
		t.last = now
		return false
	}
	if now.Sub(t.last) >= t.interval {
		t.last = now
		return true
	}
	return false
}

func captureRun(ctx context.Context, opts session.Options, input string, emit func(db.Activity)) (string, session.TerminalReason, error) {
	s := session.NewSession(opts)
	defer s.Close() // release the session's background-task manager (temp dir + processes)
	return captureRunSession(ctx, s, input, emit)
}

const captureEmitQueueSize = 128

// captureEmitDrainTimeout bounds how long captureRunSession waits for pending
// async emit calls to flush once a turn exits, keeping healthy runs strictly
// ordered and drained while preventing a wedged DB write from hanging shutdown.
var captureEmitDrainTimeout = 2 * time.Second

type activityDispatcher struct {
	emit             func(db.Activity)
	mu               sync.Mutex
	items            []db.Activity
	closed           bool
	notify           chan struct{}
	done             chan struct{}
	droppedTransient int64
	droppedNormal    int64
	droppedCritical  int64
	inFlight         bool
	criticalInFlight bool
	maxDepth         int
}

func newActivityDispatcher(emit func(db.Activity)) *activityDispatcher {
	if emit == nil {
		return nil
	}
	d := &activityDispatcher{
		emit:   emit,
		items:  make([]db.Activity, 0, 16),
		notify: make(chan struct{}, 1),
		done:   make(chan struct{}),
	}
	go d.run()
	return d
}

// activityPriority classifies activity visibility under queue pressure:
//
//	0 = transient (progress / usage): safely coalesced or dropped first
//	1 = normal (thinking / routine text / tool_use): evicted only after transient
//	2 = critical (result / error / approval / evidence writes): never dropped under queue pressure
func activityPriority(r db.Activity) int {
	if r.IsError || strings.Contains(r.Kind, "approval") || strings.Contains(r.Kind, "finding") {
		return 2
	}
	switch r.Kind {
	case "progress", "usage":
		return 0
	case "result":
		return 2
	}
	if r.Kind == "tool_result" {
		switch r.Tool {
		case "report_finding", "record_fact", "insert_assets", "verify_claim_fresh_eye", "save_investigation_progress":
			return 2
		}
	}
	return 1
}

func (d *activityDispatcher) recordDrop(r db.Activity, priority int, reason string) {
	switch priority {
	case 0:
		d.droppedTransient++
	case 1:
		d.droppedNormal++
		if d.droppedNormal == 1 || d.droppedNormal%10 == 0 {
			log.Printf("[activity] 普通活动丢弃 kind=%q reason=%s depth=%d dropped=%d", r.Kind, reason, len(d.items), d.droppedNormal)
		}
	case 2:
		d.droppedCritical++
		log.Printf("[activity] 关键活动丢弃 kind=%q reason=%s depth=%d dropped=%d", r.Kind, reason, len(d.items), d.droppedCritical)
	}
}

func (d *activityDispatcher) send(r db.Activity) {
	if d == nil {
		return
	}
	prio := activityPriority(r)
	d.mu.Lock()
	if d.closed {
		d.recordDrop(r, prio, "closed")
		d.mu.Unlock()
		return
	}
	// Under backpressure, coalesce consecutive transient progress rows so live
	// partials do not starve durable trace entries or block model requests.
	if prio == 0 && r.Kind == "progress" && len(d.items) >= captureEmitQueueSize/2 {
		last := len(d.items) - 1
		if d.items[last].Kind == "progress" && activityPriority(d.items[last]) == 0 {
			d.items[last] = r
			d.droppedTransient++
			d.mu.Unlock()
			return
		}
	}
	depth := len(d.items)
	if (depth >= captureEmitQueueSize && prio == 0) || (depth > captureEmitQueueSize && prio == 1) {
		d.recordDrop(r, prio, "queue_full")
		d.mu.Unlock()
		return
	}
	// Once the queue grows beyond its budget, it contains only critical records.
	if depth == captureEmitQueueSize {
		evicted := false
		// Evict oldest transient item first.
		for i, item := range d.items {
			if activityPriority(item) == 0 {
				d.recordDrop(item, 0, "evicted")
				copy(d.items[i:], d.items[i+1:])
				d.items[len(d.items)-1] = db.Activity{}
				d.items = d.items[:len(d.items)-1]
				evicted = true
				break
			}
		}
		// Next evict oldest normal item (never silently evict critical items!).
		if !evicted {
			for i, item := range d.items {
				if activityPriority(item) == 1 {
					d.recordDrop(item, 1, "evicted")
					copy(d.items[i:], d.items[i+1:])
					d.items[len(d.items)-1] = db.Activity{}
					d.items = d.items[:len(d.items)-1]
					evicted = true
					break
				}
			}
		}
		if !evicted && prio < 2 {
			d.recordDrop(r, prio, "queue_full")
			d.mu.Unlock()
			return
		}
	}
	d.items = append(d.items, r)
	if len(d.items) > d.maxDepth {
		d.maxDepth = len(d.items)
	}
	d.mu.Unlock()
	select {
	case d.notify <- struct{}{}:
	default:
	}
}

func (d *activityDispatcher) run() {
	defer close(d.done)
	for {
		d.mu.Lock()
		d.inFlight, d.criticalInFlight = false, false
		if len(d.items) == 0 {
			if d.closed {
				d.mu.Unlock()
				return
			}
			d.mu.Unlock()
			<-d.notify
			continue
		}
		item := d.items[0]
		d.inFlight, d.criticalInFlight = true, activityPriority(item) == 2
		d.items[0] = db.Activity{}
		if len(d.items) == 1 {
			d.items = d.items[:0]
		} else {
			d.items = d.items[1:]
			if cap(d.items) > 64 && len(d.items)*2 <= cap(d.items) {
				compact := make([]db.Activity, len(d.items), max(len(d.items)*2, 32))
				copy(compact, d.items)
				d.items = compact
			}
		}
		d.mu.Unlock()
		d.emit(item)
	}
}

func (d *activityDispatcher) closeAndDrain() {
	if d == nil {
		return
	}
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	select {
	case d.notify <- struct{}{}:
	default:
	}
	timeout := captureEmitDrainTimeout
	var timeoutC <-chan time.Time
	if timeout > 0 {
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		timeoutC = timer.C
	}
	select {
	case <-d.done:
		d.mu.Lock()
		dt, dn, dc, md := d.droppedTransient, d.droppedNormal, d.droppedCritical, d.maxDepth
		d.mu.Unlock()
		if dt+dn+dc > 0 {
			log.Printf("[activity] 活动队列排空完成（峰值水位 %d，合并/丢弃临时进度 %d，丢弃普通活动 %d，丢弃关键活动 %d）", md, dt, dn, dc)
		}
	case <-timeoutC:
		d.mu.Lock()
		// When drain times out while critical records (result/approval/finding)
		// are still queued behind low-priority backlog, shed the remaining
		// non-critical items so the background worker reaches critical writes next.
		hasCriticalQueued := false
		for _, item := range d.items {
			if activityPriority(item) == 2 {
				hasCriticalQueued = true
				break
			}
		}
		if hasCriticalQueued {
			kept := d.items[:0]
			for _, item := range d.items {
				prio := activityPriority(item)
				if prio == 2 {
					kept = append(kept, item)
				} else {
					d.recordDrop(item, prio, "drain_timeout")
				}
			}
			for i := len(kept); i < len(d.items); i++ {
				d.items[i] = db.Activity{}
			}
			d.items = kept
		}
		pending, criticalPending := len(d.items), 0
		if d.inFlight {
			pending++
		}
		if d.criticalInFlight {
			criticalPending++
		}
		for _, item := range d.items {
			if activityPriority(item) == 2 {
				criticalPending++
			}
		}
		dt, dn, dc, md := d.droppedTransient, d.droppedNormal, d.droppedCritical, d.maxDepth
		d.mu.Unlock()
		log.Printf("[activity] 活动写入队列在 %s 内未排空（剩余 %d 条待确认，其中关键活动 %d 条，峰值水位 %d，临时丢弃 %d，普通丢弃 %d，关键丢弃 %d），停止阻塞等待", timeout, pending, criticalPending, md, dt, dn, dc)
	}
}

// captureRunSession is captureRun over an existing session, so a caller can run
// multiple prompts on the SAME conversation (e.g. a settlement round that reuses
// the worker's accumulated context after the main run hit max_turns).
func captureRunSession(ctx context.Context, s *session.Session, input string, emit func(db.Activity)) (string, session.TerminalReason, error) {
	return captureRunSessionWithObserver(ctx, s, input, nil, emit)
}

// captureRunSessionWithObserver keeps pure in-memory observers synchronous on
// the session loop (so subsequent tool calls and stop hooks immediately see
// prior tool_use/tool_result records) while offloading emit (typically DB I/O)
// to a FIFO goroutine. Only critical records may exceed the queue budget.
func captureRunSessionWithObserver(ctx context.Context, s *session.Session, input string, observe, emit func(db.Activity)) (string, session.TerminalReason, error) {
	ctx, auditTrace := intercept.WithTrace(ctx, input, approvalHistory(s.Messages()))
	defer auditTrace.Finish()
	dispatcher := newActivityDispatcher(emit)
	defer dispatcher.closeAndDrain()
	var reason session.TerminalReason
	rec := func(r db.Activity) {
		if r.Kind == "text" || r.Kind == "tool_result" {
			auditTrace.Append(db.InterceptContextEntry{Kind: r.Kind, Tool: r.Tool, ToolUseID: r.ToolUseID, Text: r.Detail, IsError: r.IsError})
		}
		if observe != nil {
			observe(r)
		}
		dispatcher.send(r)
	}
	toolNames := map[string]string{} // tool_use id -> name, to label results

	var tbuf strings.Builder
	var tkind string
	partial := &streamThrottle{interval: streamPartialInterval}
	flush := func() {
		if tbuf.Len() == 0 {
			return
		}
		s := strings.TrimSpace(tbuf.String())
		k := tkind
		tbuf.Reset()
		tkind = ""
		if s != "" {
			rec(db.Activity{Kind: k, Summary: firstLine(s, 200), Detail: s})
		}
	}
	addDelta := func(kind, text string) {
		if text == "" {
			return
		}
		if tkind != "" && tkind != kind {
			flush()
		}
		tkind = kind
		tbuf.WriteString(text)
		// Stream a throttled live partial of both assistant text AND thinking so
		// the UI shows live progress instead of appearing frozen during long
		// reasoning chains. Emitted as a transient "progress" row (collapsed to
		// one live line in UI), superseded by the final thinking/text/result row.
		if (kind == "text" || kind == "thinking") && partial.due(time.Now()) {
			if cur := strings.TrimSpace(tbuf.String()); cur != "" {
				if kind == "thinking" {
					runes := utf8.RuneCountInString(cur)
					rec(db.Activity{
						Kind:    "progress",
						Summary: fmt.Sprintf("思考中（%d 字）：%s", runes, firstLine(cur, 160)),
						Detail:  tailRunes(cur, 400),
					})
				} else {
					rec(db.Activity{Kind: "progress", Summary: firstLine(cur, 200), Detail: tailRunes(cur, 600)})
				}
			}
		}
	}
	lastTool := &runTrace{startedAt: time.Now()}
	var lastUsage *llm.TokenUsage

	var finalText string
	var rerr error
	for ev, err := range s.Prompt(ctx, input) {
		if err != nil {
			flush()
			if ctx.Err() != nil { // engine/user cancellation, not a provider failure
				sum, detail := terminalText(ctx, &session.Terminal{Reason: reason, Err: ctx.Err()}, lastTool)
				rec(activityWithUsage(db.Activity{Kind: "result", Summary: firstLine(sum, 400), Detail: detail}, lastUsage))
				return finalText, reason, ctx.Err()
			}
			rec(activityWithUsage(db.Activity{Kind: "result", IsError: true, Summary: "执行出错: " + err.Error(), Detail: err.Error()}, lastUsage))
			return finalText, reason, err
		}
		switch ev.Kind {
		case session.KindProgress:
			flush()
			rec(db.Activity{Kind: "progress", Summary: firstLine(ev.Text, 400), Detail: ev.Text})
		case session.KindSteer:
			flush()
			rec(db.Activity{Kind: "progress", Summary: "已注入插话纠偏：" + firstLine(ev.Text, 360), Detail: ev.Text})
		case session.KindFollowUp:
			flush()
			rec(db.Activity{Kind: "progress", Summary: "开始执行排队续问：" + firstLine(ev.Text, 360), Detail: ev.Text})
		case session.KindRollback:
			// TTSR aborted and rolled back the in-flight stream: discard buffered
			// partial text/thinking without flushing tainted fragments.
			tbuf.Reset()
			tkind = ""
			rec(db.Activity{Kind: "progress", Summary: firstLine(ev.Text, 400), Detail: ev.Text})
		case session.KindToolUse:
			if ev.ToolUse == nil {
				continue
			}
			flush()
			toolNames[ev.ToolUse.ID] = ev.ToolUse.Name
			in := string(ev.ToolUse.Input)
			lastTool.start(ev.ToolUse.ID, ev.ToolUse.Name, in)
			auditTrace.Start(ev.ToolUse.ID, ev.ToolUse.Name, ev.ToolUse.Input)
			rec(db.Activity{Kind: "tool_use", Tool: ev.ToolUse.Name, ToolUseID: ev.ToolUse.ID,
				Summary: ev.ToolUse.Name + " " + firstLine(in, 200), Detail: in})
		case session.KindToolResult:
			if ev.ToolResult == nil {
				continue
			}
			flush()
			out := blocksText(ev.ToolResult.Content)
			name := toolNames[ev.ToolResult.ToolUseID]
			if name == "" {
				name = ev.ToolResult.Name
			}
			metadata := map[string]any{}
			if name == "" {
				name = "unknown_tool"
				metadata["tool_name_unresolved"] = true
			}
			if strings.HasPrefix(out, "[cached: identical read-only call") {
				metadata["read_memo_hit"] = true
			}
			if strings.HasPrefix(out, "error: tool batch rejected before execution:") {
				metadata["failure_stage"] = "tool_batch_validation"
				metadata["execution_started"] = false
			}
			if name == "save_investigation_progress" && ev.ToolResult.IsError {
				var feedback struct {
					Errors    []json.RawMessage `json:"validation_errors"`
					Total     int               `json:"validation_errors_total"`
					ErrorCode string            `json:"error_code"`
				}
				if json.Unmarshal([]byte(out), &feedback) == nil {
					if len(feedback.Errors) > 0 {
						metadata["failure_stage"] = "progress_validation"
						metadata["validation_errors_count"] = max(len(feedback.Errors), feedback.Total)
					}
					if feedback.ErrorCode == "persistence_failed" {
						metadata["failure_stage"] = "progress_persistence"
					}
				}
			}
			var meta json.RawMessage
			if len(metadata) > 0 {
				meta, _ = json.Marshal(metadata)
			}
			lastTool.doneWithResult(ev.ToolResult.ToolUseID, ev.ToolResult.IsError, out)
			auditTrace.Complete(ev.ToolResult.ToolUseID, out, ev.ToolResult.IsError)
			rec(db.Activity{Kind: "tool_result", Tool: name, ToolUseID: ev.ToolResult.ToolUseID, Metadata: meta,
				IsError: ev.ToolResult.IsError, Summary: firstLine(out, 200), Detail: out})
		case session.KindText:
			addDelta("text", ev.Text)
		case session.KindThinking:
			addDelta("thinking", ev.Text)
		case session.KindUsage:
			// live cumulative token usage (per model turn). Emitted as a non-rendered
			// "usage" activity carrying only the token fields; the UI uses the latest
			// one for a running session's live token count. Don't flush() here — the
			// buffered final-answer text must stay for the KindResult de-dup.
			if ev.Usage != nil {
				u := *ev.Usage
				lastUsage = &u
				rec(db.Activity{Kind: "usage",
					InputTokens: &u.Input, OutputTokens: &u.Output,
					CacheReadTokens: &u.CacheRead, CacheWriteTokens: &u.CacheWrite})
			}
		case session.KindResult:
			if ev.Terminal != nil {
				if ev.Terminal.Reason != session.ReasonAbortedStreaming {
					sidequestion.Finish(ctx, ev.Terminal.Messages)
				}
				finalText = ev.Terminal.Text
				reason = ev.Terminal.Reason
				// the buffered tail text usually equals Terminal.Text (final answer);
				// drop it to avoid a duplicate record, the result row carries it.
				if tkind == "text" && strings.TrimSpace(tbuf.String()) == strings.TrimSpace(ev.Terminal.Text) {
					tbuf.Reset()
					tkind = ""
				}
				flush() // flush any trailing thinking / non-final text
				sum, detail := ev.Terminal.Text, ev.Terminal.Text
				if sum == "" || ev.Terminal.Err != nil || ev.Terminal.Reason == session.ReasonAbortedTools || ev.Terminal.Reason == session.ReasonAbortedStreaming {
					sum, detail = terminalText(ctx, ev.Terminal, lastTool)
				}
				u := ev.Terminal.Usage // cumulative token usage for this session
				var resultMeta json.RawMessage
				if m := ev.Terminal.Metrics; m != nil {
					resultMeta, _ = json.Marshal(map[string]any{
						"telemetry": map[string]any{
							"queue_wait_ms":  m.Phases.QueueWaitMS,
							"compaction_ms":  m.Phases.CompactionMS,
							"model_ms":       m.Phases.ModelMS,
							"first_token_ms": m.Phases.FirstTokenMS,
							"tool_ms":        m.Phases.ToolMS,
							"elapsed_ms":     m.Elapsed.Milliseconds(),
							"steps":          m.Steps,
							"model_calls":    m.ModelCalls,
							"tool_calls":     m.ToolCalls,
							"compactions":    m.Compactions,
						},
					})
				}
				exhaustedWithoutSummary := (ev.Terminal.Reason == session.ReasonMaxTurns || ev.Terminal.Reason == session.ReasonTimeout) && strings.TrimSpace(ev.Terminal.Text) == ""
				isErr := ev.Terminal.Err != nil || exhaustedWithoutSummary
				rec(db.Activity{Kind: "result", IsError: isErr,
					Summary: firstLine(sum, 400), Detail: detail, Metadata: resultMeta,
					InputTokens: &u.Input, OutputTokens: &u.Output,
					CacheReadTokens: &u.CacheRead, CacheWriteTokens: &u.CacheWrite})
				if ev.Terminal.Err != nil {
					rerr = ev.Terminal.Err
				}
			}
		}
	}
	flush() // safety: any unflushed text if the stream ended without KindResult
	return finalText, reason, rerr
}

func activityWithUsage(activity db.Activity, usage *llm.TokenUsage) db.Activity {
	if usage == nil {
		return activity
	}
	u := *usage
	activity.InputTokens = &u.Input
	activity.OutputTokens = &u.Output
	activity.CacheReadTokens = &u.CacheRead
	activity.CacheWriteTokens = &u.CacheWrite
	return activity
}

// blocksText concatenates the text of a tool-result's content blocks.
func blocksText(blocks []llm.Part) string {
	var b strings.Builder
	for _, bl := range blocks {
		if bl.Type == llm.BlockText && bl.Text != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(bl.Text)
		}
	}
	return b.String()
}

// firstLine returns a single-line, rune-capped preview for the summary column.
func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if before, _, found := strings.Cut(s, "\n"); found {
		s = before
	}
	if utf8.RuneCountInString(s) > max {
		s = string([]rune(s)[:max]) + "…"
	}
	return s
}

// tailRunes returns at most the trailing max runes of s so ephemeral streaming
// progress previews never copy multi-dozen-KB reasoning buffers into every tick.
func tailRunes(s string, max int) string {
	s = strings.TrimSpace(s)
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return "…" + string(r[len(r)-max:])
}

// Preserve the recorded session's visible messages, excluding thinking blocks.
// This is audit context; the judge receives only bounded, paired execution
// evidence selected from it, never assistant prose or thinking blocks.
func approvalHistory(messages []llm.ChatMessage) []db.InterceptContextEntry {
	var entries []db.InterceptContextEntry
	for _, message := range messages {
		for _, block := range llm.Parts(message) {
			entry := db.InterceptContextEntry{Kind: string(message.Role)}
			switch block.Type {
			case llm.BlockText:
				entry.Text = block.Text
			case llm.BlockToolUse:
				entry.Kind, entry.Tool, entry.ToolUseID, entry.Text = "tool_use", block.Name, block.ID, string(block.Input)
			case llm.BlockToolResult:
				entry.Kind, entry.ToolUseID, entry.Text, entry.IsError = "tool_result", block.ToolUseID, blocksText(block.Content), block.IsError
			default:
				continue
			}
			entries = append(entries, entry)
		}
	}
	return entries
}
