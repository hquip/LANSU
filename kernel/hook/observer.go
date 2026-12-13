package hook

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"
	"xbai/llm"
)

const (
	defaultMaxFailureSamples = 16
	defaultMaxFieldRunes     = 512
)

// ObserverOptions configures a generic execution trajectory observer.
type ObserverOptions struct {
	MaxFailureSamples int
	MaxFieldRunes     int
	OnComplete        func(context.Context, RunSummary)
}

// ToolStat summarizes invocations and failures for one tool name.
type ToolStat struct {
	Name     string `json:"name"`
	Calls    int    `json:"calls"`
	Failures int    `json:"failures,omitempty"`
}

// FailureRecord stores one bounded tool failure sample for offline reflection.
type FailureRecord struct {
	Time      time.Time `json:"time"`
	Tool      string    `json:"tool"`
	Arguments string    `json:"arguments,omitempty"`
	Error     string    `json:"error"`
}

// RunSummary is a domain-agnostic snapshot of one agent run's signals.
type RunSummary struct {
	SessionID          string          `json:"session_id,omitempty"`
	Goal               string          `json:"goal,omitempty"`
	StartedAt          time.Time       `json:"started_at,omitempty"`
	EndedAt            time.Time       `json:"ended_at,omitempty"`
	DurationMS         int64           `json:"duration_ms,omitempty"`
	ModelSteps         int             `json:"model_steps"`
	ModelErrors        int             `json:"model_errors,omitempty"`
	TotalToolCalls     int             `json:"total_tool_calls"`
	TotalToolFailures  int             `json:"total_tool_failures,omitempty"`
	Tools              []ToolStat      `json:"tools,omitempty"`
	ToolSequence       []string        `json:"tool_sequence,omitempty"`
	FailureSamples     []FailureRecord `json:"failure_samples,omitempty"`
	ConsultedMemoryIDs []string        `json:"consulted_memory_ids,omitempty"`
	FinalError         string          `json:"final_error,omitempty"`
}

const maxObservedToolSequence = 64

// RunObserver attaches to Hook lifecycles to collect bounded run telemetry and
// consulted lesson IDs for downstream feedback or offline evolution loops.
type RunObserver struct {
	mu                sync.Mutex
	maxFailureSamples int
	maxFieldRunes     int
	onComplete        func(context.Context, RunSummary)

	sessionID   string
	goal        string
	startedAt   time.Time
	endedAt     time.Time
	modelSteps  int
	modelErrors int
	toolCalls   int
	toolFails   int
	toolStats   map[string]*ToolStat
	toolSeq     []string
	failures    []FailureRecord
	memoryIDs   map[string]struct{}
	finalError  string
}

func NewRunObserver(opts ObserverOptions) *RunObserver {
	maxSamples := opts.MaxFailureSamples
	if maxSamples <= 0 {
		maxSamples = defaultMaxFailureSamples
	}
	maxRunes := opts.MaxFieldRunes
	if maxRunes <= 0 {
		maxRunes = defaultMaxFieldRunes
	}
	return &RunObserver{
		maxFailureSamples: maxSamples,
		maxFieldRunes:     maxRunes,
		onComplete:        opts.OnComplete,
		toolStats:         map[string]*ToolStat{},
		memoryIDs:         map[string]struct{}{},
	}
}

// RecordMemoryIDs records lesson IDs retrieved during the observed run.
// Its signature matches memory.NativeToolOptions.OnQueryIDs.
func (o *RunObserver) RecordMemoryIDs(ids []string) {
	if o == nil || len(ids) == 0 {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			o.memoryIDs[id] = struct{}{}
		}
	}
}

// Hooks returns a *Hooks wired into this observer. Combine with Compose when
// other session hooks are present.
func (o *RunObserver) Hooks() *Hooks {
	if o == nil {
		return nil
	}
	return &Hooks{
		SessionStart: func(_ context.Context, ev SessionEvent) {
			o.mu.Lock()
			defer o.mu.Unlock()
			if o.startedAt.IsZero() {
				o.startedAt = time.Now().UTC()
			}
			if ev.SessionID != "" {
				o.sessionID = ev.SessionID
			}
			if ev.Goal != "" {
				o.goal = truncateRunes(ev.Goal, o.maxFieldRunes)
			}
		},
		AfterModel: func(_ context.Context, _ int, _ *llm.Turn, err error) {
			o.mu.Lock()
			defer o.mu.Unlock()
			if o.startedAt.IsZero() {
				o.startedAt = time.Now().UTC()
			}
			o.modelSteps++
			if err != nil {
				o.modelErrors++
			}
		},
		AfterToolCall: func(_ context.Context, call llm.ToolCall, _ string) {
			o.mu.Lock()
			defer o.mu.Unlock()
			if o.startedAt.IsZero() {
				o.startedAt = time.Now().UTC()
			}
			name := strings.TrimSpace(call.Name)
			if name == "" {
				name = "unknown"
			}
			o.toolCalls++
			st := o.toolStats[name]
			if st == nil {
				st = &ToolStat{Name: name}
				o.toolStats[name] = st
			}
			st.Calls++
			if len(o.toolSeq) < maxObservedToolSequence {
				o.toolSeq = append(o.toolSeq, name)
			}
		},
		ToolFailure: func(_ context.Context, call llm.ToolCall, result string) {
			o.mu.Lock()
			defer o.mu.Unlock()
			name := strings.TrimSpace(call.Name)
			if name == "" {
				name = "unknown"
			}
			o.toolFails++
			st := o.toolStats[name]
			if st == nil {
				st = &ToolStat{Name: name}
				o.toolStats[name] = st
			}
			st.Failures++
			if len(o.failures) < o.maxFailureSamples {
				o.failures = append(o.failures, FailureRecord{
					Time:      time.Now().UTC(),
					Tool:      name,
					Arguments: truncateRunes(strings.TrimSpace(call.Arguments), o.maxFieldRunes),
					Error:     truncateRunes(strings.TrimSpace(result), o.maxFieldRunes),
				})
			}
		},
		SessionEnd: func(ctx context.Context, ev SessionEvent) {
			o.mu.Lock()
			if o.startedAt.IsZero() {
				o.startedAt = time.Now().UTC()
			}
			o.endedAt = time.Now().UTC()
			if ev.SessionID != "" && o.sessionID == "" {
				o.sessionID = ev.SessionID
			}
			if ev.Error != "" {
				o.finalError = truncateRunes(ev.Error, o.maxFieldRunes)
			}
			summary := o.snapshotLocked()
			cb := o.onComplete
			o.mu.Unlock()
			if cb != nil {
				cb(ctx, summary)
			}
		},
	}
}

// Snapshot returns an immutable copy of the collected run telemetry.
func (o *RunObserver) Snapshot() RunSummary {
	if o == nil {
		return RunSummary{}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.snapshotLocked()
}

func (o *RunObserver) snapshotLocked() RunSummary {
	tools := make([]ToolStat, 0, len(o.toolStats))
	for _, st := range o.toolStats {
		tools = append(tools, *st)
	}
	sort.Slice(tools, func(i, j int) bool {
		if tools[i].Calls == tools[j].Calls {
			return tools[i].Name < tools[j].Name
		}
		return tools[i].Calls > tools[j].Calls
	})
	memIDs := make([]string, 0, len(o.memoryIDs))
	for id := range o.memoryIDs {
		memIDs = append(memIDs, id)
	}
	sort.Strings(memIDs)
	failures := append([]FailureRecord(nil), o.failures...)
	var durMS int64
	if !o.startedAt.IsZero() {
		end := o.endedAt
		if end.IsZero() {
			end = time.Now().UTC()
		}
		if d := end.Sub(o.startedAt).Milliseconds(); d > 0 {
			durMS = d
		}
	}
	return RunSummary{
		SessionID:          o.sessionID,
		Goal:               o.goal,
		StartedAt:          o.startedAt,
		EndedAt:            o.endedAt,
		DurationMS:         durMS,
		ModelSteps:         o.modelSteps,
		ModelErrors:        o.modelErrors,
		TotalToolCalls:     o.toolCalls,
		TotalToolFailures:  o.toolFails,
		Tools:              tools,
		ToolSequence:       append([]string(nil), o.toolSeq...),
		FailureSamples:     failures,
		ConsultedMemoryIDs: memIDs,
		FinalError:         o.finalError,
	}
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes]) + "..."
}
