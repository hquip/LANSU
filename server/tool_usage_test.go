package server

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	actool "xbai/tool"

	"lansu/agent"
	"lansu/db"
)

type recordingToolUsage struct {
	rows []*db.ToolUsage
	err  error
}

func (r *recordingToolUsage) InsertToolUsage(row *db.ToolUsage) error {
	copy := *row
	r.rows = append(r.rows, &copy)
	return r.err
}

func TestMeterToolRecordsAttributionAndDelegates(t *testing.T) {
	calls := 0
	base := actool.Define(actool.Definition{
		Name: "record_fact",
		Execute: func(context.Context, json.RawMessage, *actool.ExecutionContext) (actool.Result, error) {
			calls++
			return actool.Result{}, nil
		},
	})
	recorder := &recordingToolUsage{}
	ri := agent.RunInfo{TaskID: 42, ExplorationID: 8, IntentID: 9, SessionID: "session-1"}
	wrapped := meterTool(base, recorder, "record_fact", "worker", ri)

	if _, err := actool.CallResult(context.Background(), wrapped, json.RawMessage(`{"secret":"not persisted"}`), nil); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("delegate calls: want 1, got %d", calls)
	}
	if len(recorder.rows) != 1 {
		t.Fatalf("usage rows: want 1, got %d", len(recorder.rows))
	}
	got := recorder.rows[0]
	if got.ToolKey != "record_fact" || got.AgentKey != "worker" || got.TaskID != 42 ||
		got.ExplorationID != 8 || got.IntentID != 9 || got.SessionID != "session-1" {
		t.Fatalf("unexpected attribution: %+v", got)
	}
}

func TestMeterToolFailureDoesNotBreakInvocation(t *testing.T) {
	calls := 0
	base := actool.Define(actool.Definition{
		Name: "list_facts",
		Execute: func(context.Context, json.RawMessage, *actool.ExecutionContext) (actool.Result, error) {
			calls++
			return actool.Result{}, nil
		},
	})
	recorder := &recordingToolUsage{err: errors.New("ledger unavailable")}
	wrapped := meterTool(base, recorder, "list_facts", "worker", agent.RunInfo{})

	if _, err := actool.CallResult(context.Background(), wrapped, nil, nil); err != nil {
		t.Fatalf("metering error leaked into tool call: %v", err)
	}
	if calls != 1 {
		t.Fatalf("delegate calls: want 1, got %d", calls)
	}
}

func TestMeterToolKeepsRawInputContract(t *testing.T) {
	exec := func(context.Context, json.RawMessage, *actool.ExecutionContext) (actool.Result, error) {
		return actool.Result{}, nil
	}
	raw := actool.Define(actool.Definition{Name: "save_investigation_progress", RawInput: true, Execute: exec})
	if !actool.AcceptsRawInput(meterTool(agent.DecorateTool(raw, "", nil), &recordingToolUsage{}, "save_investigation_progress", "worker", agent.RunInfo{})) {
		t.Fatal("metered catalog tool lost its raw-input contract")
	}
	strict := actool.Define(actool.Definition{Name: "record_fact", Execute: exec})
	if actool.AcceptsRawInput(meterTool(agent.DecorateTool(strict, "", nil), &recordingToolUsage{}, "record_fact", "worker", agent.RunInfo{})) {
		t.Fatal("strict tool became raw-input")
	}
}
