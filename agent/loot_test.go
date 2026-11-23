package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"lansu/db"
	nativeTool "xbai/tool"
)

func TestLootToolGateAndWrite(t *testing.T) {
	oldEnabled, oldLoot, oldIntel := LootEnabled, LootRecord, IntelligenceEnabled
	oldResolve, oldAugment := ToolResolve, ToolAugment
	defer func() {
		LootEnabled, LootRecord, IntelligenceEnabled, ToolResolve, ToolAugment = oldEnabled, oldLoot, oldIntel, oldResolve, oldAugment
	}()
	ToolResolve, ToolAugment = nil, nil
	enabled, calls := false, 0
	LootEnabled = func() bool { return enabled }
	IntelligenceEnabled = func() bool { return enabled }
	LootRecord = func(_ context.Context, taskID, nodeID int64, worker string, in db.LootInput) (int64, error) {
		calls++
		if taskID != 42 || nodeID != 7 || worker != "qa" || in.LootType != "jwt_secret" {
			t.Fatalf("bad attribution")
		}
		return 123, nil
	}
	ts := NewToolSet(nil, "qa")
	ts.SetTaskID(42)
	ts.SetOwnerNode(7)
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 42, IntentID: 7})
	tools, _, cleanup := AugmentTools(ctx, "worker", ts.WorkerTools())
	cleanup()
	for _, tool := range tools {
		if tool.Spec().Name == "record_loot" {
			t.Fatal("disabled loot tool exposed")
		}
	}
	enabled = true
	tools, def, cleanup := AugmentTools(ctx, "worker", ts.WorkerTools())
	cleanup()
	if def.IntelligenceGuidance == "" {
		t.Fatal("missing guidance")
	}
	var loot nativeTool.Tool
	for _, tool := range tools {
		if tool.Spec().Name == "record_loot" {
			loot = tool
		}
	}
	if loot == nil {
		t.Fatal("missing enabled loot tool")
	}
	result, err := nativeTool.CallResult(ctx, loot, json.RawMessage(`{"loot_type":"jwt_secret","label":"fixture jwt","secret":{"secret":"jwt-fixture"},"evidence":"local fixture","confidence":"observed"}`), nil)
	if err != nil || result.IsError || calls != 1 || ts.Writes().Total() != 1 {
		t.Fatal("record failed", err, result.Flatten())
	}
	if strings.Contains(mustJSON(loot.Spec().Parameters), "password") == false {
		t.Fatal("typed secret schema missing")
	}
	LootRecord = nil
	result, err = nativeTool.CallResult(ctx, loot, json.RawMessage(`{"loot_type":"jwt_secret","label":"fixture jwt","secret":{"secret":"jwt-fixture"},"evidence":"local fixture","confidence":"observed"}`), nil)
	if err != nil || !result.IsError || calls != 1 {
		t.Fatal("nil hook was accepted", err, result.Flatten())
	}
	LootRecord = func(_ context.Context, _, _ int64, _ string, _ db.LootInput) (int64, error) { calls++; return 123, nil }
	result, err = nativeTool.CallResult(ctx, loot, json.RawMessage(`{"loot_type":`), nil)
	if err != nil || !result.IsError || calls != 1 {
		t.Fatal("invalid JSON was accepted", err, result.Flatten())
	}
}
