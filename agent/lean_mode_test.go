package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"xbai/llm"
	"xbai/session"
	actool "xbai/tool"
)

func dummyTool(name string) actool.Tool {
	return actool.Define(actool.Definition{
		Name:   name,
		Schema: map[string]any{"type": "object"},
		Execute: func(context.Context, json.RawMessage, *actool.ExecutionContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
}

func TestLeanExecutionFlagAndToolFiltering(t *testing.T) {
	if leanExecutionEnabled(context.Background()) {
		t.Fatal("lean mode must default to false without runtime config")
	}
	ctx := session.WithRuntimeResolver(context.Background(), func(context.Context) (session.RuntimeOptions, error) {
		cfg := session.DefaultRuntimeOptions()
		cfg.LeanMode = true
		cfg.Sandbox.Profile = "workstation"
		return cfg, nil
	})
	if !leanExecutionEnabled(ctx) {
		t.Fatal("expected leanExecutionEnabled == true")
	}
	if got := sandboxProfileFromContext(ctx); got != "workstation" {
		t.Fatalf("expected workstation profile, got %q", got)
	}

	inTools := []actool.Tool{
		dummyTool("Bash"),
		dummyTool("Read"),
		dummyTool("Write"),
		dummyTool("record_fact"),
		dummyTool("report_finding"),
		dummyTool("traffic_search"),
		dummyTool("get_investigation_progress"),
		dummyTool("save_investigation_progress"),
		dummyTool("TodoWrite"),
		dummyTool("research_list_pending"),
		dummyTool("research_dispatch_pending"),
		dummyTool("kb_search"),
		dummyTool("world_model_summary"),
		dummyTool("RunToolPipeline"),
		dummyTool("mcp__browser__browser_navigate"),
		dummyTool("mcp__browser__browser_drag"),
		dummyTool("mcp__apitest__httpRaw"),
	}
	inDef := DeferredInfo{
		Deferred:             []string{"mcp__browser__browser_drag", "kb_search"},
		GlobalNames:          []string{"mcp__browser__browser_drag", "kb_search"},
		CaseGuidance:         "big case essay",
		ResearchGuidance:     "big research essay",
		MemoryGuidance:       "big memory essay",
		DelegationGuidance:   "big delegation essay",
		IdentityGuidance:     "verified cookie header",
		LootContextGuidance:  "jwt token loot",
		FindingGuidance:      "validation guidance",
	}
	kept, outDef := filterLeanWorkerTools(inTools, inDef)
	keptNames := map[string]bool{}
	for _, tl := range kept {
		keptNames[tl.Spec().Name] = true
	}
	for _, want := range []string{"Bash", "Read", "Write", "record_fact", "report_finding", "traffic_search", "mcp__browser__browser_navigate", "mcp__apitest__httpRaw"} {
		if !keptNames[want] {
			t.Fatalf("lean filter dropped core tool %q", want)
		}
	}
	for _, banned := range []string{"get_investigation_progress", "save_investigation_progress", "TodoWrite", "research_list_pending", "research_dispatch_pending", "kb_search", "world_model_summary", "RunToolPipeline", "mcp__browser__browser_drag"} {
		if keptNames[banned] {
			t.Fatalf("lean filter retained ceremonial/bloated tool %q", banned)
		}
	}
	if len(outDef.Deferred) != 0 || len(outDef.GlobalNames) != 0 {
		t.Fatalf("expected SearchExtraTools deferral cleared in lean mode: %+v", outDef)
	}
	if outDef.CaseGuidance != "" || outDef.ResearchGuidance != "" || outDef.MemoryGuidance != "" || outDef.DelegationGuidance != "" {
		t.Fatalf("expected secondary guidance walls stripped in lean mode: %+v", outDef)
	}
	if outDef.IdentityGuidance != "verified cookie header" || outDef.LootContextGuidance != "jwt token loot" {
		t.Fatalf("expected identity & loot context preserved in lean mode: %+v", outDef)
	}

	prefix := workerLeanSystemPrefix("http://127.0.0.1:18788", "/ca.pem", true, "workstation")
	if len([]rune(prefix)) > 900 {
		t.Fatalf("lean worker system prefix too bloated (%d runes): %s", len([]rune(prefix)), prefix)
	}
	if !strings.Contains(prefix, "record_fact") || (!strings.Contains(prefix, "workstation") && !strings.Contains(prefix, "可写容器工作站")) {
		t.Fatalf("lean worker system prefix missing expected workstation/writeback guidance: %s", prefix)
	}

	plannerSys := plannerLeanSystem("get shell", "/tmp/data", "/tmp/work")
	if strings.Contains(plannerSys, "TodoWrite") {
		t.Fatalf("lean planner system still references removed TodoWrite tool")
	}
	if strings.Contains(leanPlannerSettlement(false).Prompt, "TodoWrite") {
		t.Fatalf("lean planner settlement still references removed TodoWrite tool")
	}

	// SpinGuard in Lean Mode must not reference removed save_investigation_progress/TodoWrite
	// and must not cut off deep runs at turn 20.
	g := newSpinGuard(leanSpinGuardOptions())
	g.turn = 25
	g.pendingEvidence = true
	g.checkEvidenceBudget()
	if g.stopReason != "" {
		t.Fatalf("lean spinGuard prematurely stopped deep run at turn 25: %s", g.stopReason)
	}
	g.turn = 40
	g.checkEvidenceBudget()
	notice := g.takeStopNotice()
	if notice == "" || strings.Contains(notice, "save_investigation_progress") || strings.Contains(notice, "TodoWrite") {
		t.Fatalf("unexpected lean stop notice: %q", notice)
	}
	// Repeat call block in Lean Mode must also omit save_investigation_progress.
	g2 := newSpinGuard(leanSpinGuardOptions())
	call := llm.ToolCall{ID: "c1", Name: "Bash", Arguments: `{"command":"curl https://example.com/a"}`}
	for i := 0; i < 3; i++ {
		if blocked, _ := g2.beforeToolCall(call); blocked {
			t.Fatalf("unexpected block on call %d", i+1)
		}
	}
	blocked, msg := g2.beforeToolCall(call)
	if !blocked || strings.Contains(msg, "save_investigation_progress") {
		t.Fatalf("expected lean repeat block without save_investigation_progress, got blocked=%v msg=%q", blocked, msg)
	}

	// Lean Mode 403/404 miss streak must emit a soft pivot nudge and reset instead
	// of permanently locking out subsequent Bash probing on hardened targets.
	g3 := newSpinGuard(leanSpinGuardOptions())
	var lastOut string
	for i := 0; i < 20; i++ {
		c := llm.ToolCall{ID: "m" + string(rune('a'+i)), Name: "Bash", Arguments: `{"command":"curl -s https://hardened.example.com/p` + string(rune('a'+i)) + `"}`}
		if blk, _ := g3.beforeToolCall(c); blk {
			t.Fatalf("lean spinGuard unexpectedly hard-blocked probe %d", i+1)
		}
		lastOut = g3.afterToolCall(c, "HTTP/1.1 404 Not Found")
	}
	if !strings.Contains(lastOut, "深挖换向提醒") {
		t.Fatalf("expected soft pivot nudge at lean miss streak, got %q", lastOut)
	}
	nextCall := llm.ToolCall{ID: "m_next", Name: "Bash", Arguments: `{"command":"curl -s https://hardened.example.com/new-angle"}`}
	if blk, reason := g3.beforeToolCall(nextCall); blk {
		t.Fatalf("lean spinGuard permanently locked out Bash after soft pivot: %q", reason)
	}
}
