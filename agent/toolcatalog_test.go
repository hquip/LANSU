package agent

import (
	"context"
	"encoding/json"
	"testing"

	actool "xbai/tool"
)

// TestBuiltinToolSeeds ensures the catalog builds from a nil-store ToolSet without
// panicking, has stable keys, unions agent bindings, and carries real descriptions.
func TestBuiltinToolSeeds(t *testing.T) {
	seeds := BuiltinToolSeeds()
	if len(seeds) == 0 {
		t.Fatal("no seeds")
	}
	byKey := map[string]ToolSeed{}
	for _, s := range seeds {
		if s.Key == "" || s.Desc == "" {
			t.Errorf("seed %q missing key/desc", s.Key)
		}
		byKey[s.Key] = s
	}
	// record_fact is bound to worker (also mainagent, which can log confirmed facts).
	rf, ok := byKey["record_fact"]
	hasWorker := false
	for _, a := range rf.Agents {
		if a == "worker" {
			hasWorker = true
		}
	}
	if !ok || !hasWorker {
		t.Errorf("record_fact agents = %v, want to include worker", rf.Agents)
	}
	// add_task_scope is bound to the planner (deliberate scope widening).
	if ts, ok := byKey["add_task_scope"]; !ok || len(ts.Agents) == 0 {
		t.Errorf("add_task_scope not seeded / has no agent binding: %v", ts.Agents)
	}
	// record_source_sink (graybox source-audit ledger) is bound to the static
	// analysts and pentest.
	if ss, ok := byKey["record_source_sink"]; !ok {
		t.Error("record_source_sink not seeded")
	} else {
		want := map[string]bool{"js_analyst": false, "component_analyst": false, "pentest": false}
		for _, a := range ss.Agents {
			if _, ok := want[a]; ok {
				want[a] = true
			}
		}
		for a, bound := range want {
			if !bound {
				t.Errorf("record_source_sink not bound to %s: %v", a, ss.Agents)
			}
		}
	}
	// SDK generic tools (incl. sleep, now part of DefaultTools) are deliberately NOT
	// seeded — every agent owns them; they flow through ToolResolve untouched.
	for _, k := range []string{"Bash", "Read", "Write", "Edit", "Grep", "sleep"} {
		if _, ok := byKey[k]; ok {
			t.Errorf("SDK tool %q should not be seeded", k)
		}
	}
}

// TestDecorateToolInjectsDefaults verifies a schema "default" fills a missing param
// before the underlying handler runs, and an explicitly-provided value is kept.
func TestDecorateToolInjectsDefaults(t *testing.T) {
	var seen map[string]any
	base := actool.Define(actool.Definition{
		Name: "probe", Description: "orig",
		Execute: func(_ context.Context, in json.RawMessage, _ *actool.ExecutionContext) (actool.Result, error) {
			_ = json.Unmarshal(in, &seen)
			return actool.Text("ok"), nil
		},
	})
	schema := map[string]any{"type": "object", "properties": map[string]any{
		"limit": map[string]any{"type": "integer", "description": "n", "default": float64(3)},
		"q":     map[string]any{"type": "string", "description": "query"},
	}}
	dec := DecorateTool(base, "new desc", schema)
	if dec.Spec().Description != "new desc" {
		t.Errorf("description = %q", dec.Spec().Description)
	}

	// limit omitted → default 3 injected; q kept.
	if _, err := actool.CallResult(context.Background(), dec, json.RawMessage(`{"q":"x"}`), nil); err != nil {
		t.Fatal(err)
	}
	if seen["limit"] != float64(3) || seen["q"] != "x" {
		t.Errorf("injected = %v, want limit=3 q=x", seen)
	}

	// limit provided → default does NOT override.
	if _, err := actool.CallResult(context.Background(), dec, json.RawMessage(`{"limit":9}`), nil); err != nil {
		t.Fatal(err)
	}
	if seen["limit"] != float64(9) {
		t.Errorf("limit = %v, want 9 (no override)", seen["limit"])
	}
}

// TestRecordSourceSinkInDomainReg guards against the seed binding existing while
// the runtime handler is missing: record_source_sink is bound to analysts/pentest
// via BuiltinToolSeeds but owned by none of the agent tool sets, so it must be in
// AllDomainTools (the source of the server tool registry) or it is uncallable.
func TestRecordSourceSinkInDomainReg(t *testing.T) {
	ts := NewToolSet(nil, "")
	for _, tool := range ts.AllDomainTools() {
		if tool.Spec().Name == "record_source_sink" {
			return
		}
	}
	t.Fatal("record_source_sink missing from AllDomainTools; handler would be unavailable at runtime")
}
