package agent

import (
	"context"
	"encoding/json"
	"testing"

	nativeModel "xbai/llm"
	nativeScope "xbai/scope"
	actool "xbai/tool"
)

type stubLazyDefaultTool struct {
	name string
}

func (s *stubLazyDefaultTool) Spec() nativeModel.ToolSpec {
	return nativeModel.ToolSpec{Name: s.name, Description: "stub", Parameters: map[string]any{"type": "object"}}
}
func (s *stubLazyDefaultTool) ResolveSpec(context.Context) (nativeModel.ToolSpec, error) {
	return nativeModel.ToolSpec{
		Name:        s.name,
		Description: "resolved",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url": map[string]any{"type": "string"},
			},
			"required": []any{"url"},
		},
	}, nil
}
func (*stubLazyDefaultTool) Active() bool { return false }
func (*stubLazyDefaultTool) Call(context.Context, string, nativeScope.Scope) (string, error) {
	return "ok", nil
}
func (*stubLazyDefaultTool) PrepareArguments(args string) (string, error) {
	var m map[string]any
	_ = json.Unmarshal([]byte(args), &m)
	if m == nil {
		m = map[string]any{}
	}
	if _, ok := m["url"]; !ok {
		m["url"] = "https://default.local"
	}
	b, _ := json.Marshal(m)
	return string(b), nil
}
func (s *stubLazyDefaultTool) PreflightArguments(args string) (string, error) {
	return s.PrepareArguments(args)
}

func TestGuardedToolForwardsLazySpecAndArgumentPreparation(t *testing.T) {
	wrapped := guardPanic(&stubLazyDefaultTool{name: "mcp__browser__open"})

	lazy, ok := wrapped.(actool.LazySpecTool)
	if !ok {
		t.Fatal("guardedTool must implement tool.LazySpecTool")
	}
	spec, err := lazy.ResolveSpec(context.Background())
	if err != nil || spec.Description != "resolved" {
		t.Fatalf("ResolveSpec failed: %+v %v", spec, err)
	}

	prep, err := actool.PrepareArguments(wrapped, `{}`)
	if err != nil || prep != `{"url":"https://default.local"}` {
		t.Fatalf("PrepareArguments not forwarded: %q %v", prep, err)
	}

	preflight, ok := wrapped.(interface{ PreflightArguments(string) (string, error) })
	if !ok {
		t.Fatal("guardedTool must forward PreflightArguments")
	}
	pfOut, err := preflight.PreflightArguments(`{}`)
	if err != nil || pfOut != `{"url":"https://default.local"}` {
		t.Fatalf("PreflightArguments not forwarded: %q %v", pfOut, err)
	}
}

func TestEnforceAgentRoleFiltersUnboundDeferredToolsForAllAgents(t *testing.T) {
	kept := []actool.Tool{&stubLazyDefaultTool{name: "record_fact"}}
	def := DeferredInfo{
		Deferred:    []string{"record_fact", "disabled_tool", "unbound_tool"},
		GlobalNames: []string{"record_fact", "disabled_tool"},
	}
	_, outDef := enforceAgentRole("worker", kept, def)
	if len(outDef.Deferred) != 1 || outDef.Deferred[0] != "record_fact" {
		t.Fatalf("expected unbound/disabled tools stripped from Deferred, got %v", outDef.Deferred)
	}
	if len(outDef.GlobalNames) != 1 || outDef.GlobalNames[0] != "record_fact" {
		t.Fatalf("expected unbound/disabled tools stripped from GlobalNames, got %v", outDef.GlobalNames)
	}
}

func TestTTSRPlaceholderRuleTargetsReportFinding(t *testing.T) {
	rules := DefaultStreamRules("worker")
	found := false
	for _, r := range rules {
		if r.ID == "no-placeholder-finding-proof" {
			found = true
			if len(r.ToolNames) != 1 || r.ToolNames[0] != "report_finding" {
				t.Fatalf("expected ToolNames=[report_finding], got %v", r.ToolNames)
			}
		}
	}
	if !found {
		t.Fatal("missing no-placeholder-finding-proof TTSR rule for worker")
	}
}
