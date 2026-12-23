package server

import "testing"

func TestCoreMCPDirectUnlockAndInlinePromotion(t *testing.T) {
	for _, role := range []string{"worker", "pentest", "auth_logic_tester", "injection_tester", "client_xss_tester"} {
		if !isDirectlyUnlockedCoreMCP(role, browserMCPName) {
			t.Fatalf("expected browser MCP directly unlocked for %s", role)
		}
		if !isDirectlyUnlockedCoreMCP(role, "apitest") {
			t.Fatalf("expected apitest MCP directly unlocked for %s", role)
		}
	}
	if isDirectlyUnlockedCoreMCP("planner", browserMCPName) || isDirectlyUnlockedCoreMCP("auto", "apitest") {
		t.Fatal("non-execution roles must not receive direct core MCP unlock")
	}
	if isDirectlyUnlockedCoreMCP("worker", "assetx") {
		t.Fatal("non-core recon MCPs should remain skill-gated")
	}

	for _, promoted := range []string{
		"mcp__apitest__authMatrixTest",
		"mcp__apitest__diffResponses",
		"mcp__apitest__fuzzApiEndpoints",
		"mcp__apitest__httpRaw",
		"mcp__apitest__extractSecrets",
	} {
		if !isPromotedInlineMCPTool("worker", "apitest", promoted, false) {
			t.Fatalf("expected %s promoted inline for worker", promoted)
		}
	}
	// Specialist regression tools stay out of default promotion.
	if isPromotedInlineMCPTool("worker", "apitest", "mcp__apitest__auditAuthFlowPolicy", true) {
		t.Fatal("specialist-only tool must not be promoted inline")
	}
	// Core browser tools are promoted inline ONLY once their real parameter schema is cached.
	for _, btool := range []string{
		"mcp__browser__browser_navigate",
		"mcp__browser__browser_snapshot",
		"mcp__browser__browser_network_requests",
		"mcp__browser__browser_evaluate",
	} {
		if isPromotedInlineMCPTool("worker", browserMCPName, btool, false) {
			t.Fatalf("%s must stay deferred when cached schema is missing", btool)
		}
		if !isPromotedInlineMCPTool("worker", browserMCPName, btool, true) {
			t.Fatalf("%s should be promoted inline once cached schema exists", btool)
		}
	}
	// Non-core browser tools stay unlocked-deferred to keep tool prompt compact.
	if isPromotedInlineMCPTool("worker", browserMCPName, "mcp__browser__browser_drag", true) {
		t.Fatal("non-core browser tool should remain deferred")
	}
}
