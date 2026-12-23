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
		if !isPromotedInlineMCPTool("worker", "apitest", promoted) {
			t.Fatalf("expected %s promoted inline for worker", promoted)
		}
	}
	// Specialist regression tools stay out of default promotion.
	if isPromotedInlineMCPTool("worker", "apitest", "mcp__apitest__auditAuthFlowPolicy") {
		t.Fatal("specialist-only tool must not be promoted inline")
	}
	// Browser tools stay lazy-schema (unlocked in globalNames) so Playwright doesn't eager-spawn.
	if isPromotedInlineMCPTool("worker", browserMCPName, "mcp__browser__browser_navigate") {
		t.Fatal("browser tools should stay unlocked-deferred rather than inline-schema without DB schema")
	}
}
