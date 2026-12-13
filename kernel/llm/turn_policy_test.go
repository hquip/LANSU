package llm

import (
	"context"
	"testing"
)

func TestAdaptiveTurnPolicyFastReconDeepEscalationAndFastSettlement(t *testing.T) {
	pol := AdaptiveTurnPolicy{
		FastModel:         "claude-3-5-haiku",
		DeepModel:         "claude-opus-4-1",
		EscalateAfterStep: 4,
	}

	// Early recon turn -> fast model + disabled thinking
	d1 := pol.Decide(context.Background(), AdaptiveTurnInput{StepNo: 1, EstimatedTokens: 2000, RecentText: "200 OK index"})
	if d1.Escalated || d1.Override.Model != "claude-3-5-haiku" || d1.Override.ThinkingType != "disabled" {
		t.Fatalf("expected fast recon decision, got %+v", d1)
	}

	// Security signal on step 2 -> immediate deep escalation + high effort
	d2 := pol.Decide(context.Background(), AdaptiveTurnInput{StepNo: 2, EstimatedTokens: 4000, RecentText: "HTTP/1.1 500 Internal Server Error SQLSTATE[42601]"})
	if !d2.Escalated || d2.Override.Model != "claude-opus-4-1" || d2.Override.ReasoningEffort != "high" {
		t.Fatalf("expected deep escalation on SQL error signal, got %+v", d2)
	}

	// Settlement wrap-up -> drops back to fast model
	d3 := pol.Decide(context.Background(), AdaptiveTurnInput{StepNo: 8, Settling: true, RecentText: "SQLSTATE"})
	if d3.Escalated || d3.Override.Model != "claude-3-5-haiku" {
		t.Fatalf("expected settlement on fast model, got %+v", d3)
	}

	// Step 1 task brief mentioning target security concepts ("jwt", "idor", "bypass")
	// must NOT falsely escalate before any tool has executed.
	d4 := pol.Decide(context.Background(), AdaptiveTurnInput{StepNo: 1, EstimatedTokens: 2000, RecentText: "Assess jwt oauth idor and bypass on /api"})
	if d4.Escalated || d4.Override.Model != "claude-3-5-haiku" {
		t.Fatalf("step 1 task brief must stay on fast recon model, got %+v", d4)
	}
}
