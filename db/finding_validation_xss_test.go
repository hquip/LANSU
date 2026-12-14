package db

import (
	"strings"
	"testing"
)

func xssValidation(mode string, checks map[string]bool) FindingValidation {
	return FindingValidation{
		Category: "xss", Mode: mode, Target: "GET /search?q=", Identity: "anonymous", Preconditions: "none",
		Expected: "q encoded", Observed: "q reflected unencoded in HTML body", Impact: "execution not verified",
		Severity: "medium", SeverityReason: "reflected context", Checks: checks,
		Evidence: []ValidationRef{{Kind: "command", ID: "1", Role: "baseline"}, {Kind: "command", ID: "2", Role: "proof"}},
	}
}

func TestLiveXSSWithoutExecutionGuidesToStatic(t *testing.T) {
	err := ValidateFindingValidation(xssValidation("live", map[string]bool{"context_checked": true}))
	if err == nil {
		t.Fatal("live xss without execution_observed must be rejected")
	}
	for _, want := range []string{"execution_observed", "mode=static", "不要尝试安装", "context_checked", "候选"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q missing %q", err, want)
		}
	}
}

func TestLiveXSSWithExecutionPasses(t *testing.T) {
	if err := ValidateFindingValidation(xssValidation("live", map[string]bool{"execution_observed": true, "context_checked": true})); err != nil {
		t.Fatal(err)
	}
}

func TestStaticXSSWithoutExecutionPasses(t *testing.T) {
	if err := ValidateFindingValidation(xssValidation("static", map[string]bool{"context_checked": true})); err != nil {
		t.Fatal(err)
	}
}

func TestOtherCategoryKeepsGenericCheckError(t *testing.T) {
	v := xssValidation("live", nil)
	v.Category = "sqli"
	err := ValidateFindingValidation(v)
	if err == nil || strings.Contains(err.Error(), "mode=static") || !strings.Contains(err.Error(), "尚未核实类型检查项") {
		t.Fatalf("unexpected error: %v", err)
	}
}
