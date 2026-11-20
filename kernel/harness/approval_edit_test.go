package harness

import (
	"context"
	"strings"
	"testing"
	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

type approvedArgumentsFixture struct{ args string }

func (tool *approvedArgumentsFixture) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "save_local_fixture", Parameters: map[string]any{"type": "object"}}
}
func (tool *approvedArgumentsFixture) Active() bool { return false }
func (tool *approvedArgumentsFixture) Effects() policy.Effects {
	return policy.Effects{policy.EffectWrite}
}
func (tool *approvedArgumentsFixture) Call(_ context.Context, args string, _ models.Scope) (string, error) {
	tool.args = args
	return "saved edited fixture", nil
}

func TestRunnerUsesActuallyApprovedArguments(t *testing.T) {
	for _, edited := range []string{`{"note":"edited by user"}`, `[]`, `null`, `{} {}`} {
		tool := &approvedArgumentsFixture{}
		registry := NewRegistry()
		registry.Register(tool)
		runner := &Runner{Tools: registry, Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
			return policy.Decision{Allowed: true, Arguments: &edited}, nil
		})}
		result := runner.runTool(context.Background(), llm.ToolCall{Name: "save_local_fixture", Arguments: `{"note":"original"}`}, models.Scope{}, 1)
		if edited == `{"note":"edited by user"}` {
			if tool.args != edited || result != "saved edited fixture" {
				t.Fatalf("approved args not executed: %s / %s", tool.args, result)
			}
		} else if tool.args != "" {
			t.Fatalf("invalid edited args were executed: %s", edited)
		}
	}
}

func TestRunnerAllowsLargeApprovedObjectArguments(t *testing.T) {
	tool := &approvedArgumentsFixture{}
	registry := NewRegistry()
	registry.Register(tool)
	edited := `{"note":"` + strings.Repeat("x", 128<<10) + `"}`
	runner := &Runner{Tools: registry, Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
		return policy.Decision{Allowed: true, Arguments: &edited}, nil
	})}
	result := runner.runTool(context.Background(), llm.ToolCall{Name: "save_local_fixture", Arguments: `{}`}, models.Scope{}, 1)
	if tool.args != edited || result != "saved edited fixture" {
		t.Fatalf("large approved object was rejected or changed: bytes=%d result=%s", len(tool.args), result)
	}
}
