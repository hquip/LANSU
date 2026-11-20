package cliapp

import (
	"context"
	"errors"
	"strings"
	"testing"

	policy "xbai/permission"
)

func TestInteractiveChatApproverAcceptsAndConsumesApprovalLine(t *testing.T) {
	reader, output, _ := newTestInteractiveChatReader(t, "yes\r", 80)
	approver := newInteractiveChatApprover(policy.ModeAsk, reader, nil, nil, output)
	decision, err := approver.Approve(context.Background(), policy.ApprovalRequest{
		Tool: "workspace_write_file", Args: `{"path":"a.txt"}`, Effects: policy.Effects{policy.EffectWrite}, Risk: policy.RiskMedium,
	})
	if err != nil || !decision.Allowed {
		t.Fatalf("approval decision=%#v err=%v", decision, err)
	}
	if !strings.Contains(output.String(), "approved interactively") && !strings.Contains(output.String(), "Allow tool") {
		t.Fatalf("approval prompt/output missing: %q", output.String())
	}
}

func TestInteractiveChatApproverCtrlCCancelsOperation(t *testing.T) {
	reader, output, _ := newTestInteractiveChatReader(t, "x\x03", 80)
	canceled := false
	approver := newInteractiveChatApprover(policy.ModeAsk, reader, func() { canceled = true }, nil, output)
	decision, err := approver.Approve(context.Background(), policy.ApprovalRequest{
		Tool: "workspace_write_file", Args: `{}`, Effects: policy.Effects{policy.EffectWrite}, Risk: policy.RiskMedium,
	})
	if !errors.Is(err, context.Canceled) || !canceled || decision.Allowed {
		t.Fatalf("Ctrl+C result decision=%#v err=%v canceled=%v", decision, err, canceled)
	}
	if !strings.Contains(output.String(), "^C") {
		t.Fatalf("Ctrl+C marker missing: %q", output.String())
	}
}

func TestInteractiveChatApproverUsesFallbackForReadOnlyEffects(t *testing.T) {
	reader, output, _ := newTestInteractiveChatReader(t, "", 80)
	approver := newInteractiveChatApprover(policy.ModeAsk, reader, nil, nil, output)
	decision, err := approver.Approve(context.Background(), policy.ApprovalRequest{Tool: "reader", Effects: policy.Effects{policy.EffectRead}})
	if err != nil || !decision.Allowed {
		t.Fatalf("read-only approval decision=%#v err=%v", decision, err)
	}
}
