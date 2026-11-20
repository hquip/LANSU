package embedded

import (
	"context"
	policy "xbai/permission"
)

type ApprovalRequest struct {
	Tool    string   `json:"tool"`
	Args    string   `json:"args"`
	Effects []string `json:"effects"`
	Risk    string   `json:"risk"`
}
type ApprovalDecision struct {
	Allowed   bool    `json:"allowed"`
	Reason    string  `json:"reason"`
	Arguments *string `json:"arguments,omitempty"`
}
type ApprovalHandler func(context.Context, ApprovalRequest) (ApprovalDecision, error)

func adaptApproval(handler ApprovalHandler) policy.Approver {
	if handler == nil {
		return nil
	}
	return policy.ApproverFunc(func(ctx context.Context, request policy.ApprovalRequest) (policy.Decision, error) {
		request = request.Normalize()
		effects := make([]string, len(request.Effects))
		for i, effect := range request.Effects {
			effects[i] = string(effect)
		}
		decision, err := handler(ctx, ApprovalRequest{Tool: request.Tool, Args: request.Args, Effects: effects, Risk: string(request.Risk)})
		return policy.Decision{Allowed: decision.Allowed, Reason: decision.Reason, Arguments: decision.Arguments}, err
	})
}
