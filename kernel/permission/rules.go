package permission

import (
	"context"
	"encoding/json"
	"fmt"
	"path"
	"strings"
)

const (
	ModeTrusted Mode = "trusted"
	ModeEdit    Mode = "edits"
)

type CheckAction uint8

const (
	CheckUnspecified CheckAction = iota
	CheckPermit
	CheckReject
	CheckConfirm
)

type CheckResult struct {
	Action    CheckAction
	Reason    string
	Arguments json.RawMessage
}
type PolicyContext struct {
	Mode                Mode
	WorkingDir          string
	Allowed, Disallowed []string
}
type Confirm func(context.Context, string, json.RawMessage, PolicyContext) CheckResult

func Permit() CheckResult              { return CheckResult{Action: CheckPermit} }
func Reject(reason string) CheckResult { return CheckResult{Action: CheckReject, Reason: reason} }
func ConfirmAction(reason string) CheckResult {
	return CheckResult{Action: CheckConfirm, Reason: reason}
}

// Rules composes an explicit host trust mode with absolute denials and concrete
// tool checks. The Runner still performs its scope/effect checks independently.
type Rules struct {
	Context func() PolicyContext
	Inspect func(context.Context, ApprovalRequest) CheckResult
	Ask     Confirm
}

func (r Rules) Approve(ctx context.Context, request ApprovalRequest) (Decision, error) {
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	pc := PolicyContext{Mode: ModeAuto}
	if r.Context != nil {
		pc = r.Context()
	}
	deny := func(reason string) (Decision, error) { return Decision{Reason: reason}, nil }
	if matchesRules(pc.Disallowed, request.Tool) {
		return deny("tool is disabled by host policy")
	}
	check := CheckResult{}
	if r.Inspect != nil {
		check = r.Inspect(ctx, request)
	}
	if check.Action == CheckReject {
		return deny(check.Reason)
	}
	readOnly := IsReadOnly(request.Effects)
	if pc.Mode == ModeReadonly && !readOnly {
		return deny("read-only mode forbids this operation")
	}
	allow := pc.Mode == ModeTrusted || pc.Mode == ModeReadonly || readOnly || check.Action == CheckPermit || matchesRules(pc.Allowed, request.Tool)
	if pc.Mode == ModeEdit && (request.Tool == "Write" || request.Tool == "Edit" || request.Tool == "MultiEdit") {
		allow = true
	}
	if allow {
		decision := Decision{Allowed: true, Reason: check.Reason}
		if len(check.Arguments) > 0 {
			value := string(check.Arguments)
			decision.Arguments = &value
		}
		return decision, nil
	}
	if pc.Mode != ModeAsk && pc.Mode != "" {
		return deny("host policy requires an explicit approval")
	}
	if r.Ask == nil {
		return deny("approval handler unavailable")
	}
	reply := r.Ask(ctx, request.Tool, json.RawMessage(request.Args), pc)
	decision := Decision{Allowed: reply.Action == CheckPermit, Reason: reply.Reason}
	if len(reply.Arguments) > 0 {
		value := string(reply.Arguments)
		decision.Arguments = &value
	}
	return decision, nil
}
// MatchesRules reports whether tool name matches any exact or glob rule in patterns.
func MatchesRules(patterns []string, name string) bool {
	return matchesRules(patterns, name)
}

func matchesRules(patterns []string, name string) bool {
	for _, raw := range patterns {
		rule := strings.TrimSpace(raw)
		if at := strings.IndexByte(rule, '('); at >= 0 {
			rule = rule[:at]
		}
		if rule == name || rule == "*" {
			return true
		}
		if match, err := path.Match(rule, name); err == nil && match {
			return true
		}
	}
	return false
}
func CheckError(result CheckResult) error {
	if result.Action == CheckReject {
		return fmt.Errorf("%s", result.Reason)
	}
	return nil
}
