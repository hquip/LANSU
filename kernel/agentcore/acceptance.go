package agentcore

import (
	"context"
	"encoding/json"
	"fmt"
	"xbai/acceptance"
	"xbai/dispatch"
	"xbai/harness"
	"xbai/llm"
	"xbai/operation"
	"xbai/permission"
	"xbai/sandbox"
	"xbai/tool"
	"xbai/transcript"
)

func acceptanceRunner(req Request) acceptance.CheckRunner {
	if len(req.AcceptanceChecks) == 0 {
		return nil
	}
	return func(ctx context.Context, root, name string) (acceptance.Evidence, error) {
		check, ok := req.AcceptanceChecks[name]
		if !ok {
			return acceptance.Evidence{}, fmt.Errorf("unregistered acceptance check %q", name)
		}
		if !sandbox.Enabled(req.Sandbox) {
			return acceptance.Evidence{}, fmt.Errorf("CLI acceptance test execution requires a configured sandbox")
		}
		if len(check.Argv) == 0 {
			return acceptance.Evidence{}, fmt.Errorf("empty acceptance command")
		}
		reg := tool.NewRegistry()
		if e := RegisterCLIWorkspaceTools(reg, root, CLIProfileMinimal); e != nil {
			return acceptance.Evidence{}, e
		}
		isolated, e := sandbox.New(ctx, req.Sandbox, root)
		if e != nil {
			return acceptance.Evidence{}, e
		}
		defer isolated.Close()
		isolated.WrapRegistry(reg)
		command, ok := reg.Get("workspace_run_command")
		if !ok {
			return acceptance.Evidence{}, fmt.Errorf("acceptance command unavailable")
		}
		timeout := check.TimeoutSeconds
		if timeout <= 0 {
			timeout = 60
		}
		args, _ := json.Marshal(map[string]any{"argv": check.Argv, "timeout_seconds": timeout})
		policyArgs, _ := json.Marshal(map[string]any{"check": name, "workspace": root})
		session := harness.SessionID(ctx)
		if session == "" {
			session = req.SessionID
		}
		id := "accept-" + name + "-" + transcript.NewID()
		if actor := dispatch.Current(ctx); actor != nil {
			session = actor.ID
		}
		var replay bool
		out, e := harness.ControllerOperation(ctx, req.Hooks, req.planningState, req.Approver, req.BeforeTool, llm.ToolCall{ID: id, Name: "acceptance_check", Arguments: string(policyArgs)}, permission.Effects{permission.EffectExec, permission.EffectWrite}, func() (string, error) {
			if req.OperationJournal != nil && req.OperationJournal.Pending() {
				return "", operation.ErrUncertain
			}
			if req.OperationJournal != nil {
				cached, err, done := req.OperationJournal.Begin(session, id, "acceptance_check", string(args), operation.ScopeDigest(req.Scope))
				if err != nil || done {
					replay = done
					return cached, err
				}
			}
			dispatch.SideEffect(ctx)
			text, err := tool.Invoke(ctx, command, string(args), req.Scope)
			if req.OperationJournal != nil {
				if saveErr := req.OperationJournal.Finish(session, id, text, err); saveErr != nil {
					return "", saveErr
				}
			}
			return text, err
		})
		_ = replay
		if e != nil {
			return acceptance.Evidence{}, e
		}
		var result struct {
			ExitCode int  `json:"exit_code"`
			TimedOut bool `json:"timed_out"`
		}
		if e = json.Unmarshal([]byte(out), &result); e != nil {
			return acceptance.Evidence{}, e
		}
		return acceptance.Evidence{Name: name, Passed: result.ExitCode == 0 && !result.TimedOut, Detail: llm.ClampText(permission.RedactText(out), 2000)}, nil
	}
}

// CheckAcceptance is also used by durable top-level jobs after the model run.
func CheckAcceptance(ctx context.Context, req Request, spec acceptance.Spec, output string) (acceptance.Result, error) {
	return acceptance.Check(ctx, req.WorkspaceRoot, output, spec, acceptanceRunner(req))
}

func AcceptanceCheckRunner(req Request, planning ...*permission.Planning) acceptance.CheckRunner {
	if len(planning) > 0 {
		req.planningState = planning[0]
	}
	return acceptanceRunner(req)
}
