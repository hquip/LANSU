package cliapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/spf13/cobra"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"xbai/acceptance"
	xbai "xbai/agentcore"
	"xbai/operation"
	policy "xbai/permission"
	"xbai/scope"
	"xbai/taskqueue"
)

func (a *App) tasksCommand(f *flags) *cobra.Command {
	root := &cobra.Command{Use: "tasks", Short: "schedule, validate and recover persistent agent tasks"}
	store := func() (*taskqueue.Store, error) {
		st, e := a.loadState(f, false)
		if e != nil {
			return nil, e
		}
		return &taskqueue.Store{Root: filepath.Join(st.dataDir, "queue")}, nil
	}
	var files, deps []string
	var specPath string
	var priority, attempts int
	add := &cobra.Command{Use: "add GOAL", Args: cobra.MinimumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		s, e := store()
		if e != nil {
			return e
		}
		st, e := a.loadState(f, false)
		if e != nil {
			return e
		}
		spec, e := loadTaskAcceptance(specPath, files)
		if e != nil {
			return e
		}
		t, e := s.AddWithOptions(strings.Join(args, " "), st.root, absoluteConfig(st.root, f.config), taskScope(f), st.cfg.Runtime.ToolProfile, st.cfg.Runtime.Approval, f.authorizationRef, absoluteConfig(st.root, f.claudeConfig), taskqueue.Options{DependsOn: deps, Priority: priority, MaxAttempts: attempts, Acceptance: spec})
		if e != nil {
			return e
		}
		return a.encodeJSON(t)
	}}
	add.Flags().StringSliceVar(&files, "expect-file", nil, "required nonempty workspace artifact")
	add.Flags().StringVar(&specPath, "acceptance", "", "JSON acceptance contract")
	add.Flags().StringSliceVar(&deps, "depends-on", nil, "verified predecessor IDs")
	add.Flags().IntVar(&priority, "priority", 0, "ready-task priority -1000..1000")
	add.Flags().IntVar(&attempts, "max-attempts", 1, "1..3 attempts; only safe failures retry")
	root.AddCommand(add)
	root.AddCommand(&cobra.Command{Use: "list", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		s, e := store()
		if e != nil {
			return e
		}
		rows, e := s.List()
		if e != nil {
			return e
		}
		return a.encodeJSON(rows)
	}})
	root.AddCommand(&cobra.Command{Use: "show ID", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		s, e := store()
		if e != nil {
			return e
		}
		t, e := s.Get(args[0])
		if e != nil {
			return e
		}
		ops, e := s.Operations(t.ID).List()
		if e != nil {
			return e
		}
		return a.encodeJSON(map[string]any{"task": t, "operations": ops})
	}})
	for _, action := range []string{"pause", "resume", "recover"} {
		root.AddCommand(&cobra.Command{Use: action + " ID", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			s, e := store()
			if e != nil {
				return e
			}
			t, e := s.Control(args[0], action)
			if e != nil {
				return e
			}
			return a.encodeJSON(t)
		}})
	}
	run := func(ctx context.Context, s *taskqueue.Store, id string) (taskqueue.Task, error) {
		t, e := s.Run(ctx, id, func(ctx context.Context, t taskqueue.Task, ops *operation.Store) error {
			local := taskFlags(f, t)
			local.operationJournal = ops
			st, e := a.loadState(&local, false)
			if e != nil {
				return e
			}
			resume := ""
			if _, e = xbai.LoadSession(st.sessionDir, t.SessionID); e == nil {
				resume = t.SessionID
			}
			a.lastFinal = ""
			a.lastVerification = acceptance.Result{}
			local.taskAcceptance = &t.Acceptance
			runErr := a.run(ctx, &local, t.Goal, resume)
			taskqueue.ReportOutput(ctx, a.lastFinal)
			if a.lastVerification.Declared {
				taskqueue.ReportVerification(ctx, a.lastVerification)
			}
			runner, e := a.taskCheckRunner(&local, t, ops)
			if e != nil {
				return e
			}
			taskqueue.ReportCheckRunner(ctx, runner)
			return runErr
		})
		if errors.Is(e, taskqueue.ErrBusy) {
			return t, e
		}
		if e2 := a.encodeJSON(map[string]any{"task": t, "error": errorString(e)}); e2 != nil {
			return t, e2
		}
		return t, e
	}
	root.AddCommand(&cobra.Command{Use: "run ID", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		s, e := store()
		if e != nil {
			return e
		}
		_, e = run(cmd.Context(), s, args[0])
		return e
	}})
	var limit int
	var failurePolicy string
	worker := &cobra.Command{Use: "work", Short: "dispatch ready tasks in dependency/priority order", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if limit < 1 || limit > 1000 || failurePolicy != "continue" && failurePolicy != "fail_fast" {
			return fmt.Errorf("invalid worker limit or failure policy")
		}
		s, e := store()
		if e != nil {
			return e
		}
		var failures []error
		for processed := 0; processed < limit; {
			if e := cmd.Context().Err(); e != nil {
				return e
			}
			id, wait, e := s.NextReady()
			if errors.Is(e, taskqueue.ErrBusy) {
				if e = waitTask(cmd.Context(), 25*time.Millisecond); e != nil {
					return e
				}
				continue
			}
			if e != nil {
				return e
			}
			if id == "" {
				if wait > 0 {
					if e = waitTask(cmd.Context(), min(wait, time.Second)); e != nil {
						return e
					}
					continue
				}
				break
			}
			row, e := run(cmd.Context(), s, id)
			if errors.Is(e, taskqueue.ErrBusy) {
				continue
			}
			processed++
			if row.State == "retry_wait" {
				continue
			}
			if e != nil {
				failures = append(failures, e)
			}
			if failurePolicy == "fail_fast" && row.State != "completed" {
				if e != nil {
					return e
				}
				return fmt.Errorf("task did not pass acceptance")
			}
		}
		return errors.Join(failures...)
	}}
	worker.Flags().IntVar(&limit, "limit", 1, "maximum admitted attempts")
	worker.Flags().StringVar(&failurePolicy, "failure-policy", "continue", "continue independent tasks or fail_fast")
	root.AddCommand(worker)
	root.AddCommand(&cobra.Command{Use: "submit FILE", Short: "publish a validated dependency workflow JSON", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		s, e := store()
		if e != nil {
			return e
		}
		st, e := a.loadState(f, false)
		if e != nil {
			return e
		}
		var in struct {
			Tasks []taskqueue.WorkflowNode `json:"tasks"`
		}
		if e = readContract(args[0], &in); e != nil {
			return e
		}
		rows, e := s.Submit(in.Tasks, st.root, absoluteConfig(st.root, f.config), taskScope(f), st.cfg.Runtime.ToolProfile, st.cfg.Runtime.Approval, f.authorizationRef, absoluteConfig(st.root, f.claudeConfig))
		if e != nil {
			return e
		}
		return a.encodeJSON(rows)
	}})
	var verifySpec string
	verify := &cobra.Command{Use: "verify ID", Short: "independently validate a finished task and release dependents", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		s, e := store()
		if e != nil {
			return e
		}
		t, e := s.Get(args[0])
		if e != nil {
			return e
		}
		spec, e := loadTaskAcceptance(verifySpec, nil)
		if e != nil {
			return e
		}
		local := taskFlags(f, t)
		runner, e := a.taskCheckRunner(&local, t, s.Operations(t.ID))
		if e != nil {
			return e
		}
		row, e := s.VerifyExisting(cmd.Context(), t.ID, spec, runner)
		if e != nil {
			return e
		}
		return a.encodeJSON(row)
	}}
	verify.Flags().StringVar(&verifySpec, "acceptance", "", "JSON acceptance contract")
	root.AddCommand(verify)
	var session, call, status, result string
	reconcile := &cobra.Command{Use: "reconcile ID", Short: "resolve an uncertain side effect before resume", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		s, e := store()
		if e != nil {
			return e
		}
		release, e := s.AcquireStopped(args[0])
		if e != nil {
			return e
		}
		defer release()
		if e = s.Operations(args[0]).Reconcile(session, call, status, result); e != nil {
			return e
		}
		return a.encodeJSON(map[string]any{"task": args[0], "reconciled": true})
	}}
	reconcile.Flags().StringVar(&session, "session", "", "operation session")
	reconcile.Flags().StringVar(&call, "call", "", "operation call ID")
	reconcile.Flags().StringVar(&status, "status", "", "completed or not-executed")
	reconcile.Flags().StringVar(&result, "result", "", "independently observed result")
	root.AddCommand(reconcile)
	return root
}
func taskFlags(base *flags, t taskqueue.Task) flags {
	v := *base
	v.cwd = t.Workspace
	v.config = t.ConfigPath
	v.claudeConfig = t.ClaudeConfig
	v.sessionID = t.SessionID
	v.profile = t.Profile
	v.approval = t.Approval
	v.active = t.Scope.ActiveAllowed
	v.domains = append([]string(nil), t.Scope.AllowedDomains...)
	v.urls = append([]string(nil), t.Scope.AllowedURLs...)
	v.excludedTargets = append([]string(nil), t.Scope.ExcludedTargets...)
	v.authorizationRef = t.AuthorizationRef
	return v
}
func taskScope(f *flags) scope.Scope {
	return scope.Scope{ActiveAllowed: f.active, AllowedDomains: append([]string(nil), f.domains...), AllowedURLs: append([]string(nil), f.urls...), ExcludedTargets: append([]string(nil), f.excludedTargets...)}
}
func absoluteConfig(root, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(root, path)
}
func waitTask(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}
func readContract(path string, v any) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 2<<20 {
		return fmt.Errorf("contract must be a regular file at most 2 MiB")
	}
	dec := json.NewDecoder(io.LimitReader(f, (2<<20)+1))
	dec.DisallowUnknownFields()
	if e = dec.Decode(v); e != nil {
		return e
	}
	var extra any
	if e = dec.Decode(&extra); e != io.EOF {
		return fmt.Errorf("extra contract data")
	}
	return nil
}
func loadTaskAcceptance(path string, files []string) (acceptance.Spec, error) {
	var spec acceptance.Spec
	if path != "" {
		if e := readContract(path, &spec); e != nil {
			return spec, e
		}
	}
	for _, p := range files {
		spec.Files = append(spec.Files, acceptance.Artifact{Path: p, NonEmpty: true})
	}
	return spec, spec.Validate()
}
func (a *App) taskCheckRunner(f *flags, t taskqueue.Task, ops *operation.Store) (acceptance.CheckRunner, error) {
	st, e := a.loadState(f, false)
	if e != nil {
		return nil, e
	}
	mode, e := policy.ParseMode(st.cfg.Runtime.Approval)
	if e != nil {
		return nil, e
	}
	var approver policy.Approver = policy.NewTerminalApprover(mode, a.In, a.Err)
	if a.HostApprover != nil && mode != policy.ModeReadonly {
		approver = a.HostApprover
	}
	var planning *policy.Planning
	if st.cfg.Runtime.PlanningEnabled || st.cfg.Runtime.StartInPlan {
		planning, e = policy.PersistentPlanning(filepath.Join(st.dataDir, "planning", t.SessionID), st.cfg.Runtime.StartInPlan, nil)
		if e != nil {
			return nil, e
		}
	}
	return xbai.AcceptanceCheckRunner(xbai.Request{WorkspaceRoot: t.Workspace, SessionID: t.SessionID, Sandbox: st.cfg.Runtime.Sandbox, AcceptanceChecks: st.cfg.Runtime.AcceptanceChecks, Approver: approver, BeforeTool: a.HostRuntime.BeforeTool, Hooks: a.HostRuntime.Hooks, OperationJournal: ops, Scope: t.Scope}, planning), nil
}
