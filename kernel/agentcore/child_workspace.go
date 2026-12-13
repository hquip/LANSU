package agentcore

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"xbai/harness"
	"xbai/llm"
	"xbai/operation"
	"xbai/permission"
	"xbai/sandbox"
	"xbai/tool"
	"xbai/workspaces"
)

func childWorkspaceFactory(req Request, dataRoot string, planning *permission.Planning) func(context.Context, string, string, *tool.Registry) (*tool.Registry, string, func(context.Context, bool) (string, error), error) {
	return func(ctx context.Context, id, parent string, allowed *tool.Registry) (*tool.Registry, string, func(context.Context, bool) (string, error), error) {
		if parent == "" || dataRoot == "" {
			return nil, "", nil, fmt.Errorf("isolated children require workspace and private data directory")
		}
		store := &workspaces.Store{Root: filepath.Join(dataRoot, "workspaces")}
		lease, e := store.Acquire(id)
		if e != nil {
			return nil, "", nil, e
		}
		var once sync.Once
		release := func() { once.Do(lease) }
		handedOff := false
		defer func() {
			if !handedOff {
				release()
			}
		}()
		var branch workspaces.Branch
		e = harness.SnapshotRead(ctx, func() error {
			var err error
			branch, err = store.Load(id)
			if os.IsNotExist(err) {
				branch, err = store.Create(ctx, parent, id)
			} else if err == nil && (branch.Source != parent || branch.State != "ready") {
				err = fmt.Errorf("resumed child workspace is incompatible or already merged")
			}
			return err
		})
		if e != nil {
			return nil, "", nil, e
		}

		profile := req.ToolProfile
		if profile == "" {
			profile = CLIProfileMinimal
		}
		candidates := tool.NewRegistry()
		if e = RegisterCLIWorkspaceTools(candidates, branch.Root, profile, id); e != nil {
			return nil, "", nil, e
		}
		selected := tool.NewRegistry()
		for _, name := range allowed.Names() {
			old, _ := allowed.Get(name)
			pkg := reflect.TypeOf(old)
			for pkg.Kind() == reflect.Pointer {
				pkg = pkg.Elem()
			}
			native := pkg.PkgPath() == "xbai/agentcore" || sandbox.IsNativeWorkspaceTool(old)
			if replacement, ok := candidates.Get(name); native && ok {
				if strings.HasPrefix(name, "git_") {
					continue
				}
				if readonly, ok := old.(interface{ SandboxReadOnly() bool }); ok && readonly.SandboxReadOnly() {
					review := tool.NewRegistry()
					_ = RegisterCLIWorkspaceTools(review, branch.Root, CLIProfileReview, id)
					if replacement, ok = review.Get(name); !ok {
						continue
					}
				}
				if !sandbox.Enabled(req.Sandbox) && !workspaceIO(tool.ToolEffects(replacement, "{}")) {
					continue
				}
				selected.Register(replacement)
				continue
			}
			switch pkg.PkgPath() {
			case "xbai/subagent", "xbai/skill", "xbai/memory", "xbai/plan", "xbai/report", "xbai/contextview":
				selected.Register(old)
			case "xbai/tool":
				switch old.(type) {
				case *tool.OutputReadTool, *tool.AskUserTool, *tool.PlanModeTool, *tool.HTTPGetTool, *tool.HTTPRequestTool, *tool.HTTPAnalyzeTool, *tool.WebTool, *tool.TodoReadTool, *tool.TodoWriteTool:
					selected.Register(old)
				}
			}
		}
		var isolated *sandbox.Runner
		if sandbox.Enabled(req.Sandbox) {
			var err error
			isolated, err = sandbox.New(ctx, req.Sandbox, branch.Root)
			if err != nil {
				return nil, "", nil, err
			}
			isolated.WrapRegistry(selected)
		}
		finish := func(ctx context.Context, success bool) (string, error) {
			if isolated != nil {
				isolated.Close()
			}
			release()
			if !success {
				return "[workspace retained for inspection: " + id + "]", nil
			}
			diff, e := store.Diff(ctx, id)
			if e != nil {
				return "", e
			}
			if len(diff.Changes) == 0 {
				return "[workspace unchanged: " + id + "]", nil
			}
			if e = planning.Check(permission.Effects{permission.EffectWrite}, false); e != nil {
				return "[workspace merge pending: " + id + "]", e
			}
			var paths []string
			for _, c := range diff.Changes {
				paths = append(paths, c.Path)
			}
			args, _ := json.Marshal(map[string]any{"workspace": id, "paths": paths, "source": parent, "branch": branch.Root})
			mergeCallID := "merge-" + id
			_, e = harness.ControllerWrite(ctx, req.Hooks, planning, req.Approver, req.BeforeTool, llm.ToolCall{ID: mergeCallID, Name: "subagent_workspace_merge", Arguments: string(args)}, func() (string, error) {
				if req.OperationJournal != nil {
					if req.OperationJournal.Pending() {
						return "", operation.ErrUncertain
					}
					cached, err, done := req.OperationJournal.Begin(id, mergeCallID, "subagent_workspace_merge", string(args), operation.ScopeDigest(req.Scope))
					if err != nil || done {
						return cached, err
					}
				}
				merged, err := store.MergeExpected(ctx, id, diff.Changes)
				out := "merged"
				if err != nil {
					out = fmt.Sprintf("conflicts: %v", merged.Conflicts)
				}
				if req.OperationJournal != nil {
					if saveErr := req.OperationJournal.Finish(id, mergeCallID, out, err); saveErr != nil {
						return "", saveErr
					}
				}
				return out, err
			})
			if e != nil {
				return "[workspace retained: " + id + "]", e
			}

			return "[workspace merged: " + id + "]", nil
		}
		handedOff = true
		return selected, branch.Root, finish, nil
	}
}

func workspaceIO(effects permission.Effects) bool {
	for _, effect := range effects {
		if effect != permission.EffectRead && effect != permission.EffectWrite {
			return false
		}
	}
	return len(effects) > 0
}
