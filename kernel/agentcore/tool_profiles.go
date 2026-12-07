package agentcore

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	agentloop "xbai/harness"
	pentestplan "xbai/plan"
	securityreport "xbai/report"
)

const (
	CLIProfileMinimal = "minimal"
	CLIProfileReview  = "review"
	CLIProfileCode    = "code"
	CLIProfilePentest = "pentest"
	CLIProfileFull    = "full"
)

// CLIRegistrationOptions controls the tool surface exposed by a command-line
// client. An empty Profile intentionally selects minimal instead of full.
type CLIRegistrationOptions struct {
	Profile            string
	WorkspaceRoot      string
	DataDir            string
	SessionDir         string
	ThreadID           string
	SecurityAssessment securityreport.AssessmentType
}

// RegisterCLITools registers a bounded CLI-oriented tool set. Persistent
// runtime and session-management tools are only included in the full profile
// and only when their storage directories are explicitly supplied.
func RegisterCLITools(reg *agentloop.Registry, opts CLIRegistrationOptions) error {
	profile, err := normalizeCLIProfile(opts.Profile)
	if err != nil {
		return err
	}
	if err := RegisterCLIWorkspaceTools(reg, opts.WorkspaceRoot, profile, opts.ThreadID); err != nil {
		return err
	}
	// The in-run task list is safe (local, read-equivalent) and useful across
	// every profile, so it is always available.
	registerTodoTools(reg)
	if profile == CLIProfileFull {
		if strings.TrimSpace(opts.SessionDir) != "" {
			RegisterSessionTools(reg, opts.SessionDir)
		}
		if strings.TrimSpace(opts.DataDir) != "" {
			RegisterRuntimeTools(reg, opts.DataDir, opts.ThreadID)
		}
		return nil
	}
	if strings.TrimSpace(opts.DataDir) != "" {
		if profile == CLIProfileCode {
			registerCodeStateTools(reg, opts.DataDir, opts.ThreadID)
		} else if profile == CLIProfilePentest {
			registerPentestStateTools(reg, opts.DataDir, opts.ThreadID, opts.SecurityAssessment)
		} else if profile == CLIProfileReview {
			registerReviewStateTools(reg, opts.DataDir, opts.ThreadID)
		}
	}
	if strings.TrimSpace(opts.SessionDir) != "" && profile == CLIProfileCode {
		RegisterSessionTools(reg, opts.SessionDir)
	}
	return nil
}

// RegisterCLIWorkspaceTools registers one of four workspace tool surfaces:
//
//   - minimal: inspect, read/search, edit/patch, command, verification, and
//     basic Git status/diff tools.
//   - review: read-only inspection, diagnostics, code intelligence, and Git review.
//   - code: minimal plus code intelligence, LSP, patch backup, and read-only
//     Git review/history tools.
//   - full: the complete legacy workspace surface, including mutating Git,
//     background shell, and file-watcher tools.
//
// An empty profile defaults to minimal so callers cannot expose the full tool
// surface accidentally.
func RegisterCLIWorkspaceTools(reg *agentloop.Registry, workspaceRoot, profile string, owners ...string) error {
	if reg == nil {
		return errors.New("nil registry")
	}
	profile, err := normalizeCLIProfile(profile)
	if err != nil {
		return err
	}
	root, err := cleanRoot(workspaceRoot)
	if err != nil {
		return err
	}
	reg.Register(&SecurityScanTool{workspaceTool{Root: root, ReviewMode: profile == CLIProfileReview || profile == CLIProfilePentest}})
	owner := ""
	if len(owners) > 0 {
		owner = strings.TrimSpace(owners[0])
	}

	if profile == CLIProfileFull {
		return RegisterWorkspaceTools(reg, root, owner)
	}

	if profile == CLIProfileReview {
		registerReviewCLITools(reg, root)
		return nil
	}
	if profile == CLIProfilePentest {
		// Security targets are untrusted input. Reuse the protected, read-only
		// review workspace surface, then add only scoped network tools.
		registerReviewCLITools(reg, root)
		registerPentestCLITools(reg)
		return nil
	}
	registerMinimalCLITools(reg, root)
	if profile == CLIProfileCode {
		registerCodeCLITools(reg, root, owner)
	}
	return nil
}

// CLIProfiles returns the accepted profile names in increasing capability
// order. A CLI can use this directly for flag validation and help text.
func CLIProfiles() []string {
	return []string{CLIProfileMinimal, CLIProfileReview, CLIProfileCode, CLIProfilePentest, CLIProfileFull}
}

func normalizeCLIProfile(profile string) (string, error) {
	profile = strings.ToLower(strings.TrimSpace(profile))
	if profile == "" {
		return CLIProfileMinimal, nil
	}
	switch profile {
	case CLIProfileMinimal, CLIProfileReview, CLIProfileCode, CLIProfilePentest, CLIProfileFull:
		return profile, nil
	default:
		return "", fmt.Errorf("unknown CLI tool profile %q (want minimal, review, code, pentest, or full)", profile)
	}
}

// registerTodoTools adds the shared in-run task-list tools. Both tools share a
// single store so todo_read reflects prior todo_write calls.
func registerTodoTools(reg *agentloop.Registry) {
	store := agentloop.NewTodoStore()
	reg.Register(agentloop.NewTodoWriteTool(store))
	reg.Register(agentloop.NewTodoReadTool(store))
}

func registerReviewCLITools(reg *agentloop.Registry, root string) {
	base := workspaceTool{Root: root, ReviewMode: true}
	// Review is intentionally read-only apart from the dedicated verification
	// tool; the caller supplies an allowlisted verifier approver for that tool.
	reg.Register(&ListFilesTool{base})
	reg.Register(&ProjectInspectTool{base})
	reg.Register(&ReadFileTool{base})
	reg.Register(&SearchTextTool{base})
	reg.Register(&PatchDiagnoseTool{base})
	reg.Register(&DiagnosticsTool{base})
	reg.Register(&VerifyTool{workspaceTool: base})
	reg.Register(&CodeIndexTool{base})
	registerCodeIntelTools(reg, root, true)
	// RegisterCodeIntelTools is shared with the coding profile; remove the two
	// operations that can spawn a process or modify source before exposing the
	// review profile to a model.
	reg.Unregister("workspace_go_rename_symbol")
	reg.Unregister("workspace_go_packages")
	reg.Register(&GitStatusTool{base})
	reg.Register(&GitStatusJSONTool{base})
	reg.Register(&GitDiffTool{base})
	reg.Register(&GitReviewTool{base})
	reg.Register(&GitPRSummaryTool{base})
	reg.Register(&GitBranchCompareTool{base})
	reg.Register(&GitLogTool{base})
	reg.Register(&GitShowTool{base})
	reg.Register(&GitBlameTool{base})
	reg.Register(&GitConflictsTool{base})
}

func registerCodeStateTools(reg *agentloop.Registry, root, threadID string) {
	base := runtimeTool{Root: root, CurrentThreadID: threadID, StrictThread: true}
	reg.Register(&PlanReadTool{base})
	reg.Register(&PlanUpdateTool{base})
	reg.Register(&ContextReadTool{base})
	reg.Register(&ContextUpdateTool{base})
	reg.Register(&ContextCompactTool{base})
	reg.Register(&ContextFragmentListTool{base})
	reg.Register(&ContextFragmentUpsertTool{base})
	reg.Register(&ContextFragmentRemoveTool{base})
	reg.Register(&DebugReadTool{base})
	reg.Register(&RolloutReadTool{base})
	reg.Register(&GraphReadTool{base})
	reg.Register(&GraphSearchTool{base})
	reg.Register(&CapabilityStatusTool{base})
}

func registerPentestStateTools(reg *agentloop.Registry, root, threadID string, assessment securityreport.AssessmentType) {
	registerCodeStateTools(reg, root, threadID)
	for _, name := range []string{
		"xbai_plan_update", "xbai_context_update", "xbai_context_compact",
		"xbai_context_fragment_upsert", "xbai_context_fragment_remove",
		"xbai_plan_read", "xbai_context_read", "xbai_context_fragment_list", "xbai_debug_read", "xbai_rollout_read",
	} {
		reg.Unregister(name)
	}
	base := runtimeTool{Root: root, CurrentThreadID: threadID, StrictThread: true}
	reg.Register(&EvidenceExportTool{base})
	reg.Register(&EvidenceAnalyzeTool{base})
	reg.Register(&EvidenceCompareTool{base})
	reg.Register(&EvidenceAddTool{base})
	pentestplan.RegisterTools(reg, filepath.Join(root, "pentest_plans"), threadID)
	securityreport.RegisterTools(reg, filepath.Join(root, "security"), threadID, assessment, false)
}

func registerReviewStateTools(reg *agentloop.Registry, root, threadID string) {
	base := runtimeTool{Root: root, CurrentThreadID: threadID, StrictThread: true}
	// Review models must not receive raw rollout/debug/context contents: those
	// records can contain tool output or credentials from an earlier run. Keep
	// only the plan metadata and capability matrix, which are bounded and safe.
	reg.Register(&PlanReadTool{base})
	reg.Register(&CapabilityStatusTool{base})
}

func registerMinimalCLITools(reg *agentloop.Registry, root string) {
	base := workspaceTool{Root: root}
	reg.Register(&ListFilesTool{base})
	reg.Register(&ProjectInspectTool{base})
	reg.Register(&ReadFileTool{base})
	reg.Register(&SearchTextTool{base})
	reg.Register(&WriteFileTool{base})
	reg.Register(&ApplyPatchTool{base})
	reg.Register(&PatchDiagnoseTool{base})
	reg.Register(&RunCommandTool{base})
	reg.Register(&VerifyTool{workspaceTool: base})
	reg.Register(&GitStatusTool{base})
	reg.Register(&GitStatusJSONTool{base})
	reg.Register(&GitDiffTool{base})
}

func registerCodeCLITools(reg *agentloop.Registry, root, owner string) {
	base := workspaceTool{Root: root, Owner: owner}
	reg.Register(&PatchBackupTool{base})
	reg.Register(&CodeIndexTool{base})
	RegisterCodeIntelTools(reg, root)
	RegisterLSPTools(reg, root, owner)
	RegisterDAPTools(reg, root, owner)

	reg.Register(&GitReviewTool{base})
	reg.Register(&GitPRSummaryTool{base})
	reg.Register(&GitBranchCompareTool{base})
	reg.Register(&GitLogTool{base})
	reg.Register(&GitShowTool{base})
	reg.Register(&GitBlameTool{base})
	reg.Register(&GitConflictsTool{base})
}

func registerPentestCLITools(reg *agentloop.Registry) {
	for _, name := range []string{
		"workspace_write_file", "workspace_apply_patch", "workspace_patch_backup",
		"workspace_run_command", "workspace_verify", "workspace_go_rename_symbol", "workspace_go_packages",
		"workspace_lsp_request", "workspace_lsp_session_start", "workspace_lsp_session_request",
		"workspace_lsp_session_stop", "workspace_lsp_session_list",
		"workspace_dap_session_start", "workspace_dap_session_request", "workspace_dap_session_inspect",
		"workspace_dap_session_events", "workspace_dap_session_stop", "workspace_dap_session_list",
		"git_status", "git_status_json", "git_diff_summary", "git_review", "git_pr_summary",
		"git_branch_compare", "git_log", "git_show", "git_blame", "git_conflicts",
	} {
		reg.Unregister(name)
	}
	reg.Register(agentloop.NewHTTPGetTool())
	reg.Register(agentloop.NewPentestHTTPRequestTool(""))
	reg.Register(agentloop.NewHTTPAnalyzeTool())
	reg.Register(&PortCheckTool{})
}
