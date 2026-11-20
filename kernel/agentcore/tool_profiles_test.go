package agentcore

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentloop "xbai/harness"
	models "xbai/scope"
)

func TestRegisterCLIWorkspaceToolsDefaultsToMinimal(t *testing.T) {
	reg := agentloop.NewRegistry()
	if err := RegisterCLIWorkspaceTools(reg, t.TempDir(), ""); err != nil {
		t.Fatalf("register minimal profile: %v", err)
	}
	for _, name := range []string{
		"workspace_read_file",
		"workspace_apply_patch",
		"workspace_run_command",
		"workspace_verify",
		"git_status",
		"git_diff_summary",
	} {
		if !registryHasTool(reg, name) {
			t.Fatalf("minimal profile missing %q: %v", name, reg.Names())
		}
	}
	for _, name := range []string{
		"workspace_code_index",
		"workspace_lsp_request",
		"shell_session_start",
		"git_push",
		"xbai_thread_list",
	} {
		if registryHasTool(reg, name) {
			t.Fatalf("minimal profile unexpectedly exposes %q", name)
		}
	}
}

func TestRegisterCLIWorkspaceToolsCodeProfile(t *testing.T) {
	reg := agentloop.NewRegistry()
	if err := RegisterCLIWorkspaceTools(reg, t.TempDir(), CLIProfileCode); err != nil {
		t.Fatalf("register code profile: %v", err)
	}
	for _, name := range []string{
		"workspace_code_index",
		"workspace_symbols",
		"workspace_lsp_request",
		"workspace_patch_backup",
		"git_review",
		"git_log",
	} {
		if !registryHasTool(reg, name) {
			t.Fatalf("code profile missing %q: %v", name, reg.Names())
		}
	}
	for _, name := range []string{"git_push", "git_restore", "shell_session_start"} {
		if registryHasTool(reg, name) {
			t.Fatalf("code profile unexpectedly exposes %q", name)
		}
	}
}

func TestRegisterCLIWorkspaceToolsReviewProfileIsReadOnly(t *testing.T) {
	reg := agentloop.NewRegistry()
	if err := RegisterCLIWorkspaceTools(reg, t.TempDir(), CLIProfileReview); err != nil {
		t.Fatalf("register review profile: %v", err)
	}
	for _, name := range []string{"workspace_read_file", "workspace_search_text", "workspace_code_index", "git_diff_summary", "git_review"} {
		if !registryHasTool(reg, name) {
			t.Fatalf("review profile missing %q: %v", name, reg.Names())
		}
	}
	for _, name := range []string{"workspace_write_file", "workspace_apply_patch", "workspace_run_command", "workspace_go_rename_symbol", "workspace_go_packages", "shell_session_start", "git_push", "git_restore"} {
		if registryHasTool(reg, name) {
			t.Fatalf("review profile unexpectedly exposes %q", name)
		}
	}
}

func TestRegisterCLIToolsFullProfileIncludesOptInRuntimeTools(t *testing.T) {
	reg := agentloop.NewRegistry()
	opts := CLIRegistrationOptions{
		Profile:       CLIProfileFull,
		WorkspaceRoot: t.TempDir(),
		DataDir:       t.TempDir(),
		SessionDir:    t.TempDir(),
		ThreadID:      "thread-test",
	}
	if err := RegisterCLITools(reg, opts); err != nil {
		t.Fatalf("register full profile: %v", err)
	}
	for _, name := range []string{
		"shell_session_start",
		"git_push",
		"file_watch_start",
		"xbai_session_list",
		"xbai_thread_list",
	} {
		if !registryHasTool(reg, name) {
			t.Fatalf("full profile missing %q: %v", name, reg.Names())
		}
	}
}

func TestRegisterCLIToolsCodeProfileIncludesSafePersistentState(t *testing.T) {
	reg := agentloop.NewRegistry()
	if err := RegisterCLITools(reg, CLIRegistrationOptions{Profile: CLIProfileCode, WorkspaceRoot: t.TempDir(), DataDir: t.TempDir(), SessionDir: t.TempDir(), ThreadID: "thread"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"xbai_plan_read", "xbai_plan_update", "xbai_context_read", "xbai_debug_read", "xbai_session_list"} {
		if !registryHasTool(reg, name) {
			t.Fatalf("code profile missing persistent state tool %q", name)
		}
	}
	for _, name := range []string{"xbai_thread_fork", "xbai_thread_handoff", "external_agent_call"} {
		if registryHasTool(reg, name) {
			t.Fatalf("code profile unexpectedly exposes high-risk runtime tool %q", name)
		}
	}
}

func TestRegisterCLIToolsPentestProfileIncludesScopedNetworkAndEvidence(t *testing.T) {
	reg := agentloop.NewRegistry()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".agent", "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".agent", "data", "secret.json"), []byte(`{"token":"do-not-send"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RegisterCLITools(reg, CLIRegistrationOptions{Profile: CLIProfilePentest, WorkspaceRoot: root, DataDir: t.TempDir(), SessionDir: t.TempDir(), ThreadID: "thread"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"http_get", "http_request", "http_analyze", "port_check", "workspace_code_index", "workspace_call_graph",
		"xbai_evidence_add", "xbai_evidence_analyze", "xbai_evidence_compare", "xbai_evidence_export",
		"security_finding_add", "security_report_read",
		"pentest_plan_update", "pentest_plan_read", "pentest_gate",
	} {
		if !registryHasTool(reg, name) {
			t.Fatalf("pentest profile missing %q: %v", name, reg.Names())
		}
	}
	if registryHasTool(reg, "security_report_finalize") {
		t.Fatal("pentest profile exposes report finalization before the host gate")
	}
	for _, name := range []string{
		"git_push", "git_restore", "shell_session_start", "workspace_write_file", "workspace_apply_patch", "workspace_patch_backup",
		"workspace_run_command", "workspace_verify", "workspace_lsp_request", "workspace_lsp_session_start", "workspace_go_rename_symbol", "workspace_go_packages",
		"git_status", "git_status_json", "git_diff_summary", "git_review", "git_pr_summary", "git_branch_compare", "git_log", "git_show", "git_blame", "git_conflicts",
		"xbai_session_list", "xbai_session_read", "xbai_plan_update", "xbai_context_update", "xbai_context_compact",
		"xbai_context_fragment_upsert", "xbai_context_fragment_remove", "xbai_plan_read", "xbai_context_read", "xbai_context_fragment_list", "xbai_debug_read", "xbai_rollout_read",
	} {
		if registryHasTool(reg, name) {
			t.Fatalf("pentest profile unexpectedly exposes %q", name)
		}
	}
	evidence, _ := reg.Get("xbai_evidence_add")
	if _, err := evidence.Call(context.Background(), `{"thread_id":"other-thread","nodes":[{"id":"fake","type":"response"}]}`, models.Scope{}); err == nil || !strings.Contains(err.Error(), "current task") {
		t.Fatalf("pentest evidence tool crossed task boundary: %v", err)
	}
	read, _ := reg.Get("workspace_read_file")
	out, err := read.Call(context.Background(), `{"path":".agent/data/secret.json"}`, models.Scope{})
	if err != nil || strings.Contains(out, "do-not-send") || !strings.Contains(out, "protected file omitted") {
		t.Fatalf("pentest workspace reader exposed protected runtime state: out=%q err=%v", out, err)
	}
}

func TestRegisterCLIToolsReviewProfileDoesNotExposeRawRuntimeTranscript(t *testing.T) {
	reg := agentloop.NewRegistry()
	if err := RegisterCLITools(reg, CLIRegistrationOptions{Profile: CLIProfileReview, WorkspaceRoot: t.TempDir(), DataDir: t.TempDir(), SessionDir: t.TempDir(), ThreadID: "thread"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"xbai_debug_read", "xbai_rollout_read", "xbai_graph_read", "xbai_context_read", "xbai_context_fragment_list", "xbai_session_list", "xbai_session_read"} {
		if registryHasTool(reg, name) {
			t.Fatalf("review profile unexpectedly exposes raw runtime tool %q", name)
		}
	}
	if !registryHasTool(reg, "xbai_plan_read") || !registryHasTool(reg, "xbai_capability_status") {
		t.Fatalf("review profile lost safe state tools: %v", reg.Names())
	}
}

func TestRegisterCLIWorkspaceToolsRejectsUnknownProfile(t *testing.T) {
	reg := agentloop.NewRegistry()
	if err := RegisterCLIWorkspaceTools(reg, t.TempDir(), "everything"); err == nil {
		t.Fatal("expected unknown profile error")
	}
	if reg.Len() != 0 {
		t.Fatalf("unknown profile registered tools: %v", reg.Names())
	}
}

func registryHasTool(reg *agentloop.Registry, name string) bool {
	_, ok := reg.Get(name)
	return ok
}
