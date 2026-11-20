package agentcore

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	agentloop "xbai/harness"
	"xbai/llm"
	models "xbai/scope"
)

func isolatedGitEnvironment(t *testing.T, root string) {
	t.Helper()
	for _, name := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE", "GIT_CONFIG_COUNT", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG"} {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("GIT_CEILING_DIRECTORIES", filepath.Dir(root))
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(root, "absent-global-config"))
}

func requireGitForErrorTest(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
}

func TestGitStatusJSONNonRepositoryFailureKeepsReason(t *testing.T) {
	requireGitForErrorTest(t)
	root := t.TempDir()
	isolatedGitEnvironment(t, root)
	tool := &GitStatusJSONTool{workspaceTool{Root: root}}
	out, err := tool.Call(context.Background(), `{}`, models.Scope{})
	if err == nil {
		t.Fatal("ordinary workspace must fail Git inspection")
	}
	for _, want := range []string{"[git_not_repository]", "not a git repository", "exit status 128", strconv.Quote(root), "skip Git checks and continue the task"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Git error missing %q: %s", want, err)
		}
	}
	if !strings.Contains(out, "not a git repository") {
		t.Errorf("tool output no longer preserves stderr: %q", out)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 128 {
		t.Errorf("wrapped Git error must preserve the actual exit code: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(root, ".git")); !errors.Is(statErr, os.ErrNotExist) {
		t.Errorf("read-only status must not initialize a repository: %v", statErr)
	}
}

func TestGitStatusJSONUnbornRepositorySucceeds(t *testing.T) {
	requireGitForErrorTest(t)
	root := t.TempDir()
	isolatedGitEnvironment(t, root)
	// This repository is disposable and contains no user configuration or data.
	runGitTest(t, root, "init", "--initial-branch=relay-test")
	tool := &GitStatusJSONTool{workspaceTool{Root: root}}
	out, err := tool.Call(context.Background(), `{}`, models.Scope{})
	if err != nil {
		t.Fatalf("a repository without commits supports Git status: %v", err)
	}
	var status gitStatusSummary
	if err := json.Unmarshal([]byte(out), &status); err != nil {
		t.Fatalf("status is not structured JSON: %v", err)
	}
	if !status.Clean || len(status.Changes) != 0 || !strings.Contains(status.BranchLine, "relay-test") {
		t.Fatalf("unexpected unborn repository status: %s", out)
	}
}

func TestGitReviewAndConflictsNonRepositoryReturnFailure(t *testing.T) {
	requireGitForErrorTest(t)
	root := t.TempDir()
	isolatedGitEnvironment(t, root)
	for _, tool := range []agentloop.Tool{
		&GitReviewTool{workspaceTool{Root: root}},
		&GitConflictsTool{workspaceTool{Root: root}},
	} {
		t.Run(tool.Spec().Name, func(t *testing.T) {
			out, err := tool.Call(context.Background(), `{}`, models.Scope{})
			if err == nil {
				t.Fatalf("non-repository inspection must fail instead of reporting success: %q", out)
			}
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() == 0 || !strings.Contains(err.Error(), "[git_not_repository]") {
				t.Fatalf("inspection must preserve its Git reason and failed exit code: %v", err)
			}
			if out == "no merge conflicts" {
				t.Fatal("an unreadable repository cannot be reported as conflict-free")
			}
		})
	}
	if _, err := os.Stat(filepath.Join(root, ".git")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("read-only tools must not initialize the workspace: %v", err)
	}
}

func TestGitReviewAndConflictsUnbornRepositorySucceed(t *testing.T) {
	requireGitForErrorTest(t)
	root := t.TempDir()
	isolatedGitEnvironment(t, root)
	runGitTest(t, root, "init", "--initial-branch=relay-test")
	for _, tool := range []agentloop.Tool{
		&GitReviewTool{workspaceTool{Root: root, ReviewMode: true}},
		&GitConflictsTool{workspaceTool{Root: root, ReviewMode: true}},
	} {
		t.Run(tool.Spec().Name, func(t *testing.T) {
			out, err := tool.Call(context.Background(), `{}`, models.Scope{})
			if err != nil {
				t.Fatalf("valid repository without commits must support inspection: %v", err)
			}
			if tool.Spec().Name == "git_review" && (!strings.Contains(out, "status:") || !strings.Contains(out, "relay-test") || !strings.Contains(out, "staged:")) {
				t.Errorf("review output changed unexpectedly: %q", out)
			}
			if tool.Spec().Name == "git_conflicts" && out != "no merge conflicts" {
				t.Errorf("empty repository conflict behavior changed: %q", out)
			}
		})
	}
}

func TestGitMergeBaseOuterErrorsDoNotEchoReferenceSecrets(t *testing.T) {
	requireGitForErrorTest(t)
	root := t.TempDir()
	isolatedGitEnvironment(t, root)
	secretRef := "https://ref-user:ref-password@example.invalid/repo?token=ref-query-secret#ref-fragment-secret" + strings.Repeat("x", 20000)
	for _, tool := range []agentloop.Tool{
		&GitPRSummaryTool{workspaceTool{Root: root}},
		&GitBranchCompareTool{workspaceTool{Root: root}},
	} {
		t.Run(tool.Spec().Name, func(t *testing.T) {
			args, marshalErr := json.Marshal(map[string]any{"base": secretRef, "head": "HEAD"})
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			_, err := tool.Call(context.Background(), string(args), models.Scope{})
			if err == nil {
				t.Fatal("merge-base inspection in an ordinary workspace must fail")
			}
			text := err.Error()
			if !strings.HasPrefix(text, "merge-base: [git_not_repository]") || len(text) > 4122 {
				t.Errorf("outer Git error should retain a stable bounded diagnostic: bytes=%d", len(text))
			}
			for _, secret := range []string{"ref-user", "ref-password", "ref-query-secret", "ref-fragment-secret", strings.Repeat("x", 100)} {
				if strings.Contains(text, secret) {
					t.Errorf("outer error exposed reference content %q", secret)
				}
			}
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 128 {
				t.Errorf("outer wrapper lost the actual Git exit error: %v", err)
			}
		})
	}
}

func TestGitStatusJSONMissingExecutableIsActionable(t *testing.T) {
	root := t.TempDir()
	t.Setenv("PATH", root)
	tool := &GitStatusJSONTool{workspaceTool{Root: root}}
	_, err := tool.Call(context.Background(), `{}`, models.Scope{})
	if err == nil || !strings.Contains(err.Error(), "[git_not_found]") || !strings.Contains(err.Error(), "PATH") {
		t.Fatalf("missing Git must explain process availability: %v", err)
	}
	if !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("missing executable cause was lost: %v", err)
	}
}

func TestGitStatusJSONCanceledContextPreservesCause(t *testing.T) {
	requireGitForErrorTest(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := (&GitStatusJSONTool{workspaceTool{Root: t.TempDir()}}).Call(ctx, `{}`, models.Scope{})
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "[git_canceled]") {
		t.Fatalf("canceled invocation should retain its actual cause: %v", err)
	}
}

func TestGitFailureClassification(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stderr string
		cause  error
		code   string
	}{
		{"ownership", "fatal: detected dubious ownership in repository", errors.New("exit status 128"), "git_dubious_ownership"},
		{"filesystem permission", "fatal: cannot open .git/index: Permission denied", errors.New("exit status 128"), "git_permission_denied"},
		{"Windows permission", "fatal: Access is denied", errors.New("exit status 128"), "git_permission_denied"},
		{"permission cause", "", os.ErrPermission, "git_permission_denied"},
		{"unborn revision", "fatal: your current branch 'main' does not have any commits yet", errors.New("exit status 128"), "git_ref_unavailable"},
		{"missing revision", "fatal: ambiguous argument 'missing': unknown revision or path", errors.New("exit status 128"), "git_ref_unavailable"},
		{"HTTPS authentication", "fatal: Authentication failed for 'https://example.invalid/repo'", errors.New("exit status 128"), "git_authentication_failed"},
		{"SSH authentication", "git@example.invalid: Permission denied (publickey).", errors.New("exit status 128"), "git_authentication_failed"},
		{"deadline", "", context.DeadlineExceeded, "git_timeout"},
		{"other", "fatal: unsupported operation", errors.New("exit status 1"), "git_command_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := gitFailureError("ordinary-workspace", []string{"status"}, tc.stderr, tc.cause)
			if !strings.Contains(err.Error(), "["+tc.code+"]") || !errors.Is(err, tc.cause) {
				t.Fatalf("incorrect Git diagnosis: %v", err)
			}
		})
	}
}

func TestGitFailureErrorBoundsAndRedactsDiagnostics(t *testing.T) {
	cause := errors.New("exit status 128")
	stderr := "fatal: Authentication failed for 'https://alice:pass-test-value@example.invalid/repo?nonce=query-test-value#fragment-test-value'\nAuthorization: Bearer auth-test-value\ntoken=token-test-value\n" + strings.Repeat("诊断", 4000)
	err := gitFailureError("workspace", []string{"push", "https://arg-secret-value@example.invalid/repo"}, stderr, cause)
	text := err.Error()
	for _, secret := range []string{"alice", "pass-test-value", "query-test-value", "fragment-test-value", "auth-test-value", "token-test-value", "arg-secret-value"} {
		if strings.Contains(text, secret) {
			t.Errorf("diagnostic exposed %q", secret)
		}
	}
	if !strings.Contains(text, "https://example.invalid/repo") || !strings.Contains(text, "[truncated]") || len(text) > 4110 || !utf8.ValidString(text) {
		t.Errorf("diagnostic should be readable, bounded, and valid UTF-8: bytes=%d", len(text))
	}
	if !errors.Is(err, cause) {
		t.Fatal("redaction must preserve the original error cause")
	}
}

func TestGitFailureReasonReachesRunnerEventAndModel(t *testing.T) {
	requireGitForErrorTest(t)
	root := t.TempDir()
	isolatedGitEnvironment(t, root)
	registry := agentloop.NewRegistry()
	registry.Register(&GitStatusJSONTool{workspaceTool{Root: root}})
	var eventText, modelText string
	calls := 0
	provider := llm.ProviderFunc(func(_ context.Context, messages []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		calls++
		if calls == 1 {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "git-probe", Name: "git_status_json", Arguments: `{}`}}}, nil
		}
		for _, message := range messages {
			if message.Role == "tool" {
				modelText = message.Content
			}
		}
		return &llm.Turn{Content: "Git is unavailable for this workspace; continue the remaining work."}, nil
	})
	runner := &agentloop.Runner{Provider: provider, Tools: registry, MaxSteps: 3, LLMRetries: -1, Emit: func(step agentloop.Step) {
		if step.Kind == agentloop.StepToolResult && step.Outcome == "failed" {
			eventText = step.Text
		}
	}}
	if _, err := runner.Run(context.Background(), "inspect workspace", "check Git status", models.Scope{}); err != nil {
		t.Fatalf("one failed read-only Git tool should allow the model to continue: %v", err)
	}
	for _, text := range []string{eventText, modelText} {
		if !strings.Contains(text, "[git_not_repository]") || !strings.Contains(text, "not a git repository") || !strings.Contains(text, strconv.Quote(root)) {
			t.Errorf("Git reason was lost by the runner: %q", text)
		}
	}
}
