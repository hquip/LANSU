package agentcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	agentloop "xbai/harness"
	"xbai/internal/process"
	"xbai/llm"
	"xbai/review"
	models "xbai/scope"
)

func RegisterGitTools(reg *agentloop.Registry, root string) {
	reg.Register(&GitStatusTool{workspaceTool{Root: root}})
	reg.Register(&GitStatusJSONTool{workspaceTool{Root: root}})
	reg.Register(&GitDiffTool{workspaceTool{Root: root}})
	reg.Register(&GitReviewTool{workspaceTool{Root: root}})
	reg.Register(&GitStageTool{workspaceTool{Root: root}})
	reg.Register(&GitCommitTool{workspaceTool{Root: root}})
	reg.Register(&GitPushTool{workspaceTool{Root: root}})
	reg.Register(&GitSyncTool{workspaceTool{Root: root}})
	reg.Register(&GitCreatePRTool{workspaceTool{Root: root}})
	reg.Register(&GitPRSummaryTool{workspaceTool{Root: root}})
	reg.Register(&GitBranchTool{workspaceTool{Root: root}})
	reg.Register(&GitBranchCompareTool{workspaceTool{Root: root}})
	reg.Register(&GitCheckoutTool{workspaceTool{Root: root}})
	reg.Register(&GitStashTool{workspaceTool{Root: root}})
	reg.Register(&GitLogTool{workspaceTool{Root: root}})
	reg.Register(&GitShowTool{workspaceTool{Root: root}})
	reg.Register(&GitBlameTool{workspaceTool{Root: root}})
	reg.Register(&GitConflictsTool{workspaceTool{Root: root}})
	reg.Register(&GitRemoteTool{workspaceTool{Root: root}})
	reg.Register(&GitWorktreeTool{workspaceTool{Root: root}})
	reg.Register(&GitTagTool{workspaceTool{Root: root}})
	reg.Register(&GitRestoreTool{workspaceTool{Root: root}})
}

type GitStatusTool struct{ workspaceTool }
type GitStatusJSONTool struct{ workspaceTool }
type GitDiffTool struct{ workspaceTool }
type GitReviewTool struct{ workspaceTool }
type GitStageTool struct{ workspaceTool }
type GitCommitTool struct{ workspaceTool }
type GitPushTool struct{ workspaceTool }
type GitSyncTool struct{ workspaceTool }
type GitCreatePRTool struct{ workspaceTool }
type GitPRSummaryTool struct{ workspaceTool }
type GitBranchTool struct{ workspaceTool }
type GitBranchCompareTool struct{ workspaceTool }
type GitCheckoutTool struct{ workspaceTool }
type GitStashTool struct{ workspaceTool }
type GitLogTool struct{ workspaceTool }
type GitShowTool struct{ workspaceTool }
type GitBlameTool struct{ workspaceTool }
type GitConflictsTool struct{ workspaceTool }
type GitRemoteTool struct{ workspaceTool }
type GitWorktreeTool struct{ workspaceTool }
type GitTagTool struct{ workspaceTool }
type GitRestoreTool struct{ workspaceTool }

func (t *GitStatusTool) Active() bool     { return false }
func (t *GitStatusJSONTool) Active() bool { return false }
func (t *GitDiffTool) Active() bool       { return false }
func (t *GitReviewTool) Active() bool     { return false }
func (t *GitStageTool) Active() bool      { return false }
func (t *GitCommitTool) Active() bool     { return false }
func (t *GitPushTool) Active() bool       { return false }
func (t *GitSyncTool) Active() bool       { return false }
func (t *GitCreatePRTool) Active() bool   { return false }
func (t *GitPRSummaryTool) Active() bool  { return false }
func (t *GitBranchTool) Active() bool     { return false }
func (t *GitBranchCompareTool) Active() bool {
	return false
}
func (t *GitCheckoutTool) Active() bool  { return false }
func (t *GitStashTool) Active() bool     { return false }
func (t *GitLogTool) Active() bool       { return false }
func (t *GitShowTool) Active() bool      { return false }
func (t *GitBlameTool) Active() bool     { return false }
func (t *GitConflictsTool) Active() bool { return false }
func (t *GitRemoteTool) Active() bool    { return false }
func (t *GitWorktreeTool) Active() bool  { return false }
func (t *GitTagTool) Active() bool       { return false }
func (t *GitRestoreTool) Active() bool   { return false }

func (t *GitStatusTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_status", Description: "Show git status for the workspace. Requires an existing Git repository; skip Git inspection for ordinary non-repository workspaces.", Parameters: emptyObjectSchema()}
}

func (t *GitStatusTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	return gitRun(ctx, t.Root, "status", "--short", "--branch")
}

func (t *GitStatusJSONTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_status_json", Description: "Return structured git status: branch, upstream/ahead/behind, clean flag, and per-file staged/unstaged/untracked states. Requires an existing Git repository; skip Git inspection for ordinary non-repository workspaces.", Parameters: emptyObjectSchema()}
}

func (t *GitStatusJSONTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	out, err := gitRun(ctx, t.Root, "status", "--porcelain=v1", "--branch")
	if err != nil {
		return out, err
	}
	return marshalToolJSON(parseGitStatusPorcelain(out), 24000)
}

func (t *GitDiffTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "git_diff_summary",
		Description: "Show workspace git diff with stat and patch snippets.",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"staged": map[string]any{"type": "boolean", "description": "Show staged diff instead of working tree diff."},
		}},
	}
}

func (t *GitDiffTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Staged bool `json:"staged"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	statArgs := []string{"diff", "--stat"}
	diffArgs := []string{"diff", "--", "."}
	if a.Staged {
		statArgs = []string{"diff", "--cached", "--stat"}
		diffArgs = []string{"diff", "--cached", "--", "."}
	}
	stat, _ := gitRun(ctx, t.Root, statArgs...)
	diff, err := gitRun(ctx, t.Root, diffArgs...)
	if t.ReviewMode {
		stat = t.redactReviewOutput(stat)
		diff = t.redactReviewOutput(diff)
	}
	if len(diff) > 24000 {
		diff = diff[:24000] + "\n...[diff truncated]"
	}
	return strings.TrimSpace("stat:\n" + stat + "\n\ndiff:\n" + diff), err
}

func (t *GitReviewTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_review", Description: "Return status plus staged and unstaged diffs for code review.", Parameters: emptyObjectSchema()}
}

func (t *GitReviewTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	status, err := gitRun(ctx, t.Root, "status", "--short", "--branch")
	if err != nil {
		return status, err
	}
	unstaged, err := (&GitDiffTool{t.workspaceTool}).Call(ctx, `{"staged":false}`, sc)
	if err != nil {
		return unstaged, err
	}
	staged, err := (&GitDiffTool{t.workspaceTool}).Call(ctx, `{"staged":true}`, sc)
	if err != nil {
		return staged, err
	}
	return strings.TrimSpace("status:\n" + status + "\n\nunstaged:\n" + unstaged + "\n\nstaged:\n" + staged), nil
}

func (t *GitStageTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "git_stage",
		Description: "Stage files in the workspace. Use files:[\".\"] to stage everything.",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"files": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		}, "required": []string{"files"}},
	}
}

func (t *GitStageTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Files []string `json:"files"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	if len(a.Files) == 0 {
		return "", errors.New("files empty")
	}
	gitArgs := []string{"add", "--"}
	for _, f := range a.Files {
		if f == "." {
			gitArgs = append(gitArgs, ".")
			continue
		}
		p, err := t.resolve(f)
		if err != nil {
			return "", err
		}
		rel, _ := filepath.Rel(t.Root, p)
		gitArgs = append(gitArgs, filepath.ToSlash(rel))
	}
	out, err := gitRun(ctx, t.Root, gitArgs...)
	if strings.TrimSpace(out) == "" {
		out = "staged"
	}
	return out, err
}

func (t *GitCommitTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_commit", Description: "Create a git commit with the supplied message.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"message": map[string]any{"type": "string"}}, "required": []string{"message"}}}
}

func (t *GitCommitTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	if strings.TrimSpace(a.Message) == "" {
		return "", errors.New("message empty")
	}
	return gitRun(ctx, t.Root, "commit", "-m", a.Message)
}

func (t *GitPushTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_push", Description: "Push the current branch or supplied remote/branch.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"remote": map[string]any{"type": "string"}, "branch": map[string]any{"type": "string"}}}}
}

func (t *GitPushTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct{ Remote, Branch string }
	_ = json.Unmarshal([]byte(args), &a)
	gitArgs := []string{"push"}
	if strings.TrimSpace(a.Remote) != "" {
		gitArgs = append(gitArgs, a.Remote)
	}
	if strings.TrimSpace(a.Branch) != "" {
		gitArgs = append(gitArgs, a.Branch)
	}
	return gitRun(ctx, t.Root, gitArgs...)
}

func (t *GitSyncTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_sync", Description: "Fetch or pull from a git remote. Use action=fetch or pull; supports remote, branch, prune, rebase, and ff_only.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"action": map[string]any{"type": "string"}, "remote": map[string]any{"type": "string"}, "branch": map[string]any{"type": "string"}, "prune": map[string]any{"type": "boolean"}, "rebase": map[string]any{"type": "boolean"}, "ff_only": map[string]any{"type": "boolean"}}}}
}

func (t *GitSyncTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Action string `json:"action"`
		Remote string `json:"remote"`
		Branch string `json:"branch"`
		Prune  bool   `json:"prune"`
		Rebase bool   `json:"rebase"`
		FFOnly bool   `json:"ff_only"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	action := strings.ToLower(strings.TrimSpace(a.Action))
	switch action {
	case "", "fetch":
		gitArgs := []string{"fetch"}
		if a.Prune {
			gitArgs = append(gitArgs, "--prune")
		}
		if strings.TrimSpace(a.Remote) != "" {
			gitArgs = append(gitArgs, strings.TrimSpace(a.Remote))
		}
		if strings.TrimSpace(a.Branch) != "" {
			gitArgs = append(gitArgs, strings.TrimSpace(a.Branch))
		}
		return gitRun(ctx, t.Root, gitArgs...)
	case "pull":
		gitArgs := []string{"pull"}
		if a.Rebase {
			gitArgs = append(gitArgs, "--rebase")
		}
		if a.FFOnly {
			gitArgs = append(gitArgs, "--ff-only")
		}
		if strings.TrimSpace(a.Remote) != "" {
			gitArgs = append(gitArgs, strings.TrimSpace(a.Remote))
		}
		if strings.TrimSpace(a.Branch) != "" {
			gitArgs = append(gitArgs, strings.TrimSpace(a.Branch))
		}
		return gitRun(ctx, t.Root, gitArgs...)
	default:
		return "", errors.New("action must be fetch|pull")
	}
}

func (t *GitCreatePRTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_create_pr", Description: "Create a pull request using the gh CLI.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"title": map[string]any{"type": "string"}, "body": map[string]any{"type": "string"}, "base": map[string]any{"type": "string"}, "draft": map[string]any{"type": "boolean"}}, "required": []string{"title", "body"}}}
}

func (t *GitCreatePRTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Title string `json:"title"`
		Body  string `json:"body"`
		Base  string `json:"base"`
		Draft bool   `json:"draft"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	ghArgs := []string{"pr", "create", "--title", a.Title, "--body", a.Body}
	if strings.TrimSpace(a.Base) != "" {
		ghArgs = append(ghArgs, "--base", a.Base)
	}
	if a.Draft {
		ghArgs = append(ghArgs, "--draft")
	}
	return runProgram(ctx, t.Root, "gh", ghArgs...)
}

func (t *GitPRSummaryTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "git_pr_summary",
		Description: "Prepare a read-only pull request summary for the current branch or supplied refs. Returns commits, diff stats, changed files, dirty warning, and a Markdown PR body suitable for git_create_pr.",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"base":        map[string]any{"type": "string", "description": "Base ref. Defaults to upstream if available, else main/master when present, else HEAD."},
			"head":        map[string]any{"type": "string", "description": "Head ref. Defaults to HEAD."},
			"title":       map[string]any{"type": "string", "description": "Optional title override."},
			"max_commits": map[string]any{"type": "integer"},
			"max_files":   map[string]any{"type": "integer"},
		}},
	}
}

func (t *GitPRSummaryTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Base       string `json:"base"`
		Head       string `json:"head"`
		Title      string `json:"title"`
		MaxCommits int    `json:"max_commits"`
		MaxFiles   int    `json:"max_files"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	head := strings.TrimSpace(a.Head)
	if head == "" {
		head = "HEAD"
	}
	base := strings.TrimSpace(a.Base)
	if base == "" {
		base = defaultPRBaseRef(ctx, t.Root, head)
	}
	out, err := gitPRSummary(ctx, t.Root, base, head, a.Title, a.MaxCommits, a.MaxFiles)
	if err != nil {
		return "", err
	}
	encoded, err := marshalToolJSON(out, 30000)
	if t.ReviewMode {
		encoded = review.RedactSensitiveText(encoded)
	}
	return encoded, err
}

func (t *GitBranchTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_branch", Description: "List or create git branches.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"create": map[string]any{"type": "string"}, "list_all": map[string]any{"type": "boolean"}}}}
}

func (t *GitBranchTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Create  string `json:"create"`
		ListAll bool   `json:"list_all"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	if strings.TrimSpace(a.Create) != "" {
		return gitRun(ctx, t.Root, "branch", strings.TrimSpace(a.Create))
	}
	if a.ListAll {
		return gitRun(ctx, t.Root, "branch", "-a", "-vv")
	}
	return gitRun(ctx, t.Root, "branch", "-vv")
}

func (t *GitBranchCompareTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "git_branch_compare",
		Description: "Compare two git refs before merge/PR. Returns merge-base, ahead/behind counts, changed files, files changed on both sides, and conflict-risk hints. Read-only.",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"base":        map[string]any{"type": "string", "description": "Base ref, e.g. main or origin/main. Defaults to upstream if available, else HEAD."},
			"head":        map[string]any{"type": "string", "description": "Head ref to compare. Defaults to HEAD."},
			"max_files":   map[string]any{"type": "integer"},
			"show_status": map[string]any{"type": "boolean", "description": "Include name-status rows for base...head."},
		}},
	}
}

func (t *GitBranchCompareTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Base       string `json:"base"`
		Head       string `json:"head"`
		MaxFiles   int    `json:"max_files"`
		ShowStatus bool   `json:"show_status"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	base := strings.TrimSpace(a.Base)
	head := strings.TrimSpace(a.Head)
	if head == "" {
		head = "HEAD"
	}
	if base == "" {
		if up, err := gitRun(ctx, t.Root, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}"); err == nil && strings.TrimSpace(up) != "" {
			base = strings.TrimSpace(up)
		} else {
			base = "HEAD"
		}
	}
	out, err := gitBranchCompare(ctx, t.Root, base, head, a.MaxFiles, a.ShowStatus)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(out, 30000)
}

func (t *GitCheckoutTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_checkout", Description: "Switch branches or create-and-switch a branch.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"branch": map[string]any{"type": "string"}, "create": map[string]any{"type": "boolean"}}, "required": []string{"branch"}}}
}

func (t *GitCheckoutTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Branch string `json:"branch"`
		Create bool   `json:"create"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	if strings.TrimSpace(a.Branch) == "" {
		return "", errors.New("branch required")
	}
	if a.Create {
		return gitRun(ctx, t.Root, "checkout", "-b", strings.TrimSpace(a.Branch))
	}
	return gitRun(ctx, t.Root, "checkout", strings.TrimSpace(a.Branch))
}

func (t *GitStashTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_stash", Description: "Manage git stash: list, push, pop, apply, drop.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"action": map[string]any{"type": "string"}, "message": map[string]any{"type": "string"}, "ref": map[string]any{"type": "string"}, "include_untracked": map[string]any{"type": "boolean"}}}}
}

func (t *GitStashTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Action           string `json:"action"`
		Message          string `json:"message"`
		Ref              string `json:"ref"`
		IncludeUntracked bool   `json:"include_untracked"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	switch strings.ToLower(strings.TrimSpace(a.Action)) {
	case "", "list":
		return gitRun(ctx, t.Root, "stash", "list")
	case "push", "save":
		gitArgs := []string{"stash", "push"}
		if a.IncludeUntracked {
			gitArgs = append(gitArgs, "-u")
		}
		if strings.TrimSpace(a.Message) != "" {
			gitArgs = append(gitArgs, "-m", strings.TrimSpace(a.Message))
		}
		return gitRun(ctx, t.Root, gitArgs...)
	case "pop":
		return gitRun(ctx, t.Root, append([]string{"stash", "pop"}, optionalRef(a.Ref)...)...)
	case "apply":
		return gitRun(ctx, t.Root, append([]string{"stash", "apply"}, optionalRef(a.Ref)...)...)
	case "drop":
		return gitRun(ctx, t.Root, append([]string{"stash", "drop"}, optionalRef(a.Ref)...)...)
	default:
		return "", errors.New("action must be list|push|pop|apply|drop")
	}
}

func (t *GitLogTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_log", Description: "Show compact git history.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"limit": map[string]any{"type": "integer"}, "path": map[string]any{"type": "string"}}}}
}

func (t *GitLogTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Limit int    `json:"limit"`
		Path  string `json:"path"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	limit := a.Limit
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	gitArgs := []string{"log", "--oneline", "--decorate", "--graph", "-n", stringInt(limit)}
	if strings.TrimSpace(a.Path) != "" {
		p, err := t.resolve(a.Path)
		if err != nil {
			return "", err
		}
		rel, _ := filepath.Rel(t.Root, p)
		gitArgs = append(gitArgs, "--", filepath.ToSlash(rel))
	}
	out, err := gitRun(ctx, t.Root, gitArgs...)
	return t.redactReviewOutput(out), err
}

func (t *GitShowTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_show", Description: "Show a commit/object or file at revision.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"rev": map[string]any{"type": "string"}, "path": map[string]any{"type": "string"}, "stat": map[string]any{"type": "boolean"}}}}
}

func (t *GitShowTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Rev  string `json:"rev"`
		Path string `json:"path"`
		Stat bool   `json:"stat"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	rev := firstNonEmpty(strings.TrimSpace(a.Rev), "HEAD")
	if strings.TrimSpace(a.Path) != "" {
		p, err := t.resolve(a.Path)
		if err != nil {
			return "", err
		}
		rel, _ := filepath.Rel(t.Root, p)
		if t.ReviewMode && review.IsReviewExcludedPath(rel) {
			return "[protected file omitted by review policy]", nil
		}
		return gitRun(ctx, t.Root, "show", rev+":"+filepath.ToSlash(rel))
	}
	if a.Stat {
		return gitRun(ctx, t.Root, "show", "--stat", "--oneline", rev)
	}
	out, err := gitRun(ctx, t.Root, "show", "--stat", "--patch", rev)
	return t.redactReviewOutput(out), err
}

func (t *GitBlameTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_blame", Description: "Show git blame for a file, optionally line range.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "start": map[string]any{"type": "integer"}, "end": map[string]any{"type": "integer"}}, "required": []string{"path"}}}
}

func (t *GitBlameTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path  string `json:"path"`
		Start int    `json:"start"`
		End   int    `json:"end"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	p, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	rel, _ := filepath.Rel(t.Root, p)
	if t.ReviewMode && review.IsReviewExcludedPath(rel) {
		return "[protected file omitted by review policy]", nil
	}
	gitArgs := []string{"blame"}
	if a.Start > 0 && a.End >= a.Start {
		gitArgs = append(gitArgs, "-L", stringInt(a.Start)+","+stringInt(a.End))
	}
	gitArgs = append(gitArgs, "--", filepath.ToSlash(rel))
	out, err := gitRun(ctx, t.Root, gitArgs...)
	return t.redactReviewOutput(out), err
}

func (t *GitConflictsTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_conflicts", Description: "List files with merge conflicts and show conflict markers.", Parameters: emptyObjectSchema()}
}

func (t *GitConflictsTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	files, err := gitRun(ctx, t.Root, "diff", "--name-only", "--diff-filter=U")
	if err != nil {
		return files, err
	}
	files = strings.TrimSpace(files)
	if files == "" {
		return "no merge conflicts", nil
	}
	var b strings.Builder
	b.WriteString("conflicted files:\n" + files + "\n\nmarkers:\n")
	for _, f := range strings.Split(files, "\n") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		content, err := (&ReadFileTool{workspaceTool: t.workspaceTool}).Call(ctx, `{"path":`+quoteJSON(f)+`,"max_bytes":20000}`, sc)
		if err == nil {
			for _, line := range strings.Split(content, "\n") {
				if strings.Contains(line, "<<<<<<<") || strings.Contains(line, "=======") || strings.Contains(line, ">>>>>>>") {
					b.WriteString(f + ": " + strings.TrimSpace(line) + "\n")
				}
			}
		}
	}
	return b.String(), nil
}

func (t *GitRemoteTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_remote", Description: "Manage git remotes: list, add, set_url, remove, or show.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"action": map[string]any{"type": "string"}, "name": map[string]any{"type": "string"}, "url": map[string]any{"type": "string"}}}}
}

func (t *GitRemoteTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Action string `json:"action"`
		Name   string `json:"name"`
		URL    string `json:"url"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	action := strings.ToLower(strings.TrimSpace(a.Action))
	name := strings.TrimSpace(a.Name)
	switch action {
	case "", "list":
		return gitRun(ctx, t.Root, "remote", "-v")
	case "show":
		if name == "" {
			return "", errors.New("name required")
		}
		return gitRun(ctx, t.Root, "remote", "show", name)
	case "add":
		if name == "" || strings.TrimSpace(a.URL) == "" {
			return "", errors.New("name and url required")
		}
		return gitRun(ctx, t.Root, "remote", "add", name, strings.TrimSpace(a.URL))
	case "set_url":
		if name == "" || strings.TrimSpace(a.URL) == "" {
			return "", errors.New("name and url required")
		}
		return gitRun(ctx, t.Root, "remote", "set-url", name, strings.TrimSpace(a.URL))
	case "remove", "rm":
		if name == "" {
			return "", errors.New("name required")
		}
		return gitRun(ctx, t.Root, "remote", "remove", name)
	default:
		return "", errors.New("action must be list|show|add|set_url|remove")
	}
}

func (t *GitWorktreeTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_worktree", Description: "Manage git worktrees: list, add, remove, prune. Paths are relative to the workspace root.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"action": map[string]any{"type": "string"}, "path": map[string]any{"type": "string"}, "branch": map[string]any{"type": "string"}, "detach": map[string]any{"type": "boolean"}, "force": map[string]any{"type": "boolean"}}}}
}

func (t *GitWorktreeTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Action string `json:"action"`
		Path   string `json:"path"`
		Branch string `json:"branch"`
		Detach bool   `json:"detach"`
		Force  bool   `json:"force"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	switch strings.ToLower(strings.TrimSpace(a.Action)) {
	case "", "list":
		return gitRun(ctx, t.Root, "worktree", "list", "--porcelain")
	case "add":
		if strings.TrimSpace(a.Path) == "" {
			return "", errors.New("path required")
		}
		p, err := t.resolve(a.Path)
		if err != nil {
			return "", err
		}
		gitArgs := []string{"worktree", "add"}
		if a.Force {
			gitArgs = append(gitArgs, "--force")
		}
		if a.Detach {
			gitArgs = append(gitArgs, "--detach")
		}
		gitArgs = append(gitArgs, p)
		if strings.TrimSpace(a.Branch) != "" {
			gitArgs = append(gitArgs, strings.TrimSpace(a.Branch))
		}
		return gitRun(ctx, t.Root, gitArgs...)
	case "remove":
		if strings.TrimSpace(a.Path) == "" {
			return "", errors.New("path required")
		}
		p, err := t.resolve(a.Path)
		if err != nil {
			return "", err
		}
		gitArgs := []string{"worktree", "remove"}
		if a.Force {
			gitArgs = append(gitArgs, "--force")
		}
		gitArgs = append(gitArgs, p)
		return gitRun(ctx, t.Root, gitArgs...)
	case "prune":
		gitArgs := []string{"worktree", "prune"}
		if a.Force {
			gitArgs = append(gitArgs, "--verbose")
		}
		return gitRun(ctx, t.Root, gitArgs...)
	default:
		return "", errors.New("action must be list|add|remove|prune")
	}
}

func (t *GitTagTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_tag", Description: "Manage git tags: list, create, delete, or show.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"action": map[string]any{"type": "string"}, "name": map[string]any{"type": "string"}, "message": map[string]any{"type": "string"}, "rev": map[string]any{"type": "string"}, "pattern": map[string]any{"type": "string"}}}}
}

func (t *GitTagTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Action  string `json:"action"`
		Name    string `json:"name"`
		Message string `json:"message"`
		Rev     string `json:"rev"`
		Pattern string `json:"pattern"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	name := strings.TrimSpace(a.Name)
	switch strings.ToLower(strings.TrimSpace(a.Action)) {
	case "", "list":
		if strings.TrimSpace(a.Pattern) != "" {
			return gitRun(ctx, t.Root, "tag", "--list", strings.TrimSpace(a.Pattern))
		}
		return gitRun(ctx, t.Root, "tag", "--list")
	case "create":
		if name == "" {
			return "", errors.New("name required")
		}
		gitArgs := []string{"tag"}
		if strings.TrimSpace(a.Message) != "" {
			gitArgs = append(gitArgs, "-a", name, "-m", strings.TrimSpace(a.Message))
		} else {
			gitArgs = append(gitArgs, name)
		}
		if strings.TrimSpace(a.Rev) != "" {
			gitArgs = append(gitArgs, strings.TrimSpace(a.Rev))
		}
		return gitRun(ctx, t.Root, gitArgs...)
	case "delete", "remove":
		if name == "" {
			return "", errors.New("name required")
		}
		return gitRun(ctx, t.Root, "tag", "-d", name)
	case "show":
		if name == "" {
			return "", errors.New("name required")
		}
		return gitRun(ctx, t.Root, "show", "--stat", name)
	default:
		return "", errors.New("action must be list|create|delete|show")
	}
}

func (t *GitRestoreTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "git_restore", Description: "Restore working tree or staged changes for explicit paths, or all=true. Use source to restore from a revision.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "all": map[string]any{"type": "boolean"}, "mode": map[string]any{"type": "string", "description": "worktree, staged, or both"}, "source": map[string]any{"type": "string"}}}}
}

func (t *GitRestoreTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Paths  []string `json:"paths"`
		All    bool     `json:"all"`
		Mode   string   `json:"mode"`
		Source string   `json:"source"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	if !a.All && len(a.Paths) == 0 {
		return "", errors.New("paths required unless all=true")
	}
	gitArgs := []string{"restore"}
	switch strings.ToLower(strings.TrimSpace(a.Mode)) {
	case "", "worktree":
	case "staged":
		gitArgs = append(gitArgs, "--staged")
	case "both":
		gitArgs = append(gitArgs, "--staged", "--worktree")
	default:
		return "", errors.New("mode must be worktree|staged|both")
	}
	if strings.TrimSpace(a.Source) != "" {
		gitArgs = append(gitArgs, "--source", strings.TrimSpace(a.Source))
	}
	gitArgs = append(gitArgs, "--")
	if a.All {
		gitArgs = append(gitArgs, ".")
	} else {
		for _, path := range a.Paths {
			p, err := t.resolve(path)
			if err != nil {
				return "", err
			}
			rel, _ := filepath.Rel(t.Root, p)
			gitArgs = append(gitArgs, filepath.ToSlash(rel))
		}
	}
	out, err := gitRun(ctx, t.Root, gitArgs...)
	if strings.TrimSpace(out) == "" && err == nil {
		out = "restored"
	}
	return out, err
}

func emptyObjectSchema() map[string]any {
	return map[string]any{"type": "object", "properties": map[string]any{}}
}

func gitRun(ctx context.Context, root string, args ...string) (string, error) {
	out, stderr, err := runProgramWithDiagnostics(ctx, root, "git", args...)
	if err != nil {
		// The runner records err.Error() on failure, rather than the tool output.
		// Preserve Git's reason here without copying diff bodies or command args.
		err = gitFailureError(root, args, stderr, err)
	}
	return out, err
}

type gitCommandError struct {
	message string
	cause   error
}

func (e *gitCommandError) Error() string { return e.message }
func (e *gitCommandError) Unwrap() error { return e.cause }

var gitDiagnosticURLPattern = regexp.MustCompile(`(?i)\b(?:https?|ssh|git)://[^\s<>"']+`)

func gitFailureError(root string, args []string, stderr string, err error) error {
	code, hint := gitFailureHint(stderr, err)
	operation := "command"
	if len(args) > 0 {
		operation = clampString(args[0], 80)
	}
	message := fmt.Sprintf("[%s] Git %s failed in workspace %q: %s. %s", code, operation, clampString(root, 600), err.Error(), hint)
	if strings.TrimSpace(stderr) != "" {
		message += "\nGit stderr:\n" + strings.TrimSpace(stderr)
	}
	message = gitDiagnosticURLPattern.ReplaceAllStringFunc(message, func(raw string) string {
		parsed, parseErr := url.Parse(raw)
		if parseErr != nil {
			return "[REDACTED URL]"
		}
		parsed.User = nil
		parsed.RawQuery = ""
		parsed.ForceQuery = false
		parsed.Fragment = ""
		return parsed.String()
	})
	message = clampString(review.RedactSensitiveText(message), 4096)
	return &gitCommandError{message: message, cause: err}
}

func gitFailureHint(stderr string, err error) (string, string) {
	text := strings.ToLower(stderr + "\n" + err.Error())
	switch {
	case errors.Is(err, context.Canceled):
		return "git_canceled", "Git inspection was canceled; continue only when the task is resumed"
	case errors.Is(err, context.DeadlineExceeded):
		return "git_timeout", "Git exceeded its time limit; check repository or filesystem responsiveness before retrying"
	case errors.Is(err, exec.ErrNotFound):
		return "git_not_found", "Git is not available to this process; install Git or correct its PATH, then restart the application"
	case strings.Contains(text, "dubious ownership"), strings.Contains(text, "unsafe repository"):
		return "git_dubious_ownership", "Git rejected repository ownership; verify the directory and its owner before configuring trust"
	case strings.Contains(text, "not a git repository"):
		return "git_not_repository", "This workspace is not a Git repository; select the existing repository directory or skip Git checks and continue the task"
	case strings.Contains(text, "authentication failed"), strings.Contains(text, "could not read username"), strings.Contains(text, "permission denied (publickey"):
		return "git_authentication_failed", "Check the remote authentication method and repository access before retrying"
	case errors.Is(err, os.ErrPermission), strings.Contains(text, "permission denied"), strings.Contains(text, "access is denied"), strings.Contains(text, "operation not permitted"):
		return "git_permission_denied", "Check the workspace permissions, filesystem locks, and current account access before retrying"
	case strings.Contains(text, "unknown revision"), strings.Contains(text, "bad revision"), strings.Contains(text, "ambiguous argument"), strings.Contains(text, "needed a single revision"), strings.Contains(text, "does not have any commits yet"):
		return "git_ref_unavailable", "Check the requested branch or revision; a new repository may not have a commit yet"
	default:
		return "git_command_failed", "Review the Git error below and check the selected workspace before retrying"
	}
}

func optionalRef(ref string) []string {
	if strings.TrimSpace(ref) == "" {
		return nil
	}
	return []string{strings.TrimSpace(ref)}
}

func defaultPRBaseRef(ctx context.Context, root, head string) string {
	if up, err := gitRun(ctx, root, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}"); err == nil {
		up = strings.TrimSpace(up)
		if up != "" && up != head {
			return up
		}
	}
	for _, candidate := range []string{"origin/main", "main", "origin/master", "master"} {
		if _, err := gitRun(ctx, root, "rev-parse", "--verify", candidate); err == nil {
			return candidate
		}
	}
	return "HEAD"
}

func gitPRSummary(ctx context.Context, root, base, head, title string, maxCommits, maxFiles int) (map[string]any, error) {
	base = strings.TrimSpace(base)
	head = strings.TrimSpace(head)
	if base == "" || head == "" {
		return nil, errors.New("base and head refs are required")
	}
	if maxCommits <= 0 || maxCommits > 200 {
		maxCommits = 50
	}
	if maxFiles <= 0 || maxFiles > 1000 {
		maxFiles = 200
	}
	mergeBase, err := gitRun(ctx, root, "merge-base", base, head)
	if err != nil {
		return nil, fmt.Errorf("merge-base: %w", err)
	}
	mergeBase = strings.TrimSpace(mergeBase)
	commitsText, _ := gitRun(ctx, root, "log", "--format=%h%x09%s", "-n", stringInt(maxCommits), base+".."+head)
	commits := parseGitCommitRows(commitsText)
	stat, _ := gitRun(ctx, root, "diff", "--stat", base+"..."+head)
	nameStatus, _ := gitRun(ctx, root, "diff", "--name-status", base+"..."+head)
	files := parseGitNameStatus(nameStatus, maxFiles)
	statusRaw, _ := gitRun(ctx, root, "status", "--porcelain=v1", "--branch")
	status := parseGitStatusPorcelain(statusRaw)
	branch, _ := gitRun(ctx, root, "rev-parse", "--abbrev-ref", head)
	branch = strings.TrimSpace(branch)
	if branch == "" || branch == "HEAD" {
		branch = head
	}
	title = strings.TrimSpace(title)
	if title == "" {
		title = suggestPRTitle(branch, commits)
	}
	body := buildPRBody(base, head, stat, commits, files, !status.Clean)
	compare, _ := gitBranchCompare(ctx, root, base, head, maxFiles, false)
	return map[string]any{
		"base":             base,
		"head":             head,
		"branch":           branch,
		"merge_base":       mergeBase,
		"title":            title,
		"body":             body,
		"commits":          commits,
		"commit_count":     len(commits),
		"changed_files":    files,
		"changed_count":    len(files),
		"stat":             strings.TrimSpace(stat),
		"dirty_worktree":   !status.Clean,
		"dirty_status":     status,
		"branch_compare":   compare,
		"ready_for_create": len(commits) > 0 && status.Clean,
		"advice":           prSummaryAdvice(len(commits), !status.Clean, compare),
	}, nil
}

func parseGitCommitRows(text string) []map[string]string {
	var out []map[string]string
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		hash, subject, ok := strings.Cut(line, "\t")
		if !ok {
			hash = line
			subject = ""
		}
		out = append(out, map[string]string{"hash": strings.TrimSpace(hash), "subject": strings.TrimSpace(subject)})
	}
	return out
}

func suggestPRTitle(branch string, commits []map[string]string) string {
	if len(commits) > 0 && strings.TrimSpace(commits[0]["subject"]) != "" {
		return commits[0]["subject"]
	}
	branch = strings.Trim(strings.TrimSpace(branch), "/")
	if branch == "" || branch == "HEAD" {
		return "Update workspace changes"
	}
	parts := strings.FieldsFunc(branch, func(r rune) bool { return r == '/' || r == '-' || r == '_' })
	for i := range parts {
		if parts[i] == "" {
			continue
		}
		parts[i] = strings.ToUpper(parts[i][:1]) + parts[i][1:]
	}
	if len(parts) == 0 {
		return "Update " + branch
	}
	return strings.Join(parts, " ")
}

func buildPRBody(base, head, stat string, commits []map[string]string, files []map[string]any, dirty bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Summary\n\n- Compare `%s...%s`\n", base, head)
	if len(commits) > 0 {
		b.WriteString("- Commits included:\n")
		for i, c := range commits {
			if i >= 10 {
				fmt.Fprintf(&b, "  - ...and %d more\n", len(commits)-i)
				break
			}
			fmt.Fprintf(&b, "  - `%s` %s\n", c["hash"], c["subject"])
		}
	}
	if len(files) > 0 {
		b.WriteString("- Files changed:\n")
		for i, f := range files {
			if i >= 20 {
				fmt.Fprintf(&b, "  - ...and %d more\n", len(files)-i)
				break
			}
			fmt.Fprintf(&b, "  - `%s` %s\n", fmtAny(f["status"]), fmtAny(f["path"]))
		}
	}
	if strings.TrimSpace(stat) != "" {
		b.WriteString("\n## Diff Stat\n\n```text\n")
		b.WriteString(strings.TrimSpace(stat))
		b.WriteString("\n```\n")
	}
	b.WriteString("\n## Verification\n\n- [ ] Run relevant tests/builds before marking ready.\n")
	if dirty {
		b.WriteString("- [ ] Resolve or commit current dirty worktree changes before creating the PR.\n")
	}
	return strings.TrimSpace(b.String())
}

func prSummaryAdvice(commitCount int, dirty bool, compare map[string]any) []string {
	var out []string
	if commitCount == 0 {
		out = append(out, "No commits are ahead of base; create commits before opening a PR.")
	}
	if dirty {
		out = append(out, "Worktree is dirty; review, stage, commit, or intentionally leave out changes before PR creation.")
	}
	if compare != nil {
		if risky, _ := compare["conflict_risk"].(bool); risky {
			out = append(out, "Branch comparison reports conflict risk; inspect both_changed_files before merge.")
		}
		if behind, _ := compare["behind"].(int); behind > 0 {
			out = append(out, "Head is behind base; consider git_sync pull/rebase or re-run tests after updating.")
		}
	}
	if len(out) == 0 {
		out = append(out, "PR summary is ready; verify tests and pass title/body to git_create_pr if appropriate.")
	}
	return out
}

func gitBranchCompare(ctx context.Context, root, base, head string, maxFiles int, showStatus bool) (map[string]any, error) {
	base = strings.TrimSpace(base)
	head = strings.TrimSpace(head)
	if base == "" || head == "" {
		return nil, errors.New("base and head refs are required")
	}
	if maxFiles <= 0 || maxFiles > 2000 {
		maxFiles = 300
	}
	mergeBase, err := gitRun(ctx, root, "merge-base", base, head)
	if err != nil {
		return nil, fmt.Errorf("merge-base: %w", err)
	}
	mergeBase = strings.TrimSpace(mergeBase)
	countsText, _ := gitRun(ctx, root, "rev-list", "--left-right", "--count", base+"..."+head)
	behind, ahead := parseRevListCounts(countsText)
	nameStatus, _ := gitRun(ctx, root, "diff", "--name-status", base+"..."+head)
	changed := parseGitNameStatus(nameStatus, maxFiles)
	baseChanged := gitChangedFileSet(ctx, root, mergeBase, base)
	headChanged := gitChangedFileSet(ctx, root, mergeBase, head)
	both := intersectStringSets(baseChanged, headChanged, maxFiles)
	out := map[string]any{
		"base":                  base,
		"head":                  head,
		"merge_base":            mergeBase,
		"ahead":                 ahead,
		"behind":                behind,
		"changed_file_count":    len(changed),
		"changed_files":         changed,
		"both_changed_files":    both,
		"conflict_risk":         len(both) > 0,
		"conflict_risk_reasons": gitConflictRiskReasons(both),
		"advice":                gitBranchCompareAdvice(ahead, behind, both),
	}
	if showStatus {
		out["name_status"] = strings.Split(strings.TrimSpace(nameStatus), "\n")
	}
	return out, nil
}

func parseRevListCounts(text string) (behind, ahead int) {
	fields := strings.Fields(strings.TrimSpace(text))
	if len(fields) >= 2 {
		behind, _ = strconv.Atoi(fields[0])
		ahead, _ = strconv.Atoi(fields[1])
	}
	return behind, ahead
}

func parseGitNameStatus(text string, limit int) []map[string]any {
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(text), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		row := map[string]any{"status": fields[0], "path": fields[len(fields)-1]}
		if len(fields) > 2 {
			row["old_path"] = fields[1]
		}
		out = append(out, row)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func gitChangedFileSet(ctx context.Context, root, from, to string) map[string]bool {
	out := map[string]bool{}
	if strings.TrimSpace(from) == "" || strings.TrimSpace(to) == "" {
		return out
	}
	text, err := gitRun(ctx, root, "diff", "--name-only", from+".."+to)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out[line] = true
		}
	}
	return out
}

func intersectStringSets(left, right map[string]bool, limit int) []string {
	var out []string
	for k := range left {
		if right[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

func gitConflictRiskReasons(both []string) []string {
	if len(both) == 0 {
		return nil
	}
	var out []string
	for _, path := range both {
		out = append(out, path+" changed on both base and head since merge-base")
		if len(out) >= 20 {
			break
		}
	}
	return out
}

func gitBranchCompareAdvice(ahead, behind int, both []string) []string {
	var out []string
	if behind > 0 {
		out = append(out, "Base has commits not in head; consider syncing/rebasing before merge or PR.")
	}
	if ahead == 0 {
		out = append(out, "Head has no commits ahead of base.")
	}
	if len(both) > 0 {
		out = append(out, "Files changed on both sides; inspect diffs before merge and be ready for conflict resolution.")
	}
	if len(out) == 0 {
		out = append(out, "Branch comparison looks straightforward; review changed files and run verification before merging.")
	}
	return out
}

func stringInt(n int) string {
	return strings.TrimSpace(fmt.Sprintf("%d", n))
}

func quoteJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

type gitStatusSummary struct {
	BranchLine string            `json:"branch_line,omitempty"`
	Branch     string            `json:"branch,omitempty"`
	Upstream   string            `json:"upstream,omitempty"`
	Ahead      int               `json:"ahead,omitempty"`
	Behind     int               `json:"behind,omitempty"`
	Clean      bool              `json:"clean"`
	Changes    []gitStatusChange `json:"changes,omitempty"`
}

type gitStatusChange struct {
	Path     string `json:"path"`
	OldPath  string `json:"old_path,omitempty"`
	Staged   string `json:"staged,omitempty"`
	Worktree string `json:"worktree,omitempty"`
	Raw      string `json:"raw"`
}

func parseGitStatusPorcelain(out string) gitStatusSummary {
	var sum gitStatusSummary
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(line, "## ") {
			sum.BranchLine = strings.TrimSpace(strings.TrimPrefix(line, "## "))
			parseGitBranchLine(&sum)
			continue
		}
		if len(line) < 3 {
			continue
		}
		x := line[0]
		y := line[1]
		pathText := strings.TrimSpace(line[3:])
		ch := gitStatusChange{Path: pathText, Raw: line}
		if strings.Contains(pathText, " -> ") {
			parts := strings.SplitN(pathText, " -> ", 2)
			ch.OldPath = strings.TrimSpace(parts[0])
			ch.Path = strings.TrimSpace(parts[1])
		}
		ch.Staged = gitStatusCode(x)
		ch.Worktree = gitStatusCode(y)
		if x == '?' && y == '?' {
			ch.Staged = ""
			ch.Worktree = "untracked"
		}
		if x == '!' && y == '!' {
			ch.Staged = ""
			ch.Worktree = "ignored"
		}
		sum.Changes = append(sum.Changes, ch)
	}
	sum.Clean = len(sum.Changes) == 0
	return sum
}

func parseGitBranchLine(sum *gitStatusSummary) {
	line := sum.BranchLine
	if line == "" {
		return
	}
	mainPart := line
	if i := strings.Index(line, " ["); i >= 0 {
		mainPart = strings.TrimSpace(line[:i])
		meta := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(line[i:]), "["), "]")
		for _, part := range strings.Split(meta, ",") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, "ahead ") {
				sum.Ahead, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(part, "ahead ")))
			}
			if strings.HasPrefix(part, "behind ") {
				sum.Behind, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(part, "behind ")))
			}
		}
	}
	if strings.Contains(mainPart, "...") {
		parts := strings.SplitN(mainPart, "...", 2)
		sum.Branch = strings.TrimSpace(parts[0])
		sum.Upstream = strings.TrimSpace(parts[1])
		return
	}
	sum.Branch = strings.TrimSpace(mainPart)
}

func gitStatusCode(c byte) string {
	switch c {
	case ' ':
		return ""
	case 'M':
		return "modified"
	case 'A':
		return "added"
	case 'D':
		return "deleted"
	case 'R':
		return "renamed"
	case 'C':
		return "copied"
	case 'U':
		return "unmerged"
	case '?':
		return "untracked"
	case '!':
		return "ignored"
	default:
		return string(c)
	}
}

func runProgram(ctx context.Context, dir, name string, args ...string) (string, error) {
	out, _, err := runProgramWithDiagnostics(ctx, dir, name, args...)
	return out, err
}

func runProgramWithDiagnostics(ctx context.Context, dir, name string, args ...string) (string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	cmd := backgroundprocess.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	out := strings.TrimSpace(stdout.String())
	errText := strings.TrimSpace(stderr.String())
	if errText != "" {
		out = strings.TrimSpace(out + "\nstderr:\n" + errText)
	}
	if len(out) > 32000 {
		out = out[:32000] + "\n...[output truncated]"
	}
	return out, errText, err
}
