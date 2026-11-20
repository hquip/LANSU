// Package embedded exposes the x-bai command runner for desktop hosts.
//
// It deliberately reuses the same cliapp command tree as the x-bai binary,
// but keeps stdin out of the execution path.  Desktop clients can therefore
// run the real agent in-process and receive the JSONL stream through an
// io.Writer without shipping a second executable.
package embedded

import (
	"context"
	"encoding/csv"
	"io"
	"strconv"
	"strings"

	"xbai/hook"
	"xbai/internal/cli"
	"xbai/llm"
	"xbai/permission"
	"xbai/tool"
)

// Params is the non-interactive subset of x-bai's run command used by the
// desktop client.  Empty optional values retain x-bai's normal config.
type Params struct {
	PlanApprove           permission.PlanApprover
	SkillToolGates        map[string][]string
	Hooks                 *hook.Hooks
	AskUser               tool.AskUserFunc
	Task                  string
	Workspace             string
	Config                string
	Profile               string
	Approval              string
	Active                bool
	AllowDomains          []string
	AllowURLs             []string
	ExcludedTargets       []string
	AuthorizationRef      string
	Model                 string
	Provider              string
	BaseURL               string
	APIKey                string
	RequestTimeoutSeconds int // Optional per-model-request timeout; 0 keeps engine configuration.
	Session               string
	RequireResume         bool // Existing-session continuation must never fall back to a fresh conversation.
	MCP                   bool
	LocalTools            bool
	SelfReview            bool
	MaxSteps              int  // 连续作业:模型/工具最大轮数(0=引擎/配置默认)
	NoSkills              bool // 本次运行跳过技能库加载
	Tools                 []HostTool
	Approve               ApprovalHandler
	NoSubagents           bool
	SystemPrompt          string                                // Additional user-selected role, preserving engine scope/policy.
	AllowedTools          []string                              // A non-empty list restricts actual registry names.
	AllowMissingTools     bool                                  // Trusted derived tasks may inherit a restricted subset.
	DisableConfiguredMCP  bool                                  // Desktop hosts mount explicit managed sessions only.
	UserImages            []VisionImage                         // Native multimodal user turn; opt-in, no automatic MCP media.
	ContextSnapshot       func(context.Context) (string, error) // Optional untrusted reference index; refreshed after compaction.
	// VisibleToolNames filters this run's HostTools by name on every model turn.
	// It cannot add tools or replace schemas. Nil preserves normal visibility.
	VisibleToolNames     func(context.Context) ([]string, error)
	PrepareToolArguments func(context.Context, string, string) (string, error)
	BeforeTool           func(context.Context, string, string) (context.Context, error)
	ToolSpecTransform    func(ModelToolSpec) ModelToolSpec
	// ModelProviderWrap decorates this invocation's existing primary transport.
	ModelProviderWrap func(ModelProvider) ModelProvider
	// ModelProviderObserve preserves each selected route, including reviewers.
	ModelProviderObserve func(ModelProvider) ModelProvider
}

// Run executes the real x-bai agent and writes JSONL events to out.  stderr
// remains a separate stream so the host can render diagnostics distinctly.
// The context cancels model/tool execution and is safe to use from a desktop
// Stop button.
func Run(ctx context.Context, p Params, out, errOut io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(p.Task) == "" {
		return &Error{"task is required"}
	}
	if p.RequireResume && strings.TrimSpace(p.Session) == "" {
		return &Error{"required resume session is missing"}
	}
	if err := llm.ValidateChatImages([]llm.ChatMessage{{Role: "user", Content: p.Task, Images: p.UserImages}}); err != nil {
		return err
	}

	args := []string{}
	add := func(flag, value string) {
		if strings.TrimSpace(value) != "" {
			args = append(args, flag, value)
		}
	}
	add("--cwd", p.Workspace)
	add("--config", p.Config)
	approval := strings.TrimSpace(p.Approval)
	if approval == "" {
		// The desktop host has no terminal to answer an interactive prompt.
		// The agent's policy/scope still applies; this only selects the
		// non-interactive approval mode for the host boundary.
		approval = "auto"
	}
	add("--approval", approval)
	add("--profile", p.Profile)
	add("--provider", p.Provider)
	add("--model", p.Model)
	add("--base-url", p.BaseURL)
	add("--api-key", p.APIKey)
	if p.RequestTimeoutSeconds > 0 {
		args = append(args, "--request-timeout-seconds", strconv.Itoa(p.RequestTimeoutSeconds))
	}
	add("--session", p.Session)
	if p.RequireResume {
		args = append(args, "--require-resume")
	}
	args = append(args, "--json")
	if p.Active {
		args = append(args, "--active")
	}
	for _, domain := range p.AllowDomains {
		if strings.TrimSpace(domain) != "" {
			args = append(args, "--allow-domain", stringSliceFlagValue(strings.TrimSpace(domain)))
		}
	}
	for _, url := range p.AllowURLs {
		if strings.TrimSpace(url) != "" {
			args = append(args, "--allow-url", stringSliceFlagValue(strings.TrimSpace(url)))
		}
	}
	for _, target := range p.ExcludedTargets {
		if strings.TrimSpace(target) != "" {
			args = append(args, "--exclude-target", stringSliceFlagValue(strings.TrimSpace(target)))
		}
	}
	add("--authorization-ref", p.AuthorizationRef)
	if p.MCP {
		args = append(args, "--mcp")
	}
	if p.LocalTools {
		args = append(args, "--local-tools")
	}
	if p.MaxSteps > 0 {
		args = append(args, "--max-steps", strconv.Itoa(p.MaxSteps))
	}
	if p.NoSkills {
		args = append(args, "--no-skills")
	}
	if p.NoSubagents {
		args = append(args, "--no-subagents")
	}
	if p.SelfReview {
		args = append(args, "--self-review")
	}
	args = append(args, "run", "--", p.Task)

	cmd := cliapp.NewCommandWithHostOptions(strings.NewReader(""), out, errOut, adaptTools(p.Tools), adaptApproval(p.Approve), cliapp.HostRuntimeOptions{PlanApprove: p.PlanApprove, SkillToolGates: p.SkillToolGates, Hooks: p.Hooks, AskUser: p.AskUser, SystemPrompt: p.SystemPrompt, AllowedTools: append([]string(nil), p.AllowedTools...), AllowMissingTools: p.AllowMissingTools, DisableConfiguredMCP: p.DisableConfiguredMCP, UserImages: llm.CloneVisionImages(p.UserImages), ContextSnapshot: p.ContextSnapshot, VisibleToolNames: p.VisibleToolNames, PrepareToolArguments: p.PrepareToolArguments, BeforeTool: p.BeforeTool, ToolSpecTransform: p.ToolSpecTransform, ModelProviderWrap: p.ModelProviderWrap, ModelProviderObserve: p.ModelProviderObserve})
	cmd.SetArgs(args)
	cmd.SetContext(ctx)
	return cmd.ExecuteContext(ctx)
}

// Error is returned for invalid host-side parameters before x-bai starts.
type Error struct{ Message string }

func (e *Error) Error() string { return e.Message }

// Cobra StringSlice flags use CSV even when repeated. Preserve commas in a
// single URL/query instead of unintentionally creating multiple scope entries.
func stringSliceFlagValue(value string) string {
	var buffer strings.Builder
	writer := csv.NewWriter(&buffer)
	_ = writer.Write([]string{value})
	writer.Flush()
	return strings.TrimSuffix(buffer.String(), "\n")
}
