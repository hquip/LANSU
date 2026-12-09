package cliapp

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	xbai "xbai/agentcore"
	"xbai/llm"
	policy "xbai/permission"
	"xbai/rpc"
	models "xbai/scope"
	session "xbai/session"
	"xbai/tool"
	"xbai/transcript"
)

func (a *App) rpcCommand(f *flags) *cobra.Command {
	var interactiveApproval bool
	cmd := &cobra.Command{
		Use:   "rpc",
		Short: "Run a bidirectional JSONL control server over stdio (prompt, steer, follow_up, abort, branch tree)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runRPC(cmd.Context(), f, interactiveApproval)
		},
	}
	cmd.Flags().BoolVar(&interactiveApproval, "interactive-approval", false, "route tool approvals over JSONL approval_request / approval_response frames instead of local policy")
	return cmd
}

func (a *App) runRPC(ctx context.Context, f *flags, interactiveApproval bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	st, err := a.loadState(f, true)
	if err != nil {
		return err
	}
	if st.mcp != nil {
		defer st.mcp.Close()
	}
	mode, err := policy.ParseMode(st.cfg.Runtime.Approval)
	if err != nil {
		return err
	}
	sessionID := strings.TrimSpace(f.sessionID)
	if sessionID != "" {
		if err := xbai.ValidateSessionID(sessionID); err != nil {
			return fmt.Errorf("--session: %w", err)
		}
	}
	scope := models.Scope{
		ActiveAllowed:   f.active,
		AllowedDomains:  append([]string(nil), f.domains...),
		AllowedURLs:     append([]string(nil), f.urls...),
		ExcludedTargets: append([]string(nil), f.excludedTargets...),
	}
	provider := providerFor(st.cfg.LLM)
	if a.HostRuntime.ModelProviderWrap != nil {
		provider = a.HostRuntime.ModelProviderWrap(provider)
	}
	if a.HostRuntime.ModelProviderObserve != nil {
		provider = a.HostRuntime.ModelProviderObserve(provider)
	}
	reqProvider := llm.WrapRequestProvider(provider)
	maxSteps := f.maxSteps
	if maxSteps <= 0 {
		maxSteps = st.cfg.LLM.MaxSteps
	}
	systemPrompt := buildSystemPrompt(st, "", scope, f.pentestMode, f.codeAuditMode)
	if role := strings.TrimSpace(a.HostRuntime.SystemPrompt); role != "" {
		systemPrompt += "\n\nUser-selected agent role (tool scope and approval rules still apply):\n" + role
	}

	var rpcServer *rpc.Server
	store := transcript.NewStore(st.sessionDir)
	permMode := mode
	if permMode == policy.ModeAuto {
		permMode = policy.ModeTrusted
	}
	opts := session.Options{
		Provider:       reqProvider,
		SystemPrompt:   []string{systemPrompt},
		Tools:          tool.DefaultTools(),
		PermissionMode: permMode,
		NativeHooks:    a.HostRuntime.Hooks,
		MaxTurns:       maxSteps,
		MaxTokens:      st.cfg.LLM.MaxTokens,
		MaxDuration:    f.timeout,
		WorkingDir:     st.root,
		SessionID:      sessionID,
		Transcript:     store,
		NonStreaming:   !st.cfg.LLM.Stream,
		AllowedTools:   append([]string(nil), a.HostRuntime.AllowedTools...),
	}
	if interactiveApproval {
		opts.CanUseTool = func(callCtx context.Context, toolName string, rawArgs json.RawMessage, _ policy.PolicyContext) policy.CheckResult {
			if mode == policy.ModeReadonly {
				return policy.Reject("readonly mode blocks mutating tools")
			}
			if rpcServer == nil {
				return policy.Reject("rpc server not initialized")
			}
			dec, approveErr := rpcServer.Approve(callCtx, policy.ApprovalRequest{
				Tool: toolName,
				Args: string(rawArgs),
			})
			if approveErr != nil {
				return policy.Reject(approveErr.Error())
			}
			if !dec.Allowed {
				return policy.Reject(dec.Reason)
			}
			res := policy.Permit()
			if dec.Arguments != nil {
				res.Arguments = json.RawMessage(*dec.Arguments)
			}
			return res
		}
	}
	sess := session.NewSession(opts)
	if sessionID != "" && sessionExists(st, sessionID) {
		if err := sess.ResumeIfPresent(sessionID); err != nil {
			return fmt.Errorf("resume rpc session %s: %w", sessionID, err)
		}
	}
	defer sess.Close()
	rpcServer = rpc.NewServer(sess, a.In, a.Out)
	return rpcServer.Serve(ctx)
}
