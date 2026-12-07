package cliapp

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"xbai/acceptance"
	xbai "xbai/agentcore"
	"xbai/dispatch"
	"xbai/llm"
	policy "xbai/permission"
	pentestplan "xbai/plan"
	securityreport "xbai/report"
	models "xbai/scope"
)

func (a *App) run(ctx context.Context, f *flags, prompt, resumeID string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	f.streamTurnOpen = false
	f.streamedFinal = false
	a.ensureVerbosePref(f)
	if sessionID := strings.TrimSpace(f.sessionID); sessionID != "" {
		if err := xbai.ValidateSessionID(sessionID); err != nil {
			return fmt.Errorf("--session: %w", err)
		}
		f.sessionID = sessionID
	}
	if f.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, f.timeout)
		defer cancel()
	}
	fmt.Fprintln(a.Err, "! runtime: 正在准备工作区配置")
	st, err := a.loadState(f, true)
	if err != nil {
		return err
	}
	if st.mcp != nil {
		defer st.mcp.Close()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	resumeID, err = prepareRunResume(st, f, resumeID)
	if err != nil {
		return err
	}
	mode, err := policy.ParseMode(st.cfg.Runtime.Approval)
	if err != nil {
		return err
	}
	sessionID := strings.TrimSpace(resumeID)
	if sessionID == "" {
		sessionID = strings.TrimSpace(f.sessionID)
	}
	if sessionID == "" {
		sessionID = newID("session")
	}
	scope := models.Scope{
		ActiveAllowed: f.active, AllowedDomains: append([]string(nil), f.domains...),
		AllowedURLs: append([]string(nil), f.urls...), ExcludedTargets: append([]string(nil), f.excludedTargets...),
	}
	strictPentest := f.pentestMode || strings.EqualFold(st.cfg.Runtime.ToolProfile, xbai.CLIProfilePentest) && (len(f.domains) > 0 || len(f.urls) > 0 || strings.TrimSpace(f.authorizationRef) != "")
	f.pentestMode = strictPentest
	if strictPentest {
		snapshot := pentestplan.ScopeSnapshot{
			AllowedDomains: append([]string(nil), f.domains...), AllowedURLs: append([]string(nil), f.urls...),
			ExcludedTargets: append([]string(nil), f.excludedTargets...), ActiveTesting: f.active,
			AuthorizationRef: strings.TrimSpace(f.authorizationRef),
		}
		if _, err := pentestplan.NewStore(filepath.Join(st.dataDir, "pentest_plans")).Initialize(sessionID, snapshot); err != nil {
			return fmt.Errorf("initialize pentest coverage plan: %w", err)
		}
	}
	// Runtime/evidence tools are registered before Engine.Run. Give them the
	// final task id now so pentest evidence cannot drift into an empty thread.
	f.sessionID = sessionID
	approvalInput := a.In
	if a.approvalIn != nil {
		approvalInput = a.approvalIn
	}
	var approver policy.Approver = policy.NewTerminalApprover(mode, approvalInput, a.Err)
	if a.HostApprover != nil {
		base := approver
		approver = policy.ApproverFunc(func(ctx context.Context, request policy.ApprovalRequest) (policy.Decision, error) {
			if mode == policy.ModeReadonly {
				decision, err := base.Approve(ctx, request)
				if err != nil || !decision.Allowed {
					return decision, err
				}
			}
			return a.HostApprover.Approve(ctx, request)
		})
	}
	if controller, ok := ctx.Value(chatOperationContextKey{}).(*chatOperationController); ok && controller != nil && controller.input != nil && controller.input.available() {
		approver = newInteractiveChatApprover(mode, controller.input, controller.interrupt, controller.watch, a.Err)
	}
	fmt.Fprintln(a.Err, "! runtime: 正在准备任务工具")
	reg, err := a.buildRegistry(ctx, st, f, approver)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	selfReviewRequested := selfReviewEnabled(st, f)
	if selfReviewRequested && strings.TrimSpace(resumeID) == "" {
		fmt.Fprintln(a.Err, "! runtime: 正在采集工作区审查快照")
	}
	baseline, baselineErr := captureRunBaseline(ctx, st.root, selfReviewRequested, resumeID)
	if baselineErr != nil {
		if errors.Is(baselineErr, context.Canceled) || errors.Is(baselineErr, context.DeadlineExceeded) {
			return baselineErr
		}
		fmt.Fprintf(a.Err, "! self-review baseline unavailable: %v\n", baselineErr)
	}
	if st.cfg.LLM.Routing != nil {
		ctx = llm.WithCostBudget(ctx, st.cfg.LLM.Routing.MaxCostUSD)
	}
	provider := providerFor(st.cfg.LLM)
	if a.HostRuntime.ModelProviderWrap != nil {
		provider = a.HostRuntime.ModelProviderWrap(provider)
	}
	if a.HostRuntime.ModelProviderObserve != nil {
		provider = a.HostRuntime.ModelProviderObserve(provider)
	}
	maxSteps := f.maxSteps
	if maxSteps <= 0 {
		maxSteps = st.cfg.LLM.MaxSteps
	}
	systemPrompt := buildSystemPrompt(st, prompt, scope, strictPentest, f.codeAuditMode)
	if role := strings.TrimSpace(a.HostRuntime.SystemPrompt); role != "" {
		systemPrompt += "\n\nUser-selected agent role (tool scope and approval rules still apply):\n" + role
	}
	// Fix the gauge's budget before the run so mid-run compaction notices can
	// report percentages against the same limit the runner is enforcing.
	a.contextLimitChars = contextBudget(st)
	runStart := time.Now()
	if a.interactiveTTY && !f.json {
		// Show a live running-status region so a non-streaming turn is not a
		// silent wait. On a real terminal this is the full-height footer (working
		// line + input frame + status bar) pinned to the bottom so process/answer
		// output scrolls above it; it degrades to the single-line spinner when the
		// footer cannot install. Both share spinnerMu with the emitter so a
		// repaint never interleaves with output. The hint names Esc only when this
		// run has a working Esc watcher (a real console); otherwise Ctrl+C is the
		// sole interrupt.
		hint := "Ctrl+C 中断"
		if ctrl, ok := ctx.Value(chatOperationContextKey{}).(*chatOperationController); ok && ctrl != nil && ctrl.watch.supported() {
			hint = "Esc 或 Ctrl+C 中断"
		}
		a.startRunStatus(runStart, hint)
		defer a.stopRunStatus()
	}
	fmt.Fprintln(a.Err, "! runtime: 开始模型请求")
	criteria := acceptance.Spec{}
	if f.taskAcceptance != nil {
		criteria = *f.taskAcceptance
	}
	result := xbai.Engine{}.Run(ctx, xbai.Request{
		Acceptance:        criteria,
		AcceptanceChecks:  st.cfg.Runtime.AcceptanceChecks,
		OperationJournal:  f.operationJournal,
		DispatchLimits:    dispatch.Limits{Agents: st.cfg.Runtime.MaxActiveAgents, Models: st.cfg.Runtime.MaxModelConcurrency, PerEndpoint: st.cfg.Runtime.ModelEndpointConcurrency, RequestsPerMinute: st.cfg.Runtime.ModelRequestsPerMinute, MaxNodes: st.cfg.Runtime.MaxAgentNodes},
		SubagentWorkspace: st.cfg.Runtime.SubagentWorkspace, ToolProfile: st.cfg.Runtime.ToolProfile,
		Sandbox: st.cfg.Runtime.Sandbox, WorkspaceRoot: st.root,
		PlanningEnabled: st.cfg.Runtime.PlanningEnabled, StartInPlan: st.cfg.Runtime.StartInPlan, PlanApprove: a.planHandler(f),
		SubagentRoles: st.cfg.Runtime.SubagentRoles, SkillToolGates: a.skillGates(st), OutputRecoveryTurns: st.cfg.Runtime.OutputRecoveryTurns,
		ProcessMemoryMB: st.cfg.Runtime.ProcessMemoryMB, ContextBackend: st.cfg.Runtime.ContextBackend, Web: st.cfg.Web,
		AllowedTools: append([]string(nil), a.HostRuntime.AllowedTools...),
		Hooks:        a.HostRuntime.Hooks, AskUser: a.questionHandler(f),
		MaxModelCalls: st.cfg.Runtime.MaxModelCalls, MaxTotalTokens: st.cfg.Runtime.MaxTotalTokens,
		TaskTimeout: time.Duration(st.cfg.Runtime.TaskTimeoutSeconds) * time.Second, MaxParallelSubagents: st.cfg.Runtime.MaxParallelSubagents,
		DeferredToolNames:  append([]string(nil), st.cfg.Runtime.DeferredTools...),
		SettlementTurns:    st.cfg.Runtime.SettlementTurns,
		StreamRules:        cliStreamRules(st.cfg.Runtime.StreamRules),
		MaxStreamRollbacks: st.cfg.Runtime.MaxStreamRollbacks,
		LLM:                st.cfg.LLM, Provider: provider, Tools: reg,
		SystemPrompt: systemPrompt, Goal: prompt,
		Scope: scope, MaxSteps: maxSteps,
		SessionID: sessionID, ResumeSessionID: resumeID,
		Purpose: securityRunPurpose(f),
		DataDir: st.dataDir, SessionDir: st.sessionDir,
		Approver: approver, Emit: a.stepEmitter(f),
		UserImages:           llm.CloneVisionImages(a.HostRuntime.UserImages),
		ContextSnapshot:      a.HostRuntime.ContextSnapshot,
		VisibleToolNames:     a.hostVisibleToolNames(reg),
		PrepareToolArguments: a.HostRuntime.PrepareToolArguments,
		BeforeTool:           a.HostRuntime.BeforeTool,
		ToolSpecTransform:    a.HostRuntime.ToolSpecTransform,
		Subagents:            st.cfg.Runtime.Subagents,
		SubagentMaxDepth:     st.cfg.Runtime.SubagentMaxDepth,
		Telemetry:            st.cfg.Runtime.Telemetry,
	})
	// Tear down the running-status region before any result/review output so the
	// footer's scroll region is reset and the "working…" line does not linger
	// above a finished turn. The deferred stopRunStatus still covers early returns.
	a.stopRunStatus()
	a.recordRunMetrics(result.Metrics)
	a.lastFinal = result.Final
	a.lastVerification = result.Verification
	a.noteContextUsage(st, result)
	if result.Skipped {
		return errors.New("LLM is disabled or incomplete; set llm.enabled=true and model (x-bai supports 40 Pi providers plus Ollama; use `x-bai providers` for endpoints and credentials)")
	}
	var reviewErr error
	// Error and telemetry steps also exist when the very first model request
	// fails. They are not a completed task to review or audit for coverage.
	finalizationReady := runReadyForFinalization(result.Err)
	reviewAttempted := finalizationReady && selfReviewRequested
	if reviewAttempted {
		result, reviewErr = a.runSelfReview(ctx, st, f, prompt, scope, provider, reg, approver, result, baseline)
		// Review findings or a failed reviewer do not erase completed task work.
		// A failed repair replaces the primary run, so it still defers finalization.
		finalizationReady = runReadyForFinalization(result.Err)
		if reviewErr != nil {
			fmt.Fprintf(a.Err, "! self-review: %v\n", reviewErr)
			if st.cfg.Runtime.ReviewRequired {
				result.Err = errors.Join(result.Err, reviewErr)
			}
		}
	}
	a.lastFinal = result.Final
	a.lastVerification = result.Verification
	var pentestResult *pentestRunArtifacts
	pentestIncomplete := false
	if finalizationReady && strictPentest {
		artifacts, pentestErr := finalizePentestRun(st, result, scope)
		pentestResult = &artifacts
		if errors.Is(pentestErr, errPentestCoverageIncomplete) {
			pentestIncomplete = true
			result.Final = incompletePentestFinal(result.Final, artifacts.Gate)
		}
		if pentestErr != nil {
			result.Err = errors.Join(result.Err, pentestErr)
		}
	}
	var codeAuditReport *securityreport.SavedPaths
	if finalizationReady && f.codeAuditMode {
		paths, reportErr := finalizeCodeAuditRun(st, result)
		codeAuditReport = &paths
		if reportErr != nil {
			result.Err = errors.Join(result.Err, reportErr)
		}
	}
	if f.json {
		payload := map[string]any{"type": "result", "session_id": result.SessionID, "planning": result.Planning, "acceptance": result.Verification, "final": result.Final, "error": errorString(result.Err)}
		if reviewAttempted {
			reviews := readReviews(st.dataDir, result.SessionID)
			if len(reviews) > 0 {
				payload["self_review"] = reviews[len(reviews)-1]
			}
			if reviewErr != nil {
				payload["self_review_error"] = reviewErr.Error()
			}
		}
		if pentestResult != nil {
			payload["pentest"] = pentestResult
		}
		if codeAuditReport != nil {
			payload["security_report"] = codeAuditReport
		}
		if err := a.encodeJSON(payload); err != nil {
			return err
		}
	} else if f.streamedFinal {
		if pentestIncomplete {
			fmt.Fprintf(a.Out, "\n\n[host gate] penetration test incomplete; unresolved issues=%d\n", len(pentestResult.Gate.Issues))
		}
		fmt.Fprintf(a.Out, "\n[session %s]\n", result.SessionID)
	} else {
		fmt.Fprintf(a.Out, "\n● %s\n\n[session %s]\n", strings.TrimSpace(result.Final), result.SessionID)
	}
	if !f.json {
		// A light completion line closes the turn like the reference CLI: how
		// long the turn took and the wall-clock time it finished.
		completion := fmt.Sprintf("※ 用时 %s · 完成 %s\n", formatRunDuration(time.Since(runStart)), time.Now().Format("15:04"))
		if a.interactiveTTY {
			// On a real terminal the input frame ReadLine paints next lives on
			// stdout. Keep this line on stdout too so the whole turn tail is one
			// ordered stream: split across stdout/stderr, a ConPTY can interleave
			// the stderr status line over the freshly painted (still empty) frame,
			// leaving it invisible until the next keystroke repaints it.
			fmt.Fprint(a.Out, completion)
		} else {
			// Redirected/piped: keep it on the status stream so piped stdout
			// stays just the answer.
			fmt.Fprint(a.Err, completion)
		}
	}
	if !f.json && pentestResult != nil {
		fmt.Fprintf(a.Out, "[pentest gate] complete=%v issues=%d\n", pentestResult.Gate.Complete, len(pentestResult.Gate.Issues))
		if pentestResult.Report.JSON != "" {
			fmt.Fprintf(a.Out, "[security report] %s\n[security report markdown] %s\n", pentestResult.Report.JSON, pentestResult.Report.Markdown)
		}
	}
	if !f.json && codeAuditReport != nil && codeAuditReport.JSON != "" {
		fmt.Fprintf(a.Out, "[security code audit] %s\n[security code audit markdown] %s\n", codeAuditReport.JSON, codeAuditReport.Markdown)
	}
	return result.Err
}
