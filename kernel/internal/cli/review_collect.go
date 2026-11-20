package cliapp

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	xbai "xbai/agentcore"
	agentloop "xbai/harness"
	llmprofile "xbai/modelprofile"
	"xbai/review"
	"xbai/sandbox"
	models "xbai/scope"
	skills "xbai/skill"
)

func (a *App) selfReviewCommand(f *flags) *cobra.Command {
	var fix bool
	cmd := &cobra.Command{
		Use:   "self-review [goal]",
		Short: "audit the current workspace; optionally repair findings",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			goal := strings.TrimSpace(strings.Join(args, " "))
			if goal == "" {
				goal = "审查当前工作区的实现，找出有证据支持的问题、遗漏和可验证的质量改进，并给出具体修复建议。"
			}
			if fix {
				f.selfReview = true
				f.noSelfReview = false
				// A single configured review iteration can only report findings;
				// --fix promises a repair and a follow-up audit. Preserve an
				// explicit --review-iterations value, otherwise reserve two rounds.
				if f.reviewIterations <= 0 {
					f.reviewIterations = 2
				}
				if strings.TrimSpace(f.profile) == "" || strings.EqualFold(strings.TrimSpace(f.profile), xbai.CLIProfileReview) {
					f.profile = xbai.CLIProfileCode
				}
				return a.run(cmd.Context(), f, goal, "")
			}
			return a.reviewOnly(cmd.Context(), f, goal)
		},
	}
	cmd.Flags().BoolVar(&fix, "fix", false, "let the main agent repair actionable findings after the audit")
	return cmd
}

func (a *App) reviewOnly(ctx context.Context, f *flags, goal string) error {
	st, err := a.loadState(f, true)
	if err != nil {
		return err
	}
	reviewCfg := llmprofile.Adaptive(st.cfg.ReviewLLM(), &models.Task{Input: goal}, "self_review", goal)
	reviewCfg.Stream = false
	if !reviewCfg.Enabled || strings.TrimSpace(reviewCfg.Model) == "" {
		return a.reviewWithoutModel(ctx, st, f, goal)
	}
	reviewVerify := st.cfg.Runtime.ReviewVerify
	if f.reviewVerify {
		reviewVerify = true
	}
	if f.noReviewVerify {
		reviewVerify = false
	}
	reviewCommands := st.cfg.Runtime.ReviewCommands
	if len(f.reviewCommands) > 0 {
		reviewCommands = append([]string(nil), f.reviewCommands...)
	}
	staticReview := sandbox.Enabled(st.cfg.Runtime.Sandbox) || securityToolMode(st, f)
	if staticReview {
		reviewVerify = false
		reviewCommands = nil
	}
	evidence, err := review.Collect(ctx, review.CollectOptions{
		Root: st.root, Verify: reviewVerify, VerifyCommands: reviewCommands, NoExternalProcesses: sandbox.Enabled(st.cfg.Runtime.Sandbox) || securityToolMode(st, f),
		MaxChecks: 2, CheckTimeout: 5 * time.Minute,
		Timeout: reviewCollectionTimeout(reviewVerify, 5*time.Minute, 2),
	})
	if err != nil {
		return err
	}
	reviewID := newID("audit")
	reviewRegistry := agentloop.NewRegistry()
	if err := xbai.RegisterCLIWorkspaceTools(reviewRegistry, st.root, xbai.CLIProfileReview); err != nil {
		return err
	}
	if staticReview {
		restrictStaticReviewer(reviewRegistry)
	}
	if st.skills != nil {
		for _, tool := range skills.Tools(st.skills) {
			reviewRegistry.Register(tool)
		}
	}
	reviewerOptions := a.HostRuntime
	reviewerOptions.AllowMissingTools = true
	reviewRegistry, err = restrictHostRegistry(reviewRegistry, reviewerOptions)
	if err != nil {
		return err
	}
	readOnlyReviewer := providerFor(reviewCfg)
	if a.HostRuntime.ModelProviderObserve != nil {
		readOnlyReviewer = a.HostRuntime.ModelProviderObserve(readOnlyReviewer)
	}
	reviewResult := xbai.Engine{}.Run(ctx, xbai.Request{
		OperationJournal: f.operationJournal,
		Sandbox:          st.cfg.Runtime.Sandbox, WorkspaceRoot: st.root,
		LLM: reviewCfg, Provider: readOnlyReviewer, Tools: reviewRegistry,
		SystemPrompt: buildReviewSystemPrompt(st, !staticReview), Goal: review.Prompt(goal, "（只读审查，没有主 Agent 执行结果）", evidence),
		Scope: models.Scope{}, MaxSteps: reviewStepsFor(st, f), SessionID: reviewID,
		DataDir: st.dataDir, SessionDir: st.sessionDir, Approver: newReviewApprover(),
		Emit:                 a.reviewStepEmitter(f, 1),
		PrepareToolArguments: a.HostRuntime.PrepareToolArguments,
		BeforeTool:           a.HostRuntime.BeforeTool,
		ToolSpecTransform:    a.HostRuntime.ToolSpecTransform,
	})
	if reviewResult.Err != nil && !errors.Is(reviewResult.Err, agentloop.ErrMaxSteps) {
		reportPath := filepath.Join(st.dataDir, "reviews", reviewID+"-1.json")
		return a.recordReviewFailure(st, goal, reviewID, reviewID, reviewID, 1, evidence, reportPath, f.json, reviewResult.Err)
	}
	report, parseErr := review.Parse(reviewResult.Final)
	report.Iteration = 1
	report.SessionID = reviewID
	report.ParentSessionID = reviewID
	report.RunID = reviewID
	report.Evidence = &evidence
	enforceDiffCheck(&report, evidence)
	enforceVerificationChecks(&report, evidence)
	enforceEvidenceCompleteness(&report, evidence)
	reportPath := filepath.Join(st.dataDir, "reviews", reviewID+"-1.json")
	if err := saveReviewReflection(&report, reportPath, goal, reviewResult.Final, evidence); err != nil {
		fmt.Fprintf(a.Err, "! self-review reflection not saved: %v\n", err)
	}
	if err := review.Save(reportPath, report); err != nil {
		return err
	}
	if err := persistReviewLesson(st, goal, report); err != nil {
		fmt.Fprintf(a.Err, "! self-review memory not saved: %v\n", err)
	}
	a.emitReviewReport(f.json, report, reportPath)
	strictReview := f.strictSelfReview || st.cfg.Runtime.ReviewRequired
	if f.json {
		if err := a.encodeJSON(map[string]any{"type": "self_review_result", "session_id": reviewID, "report": report, "path": reportPath, "error": errorString(parseErr)}); err != nil {
			return err
		}
		if parseErr != nil {
			return parseErr
		}
		if strictReview && !report.Pass {
			return review.ErrUnresolvedFindings
		}
		return nil
	}
	if parseErr != nil {
		return parseErr
	}
	if strictReview && !report.Pass {
		return review.ErrUnresolvedFindings
	}
	return nil
}

func (a *App) reviewWithoutModel(ctx context.Context, st *state, f *flags, goal string) error {
	reviewVerify := st.cfg.Runtime.ReviewVerify
	if f.reviewVerify {
		reviewVerify = true
	}
	if f.noReviewVerify {
		reviewVerify = false
	}
	reviewCommands := st.cfg.Runtime.ReviewCommands
	if len(f.reviewCommands) > 0 {
		reviewCommands = append([]string(nil), f.reviewCommands...)
	}
	staticSecurityReview := securityToolMode(st, f) || sandbox.Enabled(st.cfg.Runtime.Sandbox)
	if staticSecurityReview {
		reviewVerify = false
		reviewCommands = nil
	}
	evidence, err := review.Collect(ctx, review.CollectOptions{
		Root: st.root, Verify: reviewVerify, VerifyCommands: reviewCommands, NoExternalProcesses: sandbox.Enabled(st.cfg.Runtime.Sandbox) || securityToolMode(st, f),
		MaxChecks: 2, CheckTimeout: 5 * time.Minute,
		Timeout: reviewCollectionTimeout(reviewVerify, 5*time.Minute, 2),
	})
	if err != nil {
		return err
	}
	reviewID := newID("audit")
	report := review.DeterministicReport(evidence)
	report.Iteration = 1
	report.SessionID = reviewID
	report.ParentSessionID = reviewID
	report.RunID = reviewID
	report.Evidence = &evidence
	enforceDiffCheck(&report, evidence)
	enforceVerificationChecks(&report, evidence)
	enforceEvidenceCompleteness(&report, evidence)
	reportPath := filepath.Join(st.dataDir, "reviews", reviewID+"-1.json")
	if err := saveReviewReflection(&report, reportPath, goal, "（未调用审查模型）", evidence); err != nil {
		fmt.Fprintf(a.Err, "! self-review reflection not saved: %v\n", err)
	}
	if err := review.Save(reportPath, report); err != nil {
		return err
	}
	if err := persistReviewLesson(st, goal, report); err != nil {
		fmt.Fprintf(a.Err, "! self-review memory not saved: %v\n", err)
	}
	_, _ = xbai.NewEventStore(st.dataDir).Append(xbai.Event{
		ThreadID: reviewID, Type: xbai.EventSelfReview,
		Text: report.Summary, Args: map[string]any{"iteration": 1, "pass": report.Pass, "report": reportPath, "reflection": report.ReflectionPath, "deterministic": true},
	})
	a.emitReviewReport(f.json, report, reportPath)
	if f.json {
		if err := a.encodeJSON(map[string]any{"type": "self_review_result", "session_id": reviewID, "report": report, "path": reportPath, "deterministic": true}); err != nil {
			return err
		}
	}
	if st.cfg.Runtime.ReviewRequired || f.strictSelfReview {
		return review.ErrUnresolvedFindings
	}
	return nil
}

func reviewStepsFor(st *state, f *flags) int {
	steps := 6
	if st != nil && st.cfg != nil && st.cfg.Runtime.ReviewSteps > 0 {
		steps = st.cfg.Runtime.ReviewSteps
	}
	if f != nil && f.reviewSteps > 0 {
		steps = f.reviewSteps
	}
	if steps > 20 {
		steps = 20
	}
	return steps
}

// reviewCollectionTimeout leaves enough wall-clock budget for the bounded
// verification commands that run inside evidence collection. The old default
// (30s) unintentionally cancelled the caller's five-minute checks.
func reviewCollectionTimeout(verify bool, checkTimeout time.Duration, maxChecks int) time.Duration {
	timeout := review.DefaultTimeout
	if !verify {
		return timeout
	}
	if checkTimeout <= 0 || checkTimeout > 10*time.Minute {
		checkTimeout = review.DefaultCheckTimeout
	}
	if maxChecks <= 0 || maxChecks > 10 {
		maxChecks = review.DefaultMaxChecks
	}
	needed := checkTimeout*time.Duration(maxChecks) + 15*time.Second
	if needed > timeout {
		timeout = needed
	}
	return timeout
}
