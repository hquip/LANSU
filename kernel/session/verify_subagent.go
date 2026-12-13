package session

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"xbai/dispatch"
	"xbai/harness"
	"xbai/hook"
	"xbai/llm"
	"xbai/permission"
	"xbai/tool"
)

// VerificationClaim describes a single candidate vulnerability or finding to be
// independently re-verified inside a clean, minimal-context sub-session
// ("fresh-eye verification") free from exploration confirmation bias.
type VerificationClaim struct {
	Title             string
	Target            string
	Hypothesis        string
	ReproductionSteps string
	ExpectedEvidence  string
}

// VerificationStatus is the structured verdict produced by VerifyFreshEye.
type VerificationStatus string

const (
	VerdictVerified     VerificationStatus = "VERIFIED"
	VerdictRefuted      VerificationStatus = "REFUTED"
	VerdictInconclusive VerificationStatus = "INCONCLUSIVE"
)

// VerificationVerdict captures the clean-context verification result and cost.
type VerificationVerdict struct {
	Status   VerificationStatus `json:"status"`
	Summary  string             `json:"summary"`
	RawText  string             `json:"raw_text"`
	Turns    int                `json:"turns"`
	Usage    llm.TokenUsage     `json:"usage"`
}

// FreshEyeOptions configures VerifyFreshEye execution.
type FreshEyeOptions struct {
	Provider             llm.RequestProvider
	Tools                []tool.Tool
	PipelineAllowedTools []string
	PermissionMode       permission.Mode
	WorkingDir           string
	MaxTurns             int
	MaxDuration          time.Duration
	NonStreaming         bool
	TurnModelOverride    llm.TurnOverride
}

const freshEyeSystemPrompt = `You are an independent, skeptical security verifier running in a clean context with zero prior exploration bias.
Your ONLY job is to independently reproduce the supplied claim using the provided tools and emit a verdict line starting with exactly one of:
- VERDICT: VERIFIED
- VERDICT: REFUTED
- VERDICT: INCONCLUSIVE

Followed by concrete observed evidence (exact HTTP status, response snippet, command output, or file line). Never mark VERIFIED without fresh tool-observed proof in this session.`

// VerifyFreshEye runs an isolated, clean-context sub-session containing ONLY
// the claim + reproduction instructions (never the 60k-token exploration history)
// to confirm or refute a candidate high-severity finding cheaply and accurately.
func VerifyFreshEye(ctx context.Context, opts FreshEyeOptions, claim VerificationClaim) (VerificationVerdict, error) {
	if opts.Provider == nil {
		return VerificationVerdict{}, errors.New("fresh-eye verifier requires a Provider")
	}
	if strings.TrimSpace(claim.Title) == "" && strings.TrimSpace(claim.Hypothesis) == "" {
		return VerificationVerdict{}, errors.New("verification claim is empty")
	}
	maxTurns := opts.MaxTurns
	if maxTurns <= 0 {
		maxTurns = 5
	}
	maxDur := opts.MaxDuration
	if maxDur <= 0 {
		maxDur = 2 * time.Minute
	}
	mode := opts.PermissionMode
	if mode == "" {
		mode = permission.ModeTrusted
	}

	var prompt strings.Builder
	fmt.Fprintf(&prompt, "Independently verify this candidate finding:\n")
	if claim.Title != "" {
		fmt.Fprintf(&prompt, "- Title: %s\n", claim.Title)
	}
	if claim.Target != "" {
		fmt.Fprintf(&prompt, "- Target: %s\n", claim.Target)
	}
	if claim.Hypothesis != "" {
		fmt.Fprintf(&prompt, "- Hypothesis: %s\n", claim.Hypothesis)
	}
	if claim.ReproductionSteps != "" {
		fmt.Fprintf(&prompt, "- Reproduction steps:\n%s\n", claim.ReproductionSteps)
	}
	if claim.ExpectedEvidence != "" {
		fmt.Fprintf(&prompt, "- Expected proof criteria:\n%s\n", claim.ExpectedEvidence)
	}
	prompt.WriteString("\nRe-run the verification directly and report VERDICT: VERIFIED, REFUTED, or INCONCLUSIVE with verbatim evidence.")

	s := NewSession(Options{
		Provider:               opts.Provider,
		SystemPrompt:           []string{freshEyeSystemPrompt},
		Tools:                  opts.Tools,
		PipelineAllowedTools:   opts.PipelineAllowedTools,
		PermissionMode:         mode,
		WorkingDir:             opts.WorkingDir,
		MaxTurns:               maxTurns,
		MaxConcurrency:         4,
		MaxDuration:            maxDur,
		NonStreaming:           opts.NonStreaming,
		TurnModelOverride:      opts.TurnModelOverride,
		DisableBackgroundTasks: true,
	})
	defer s.Close()

	var term *Terminal
	var toolCalls int
	var promptErr error
	verifyCtx := harness.DetachedExecutionContext(ctx)
	_ = dispatch.Suspend(ctx, func() error {
		for ev, err := range s.Prompt(verifyCtx, prompt.String()) {
			if err != nil {
				promptErr = err
				return err
			}
			if ev.ToolResult != nil {
				toolCalls++
			}
			if ev.Terminal != nil {
				term = ev.Terminal
			}
		}
		return nil
	})
	if promptErr != nil {
		return VerificationVerdict{}, promptErr
	}
	if term == nil {
		return VerificationVerdict{Status: VerdictInconclusive, Summary: "verifier produced no terminal output"}, nil
	}
	if term.Err != nil {
		return VerificationVerdict{Status: VerdictInconclusive, RawText: term.Text, Turns: term.Turns, Usage: term.Usage}, term.Err
	}
	status := parseVerdictStatus(term.Text)
	summary := firstNonEmptyVerdictLine(term.Text)
	if status == VerdictVerified && toolCalls == 0 {
		status = VerdictInconclusive
		summary = "verifier returned VERIFIED without executing any verification tool"
	}
	return VerificationVerdict{
		Status:  status,
		Summary: summary,
		RawText: term.Text,
		Turns:   term.Turns,
		Usage:   term.Usage,
	}, nil
}

func parseVerdictStatus(text string) VerificationStatus {
	upper := strings.ToUpper(text)
	for _, line := range strings.Split(upper, "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "VERDICT") {
			continue
		}
		switch {
		case strings.Contains(line, "REFUTED"):
			return VerdictRefuted
		case strings.Contains(line, "VERIFIED"):
			return VerdictVerified
		case strings.Contains(line, "INCONCLUSIVE"):
			return VerdictInconclusive
		}
	}
	return VerdictInconclusive
}

func firstNonEmptyVerdictLine(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			if len(t) > 200 {
				return t[:200] + "..."
			}
			return t
		}
	}
	return ""
}

// NewEvidenceSettleInterceptor wraps an evidence-completeness checker into a
// capability-gated BeforeSettle Interceptor so hosts can enforce fresh-eye or
// artifact proof checks uniformly before any session finalizes.
func NewEvidenceSettleInterceptor(name string, missingChecks func(hook.SettleRequest) []string) hook.Interceptor {
	if strings.TrimSpace(name) == "" {
		name = "evidence-settle-gate"
	}
	return hook.Interceptor{
		Name:         name,
		Capabilities: []hook.Capability{hook.CapSettleGate},
		BeforeSettle: func(_ context.Context, req hook.SettleRequest) hook.SettleDecision {
			if missingChecks == nil {
				return hook.SettleDecision{}
			}
			missing := missingChecks(req)
			if len(missing) == 0 {
				return hook.SettleDecision{}
			}
			return hook.SettleDecision{
				Continue:     true,
				Reason:       "missing required verification evidence",
				InjectPrompt: "Cannot finalize yet — missing required verification evidence:\n- " + strings.Join(missing, "\n- "),
			}
		},
	}
}
