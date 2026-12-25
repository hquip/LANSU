package session

import (
	"context"
	"fmt"
	"xbai/config"
	"xbai/dispatch"
)

// RuntimeOptions is trusted host configuration, never model-selected execution policy.
type RuntimeOptions struct {
	Observe               func(context.Context, string, *dispatch.Runtime) `json:"-"`
	LeanMode              bool                                             `json:"lean_mode,omitempty"`
	FindingJudge          *bool                                            `json:"finding_judge,omitempty"`
	FindingJudgeProfileID int64                                            `json:"finding_judge_profile_id,omitempty"`
	Subagents             bool                                             `json:"subagents"`
	MaxDepth              int                                              `json:"max_depth"`
	MaxParallel           int                                              `json:"max_parallel"`
	ChildMaxTurns         int                                              `json:"child_max_turns"`
	MaxAgents             int                                              `json:"max_agents"`
	MaxModels             int                                              `json:"max_models"`
	PerEndpoint           int                                              `json:"per_endpoint"`
	Sandbox               config.SandboxConfig                             `json:"sandbox"`
}

// FindingJudgeEnabled reports whether the 1-turn LLM Finding Value Judge is
// enabled at report_finding time (defaults to true when unset).
func (o RuntimeOptions) FindingJudgeEnabled() bool {
	return o.FindingJudge == nil || *o.FindingJudge
}

func DefaultRuntimeOptions() RuntimeOptions {
	judgeOn := true
	return RuntimeOptions{FindingJudge: &judgeOn, Subagents: true, MaxDepth: 2, MaxParallel: 3, ChildMaxTurns: 16, MaxAgents: 8, MaxModels: 8, PerEndpoint: 4, Sandbox: config.SandboxConfig{Backend: "disabled", Network: "none", MemoryMB: 512, TimeoutSeconds: 120}}
}
func (o RuntimeOptions) Validate() error {
	if o.MaxDepth < 1 || o.MaxDepth > 4 || o.MaxParallel < 1 || o.MaxParallel > 8 || o.ChildMaxTurns < 1 || o.ChildMaxTurns > 64 || o.MaxAgents < 1 || o.MaxAgents > 64 || o.MaxModels < 1 || o.MaxModels > 64 || o.PerEndpoint < 1 || o.PerEndpoint > 32 {
		return fmt.Errorf("invalid agent runtime limits")
	}
	if err := config.ValidateSandboxExtendedFields(o.Sandbox); err != nil {
		return err
	}
	if config.NormalizedSandboxProfile(o.Sandbox.Profile) == "host" {
		return nil
	}
	switch o.Sandbox.Backend {
	case "", "disabled":
		return nil
	case "docker", "wsl-docker", "bwrap", "wsl-bwrap", "chroot":
	default:
		return fmt.Errorf("unknown sandbox backend")
	}
	if o.Sandbox.Worker == "" {
		return fmt.Errorf("sandbox worker is required")
	}
	if o.Sandbox.MemoryMB < 64 || o.Sandbox.MemoryMB > 32768 || o.Sandbox.TimeoutSeconds < 1 || o.Sandbox.TimeoutSeconds > 600 {
		return fmt.Errorf("invalid sandbox resource limits")
	}
	isDockerNet := config.IsAllowedDockerSandboxNetwork(o.Sandbox.Network)
	if o.Sandbox.Network != "none" && o.Sandbox.Network != "container" && !isDockerNet {
		return fmt.Errorf("invalid sandbox network")
	}
	if isDockerNet && o.Sandbox.Backend != "docker" && o.Sandbox.Backend != "wsl-docker" {
		return fmt.Errorf("bridge network requires Docker")
	}
	if (o.Sandbox.Backend == "chroot") != (o.Sandbox.Network == "container") {
		return fmt.Errorf("chroot requires explicit container networking")
	}
	return nil
}
func (o RuntimeOptions) Limits() dispatch.Limits {
	return dispatch.Limits{Agents: o.MaxAgents, Models: o.MaxModels, PerEndpoint: o.PerEndpoint, MaxNodes: 4096, Continuous: true}
}

type runtimeResolverKey struct{}
type RuntimeResolver func(context.Context) (RuntimeOptions, error)

func WithRuntimeResolver(ctx context.Context, resolve RuntimeResolver) context.Context {
	return context.WithValue(ctx, runtimeResolverKey{}, resolve)
}
func RuntimeConfiguration(ctx context.Context) (*RuntimeOptions, error) {
	resolve, _ := ctx.Value(runtimeResolverKey{}).(RuntimeResolver)
	if resolve == nil {
		return nil, nil
	}
	cfg, err := resolve(ctx)
	if err != nil {
		return nil, err
	}
	if err = cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}
