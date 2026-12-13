package agent

import (
	"context"
	"strings"
	"testing"

	session "xbai/session"
)

func TestSandboxScriptProbeGuideReinforcesGates(t *testing.T) {
	g := sandboxScriptProbeGuide
	if strings.TrimSpace(g) == "" {
		t.Fatal("sandboxScriptProbeGuide must not be empty")
	}
	for _, want := range []string{"URLInScope", "资产闸门", "记录代理", "batch_probe"} {
		if !strings.Contains(g, want) {
			t.Fatalf("sandboxScriptProbeGuide missing %q", want)
		}
	}
}

func TestSandboxExecutionEnabledDetection(t *testing.T) {
	withBackend := func(backend string) context.Context {
		opts := session.DefaultRuntimeOptions()
		opts.Sandbox.Backend = backend
		opts.Sandbox.Worker = "xbai-worker"
		opts.Sandbox.Network = "none"
		return session.WithRuntimeResolver(context.Background(), func(context.Context) (session.RuntimeOptions, error) {
			return opts, nil
		})
	}

	if sandboxExecutionEnabled(context.Background()) {
		t.Fatal("no runtime resolver should report sandbox disabled")
	}
	if sandboxExecutionEnabled(withBackend("disabled")) {
		t.Fatal(`backend "disabled" should report sandbox disabled`)
	}
	if !sandboxExecutionEnabled(withBackend("docker")) {
		t.Fatal(`backend "docker" should report sandbox enabled`)
	}
}
