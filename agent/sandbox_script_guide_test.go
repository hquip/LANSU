package agent

import (
	"context"
	"strings"
	"testing"

	session "xbai/session"
)

func TestSandboxScriptProbeGuideReinforcesGates(t *testing.T) {
	for _, proxied := range []bool{true, false} {
		g := sandboxScriptProbeGuide(proxied)
		for _, want := range []string{"URLInScope", "资产闸门", "batch_probe"} {
			if !strings.Contains(g, want) {
				t.Fatalf("proxied=%v: guide missing %q", proxied, want)
			}
		}
	}
}

func TestSandboxScriptProbeGuideFollowsProxyAvailability(t *testing.T) {
	on := sandboxScriptProbeGuide(true)
	if !strings.Contains(on, "走隔离环境注入的 HTTP_PROXY/HTTPS_PROXY") || !strings.Contains(on, "记录代理") {
		t.Fatalf("proxy-injected guide must route script HTTP through the injected proxy:\n%s", on)
	}
	off := sandboxScriptProbeGuide(false)
	if strings.Contains(off, "走隔离环境注入的 HTTP_PROXY") || strings.Contains(off, "走任务记录代理") {
		t.Fatalf("no-proxy guide must not direct scripts to a missing proxy:\n%s", off)
	}
	if !strings.Contains(off, "未向隔离环境注入") || !strings.Contains(off, "capture_status") {
		t.Fatalf("no-proxy guide must state no proxy is injected and how to check:\n%s", off)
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
