package agent

import (
	"strings"
	"testing"
)

// TestOpsecPromptWAFAdaptivePolicy pins the WAF/限流 handling policy in the
// OPSEC block: unauthorized / out-of-scope targets and human-verification
// challenge pages are still a hard stop, while a WAF rule block on an
// already-authorized target may adaptively vary request shape and continue.
func TestOpsecPromptWAFAdaptivePolicy(t *testing.T) {
	t.Cleanup(func() { OpsecEnabled = nil; PromptOverride = nil })
	PromptOverride = nil
	OpsecEnabled = func() bool { return true }

	got := renderSystem("worker", "BODY", WorkerVars{})
	if !strings.Contains(got, opsecPromptBlock) {
		t.Fatal("OPSEC block not appended when enabled")
	}

	// Still-stop branch: captcha/human-verification and out-of-scope, plus the
	// invariant that OPSEC never widens the authorized scope.
	for _, want := range []string{"验证码", "立即停止当前方向", "不扩大授权范围"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing hard-stop guidance %q", want)
		}
	}

	// Adaptive-continue branch: only within the authorized scope.
	for _, want := range []string{"已授权范围内", "WAF 规则拦截", "继续当前授权方向", "不得借此扩大授权范围"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing authorized-scope adaptive-continue guidance %q", want)
		}
	}

	// Disabled → the OPSEC block must not leak into the prompt.
	OpsecEnabled = func() bool { return false }
	if strings.Contains(renderSystem("worker", "BODY", WorkerVars{}), opsecPromptBlock) {
		t.Fatal("OPSEC block leaked when disabled")
	}
}
