package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"xbai/scope"
)

func TestProgressGuardUnattendedSelfCorrectionCyclesAndReset(t *testing.T) {
	g := &progressGuard{}
	limit := plannerNoProgressLimitLarge

	// 3 consecutive flat cycles should self-correct cleanly without pausing.
	for cycle := 1; cycle <= maxUnattendedSelfCorrections; cycle++ {
		var tripped bool
		for r := 0; r < limit; r++ {
			tripped = g.observe(0, limit)
		}
		if !tripped {
			t.Fatalf("cycle %d: expected observe to hit limit=%d", cycle, limit)
		}
		gotCycle, hint, ok := g.trySelfCorrect(limit)
		if !ok || gotCycle != cycle || !strings.Contains(hint, "notify_operator") || !strings.Contains(hint, "discover_assets") {
			t.Fatalf("cycle %d: trySelfCorrect=(%d, ok=%v, hint=%q)", cycle, gotCycle, ok, hint)
		}
		if g.misses != 0 || g.substantiveMisses != 0 {
			t.Fatalf("cycle %d: counters not reset (misses=%d, substantive=%d)", cycle, g.misses, g.substantiveMisses)
		}
	}

	// 4th consecutive exhausted cycle with zero progress must return ok=false so
	// the engine finally pauses and notifies the operator.
	if _, _, ok := g.trySelfCorrect(limit); ok {
		t.Fatal("expected 4th consecutive self-correction to stop and allow pause")
	}

	// Any real progress resets selfCorrections back to 0.
	if g.observe(1, limit) {
		t.Fatal("real progress must not trip breaker")
	}
	if g.selfCorrections != 0 {
		t.Fatalf("expected selfCorrections=0 after progress, got %d", g.selfCorrections)
	}
}

func TestOperatorAlertRoutingAndNotifyTool(t *testing.T) {
	if got := defaultOperatorAlertPath(OperatorAlert{TaskID: 5, Kind: "need_account"}); got != "/function/identities?task=5" {
		t.Fatalf("need_account path=%q", got)
	}
	if got := defaultOperatorAlertPath(OperatorAlert{TaskID: 5, Kind: "auth_wait"}); got != "/function/identities?task=5" {
		t.Fatalf("auth_wait path=%q", got)
	}
	if got := defaultOperatorAlertPath(OperatorAlert{TaskID: 5, Kind: "approval_needed"}); got != "/system/intercept/approvals" {
		t.Fatalf("approval_needed path=%q", got)
	}
	if got := defaultOperatorAlertPath(OperatorAlert{TaskID: 5, Kind: "task_paused"}); got != "/function/tasks/detail?id=5" {
		t.Fatalf("task_paused path=%q", got)
	}

	s := &Server{}
	tool := s.notifyOperatorTool()
	if tool.Spec().Name != "notify_operator" {
		t.Fatalf("unexpected tool name %q", tool.Spec().Name)
	}

	// Invalid kind rejected.
	badText, err := tool.Call(context.Background(), `{"kind":"spam","title":"x","detail":"y"}`, scope.Scope{})
	if err == nil && !strings.Contains(badText, "仅支持") {
		t.Fatalf("expected invalid kind error, got text=%q err=%v", badText, err)
	}

	// Valid need_account call succeeds gracefully even with no DB / no channels configured.
	okText, err := tool.Call(context.Background(), `{"kind":"need_account","title":"Google Cloud 需要测试账号","detail":"未授权面已测完，发现登录后项目管理 API 需要普通测试账号","target":"https://console.cloud.google.com"}`, scope.Scope{})
	if err != nil {
		t.Fatalf("expected valid call to succeed, got text=%q err=%v", okText, err)
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(okText), &payload); err != nil {
		t.Fatalf("invalid json response: %v (%s)", err, okText)
	}
	if payload["ok"] != true || payload["kind"] != "need_account" {
		t.Fatalf("unexpected payload: %+v", payload)
	}
}
