package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"lansu/agent"
	"lansu/db"
	"xbai/harness"
	"xbai/llm"
	"xbai/session"
	actool "xbai/tool"
)

func TestServerConversationControlQueueLifecycleAndStopClearsQueues(t *testing.T) {
	s := &Server{
		ctx:        context.Background(),
		chatBusy:   map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{},
	}
	busyKey := s.convBusyKey(42)

	// conversationRunContext lazily allocates and attaches ControlQueue to ctx
	runCtx, cancel := s.conversationRunContext(42, busyKey)
	defer cancel(nil)

	ctrl := agent.SessionControlFrom(runCtx)
	if ctrl == nil {
		t.Fatalf("expected ControlQueue attached to conversation run context")
	}

	// Simulate busy conversation enqueuing steer and follow-up messages
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	gotCtrl := s.ensureChatControlLocked(busyKey)
	if gotCtrl != ctrl {
		s.chatMu.Unlock()
		t.Fatalf("expected ensureChatControlLocked to reuse active run ControlQueue")
	}
	gotCtrl.Steer("pivot to auth endpoint")
	gotCtrl.FollowUp("summarize findings")
	snap := s.chatControlSnapshotLocked(busyKey)
	s.chatMu.Unlock()

	if len(snap.PendingSteer) != 1 || snap.PendingSteer[0] != "pivot to auth endpoint" {
		t.Fatalf("unexpected pending steer snapshot: %+v", snap)
	}
	if len(snap.PendingFollowUp) != 1 || snap.PendingFollowUp[0] != "summarize findings" {
		t.Fatalf("unexpected pending follow-up snapshot: %+v", snap)
	}

	// Drain steer first, then follow-up (matching runConversationTurn defer behavior)
	if drained := ctrl.DrainSteer(harness.DeliveryAll); len(drained) != 1 || drained[0] != "pivot to auth endpoint" {
		t.Fatalf("unexpected drained steer: %+v", drained)
	}
	if drained := ctrl.DrainFollowUp(harness.DeliveryOneAtATime); len(drained) != 1 || drained[0] != "summarize findings" {
		t.Fatalf("unexpected drained follow-up: %+v", drained)
	}

	// Re-queue and simulate manual stop: Clear + Abort empties queues cleanly
	ctrl.Steer("cancel me")
	ctrl.FollowUp("cancel me too")
	ctrl.Clear()
	ctrl.Abort("chat_stopped_by_user")
	if ps, pf := ctrl.Pending(); ps != 0 || pf != 0 {
		t.Fatalf("expected empty queues after stop, got steer=%d followUp=%d", ps, pf)
	}
}

func makeStubHostTool(name string) actool.Tool {
	return actool.Define(actool.Definition{
		Name:   name,
		Schema: map[string]any{"type": "object"},
		Execute: func(context.Context, json.RawMessage, *actool.ExecutionContext) (actool.Result, error) {
			return actool.Text("ok"), nil
		},
	})
}

func TestAutoDeferredBuiltinHostToolsAndAuxNilSafety(t *testing.T) {
	tools := []actool.Tool{
		makeStubHostTool("http_request"),
		makeStubHostTool("wxapkg_unpack"),
		makeStubHostTool("android_decompile"),
		makeStubHostTool("commit_intel_scan"),
		makeStubHostTool("archive_extract"),
		makeStubHostTool("repeater_send"),
		makeStubHostTool("bucket_probe"),
		makeStubHostTool("cloud_credential_audit"),
		makeStubHostTool("controlplane_audit"),
		makeStubHostTool("query_memory"),
	}

	want := []string{
		"wxapkg_unpack",
		"android_decompile",
		"commit_intel_scan",
		"archive_extract",
		"repeater_send",
		"bucket_probe",
		"cloud_credential_audit",
		"controlplane_audit",
	}

	for _, role := range []string{"chat", "pentest", "worker", "planner", "mainagent"} {
		got := autoDeferredBuiltinHostTools(role, tools)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("role %q: got %v, want %v", role, got, want)
		}
	}

	for _, specialist := range []string{"android_analyst", "wxapkg_analyst", "js_analyst", "custom_role"} {
		if got := autoDeferredBuiltinHostTools(specialist, tools); len(got) != 0 {
			t.Fatalf("specialist %q should not auto-defer specialty tools, got %v", specialist, got)
		}
	}

	autoTools := []actool.Tool{
		makeStubHostTool("Skill"),
		makeStubHostTool("list_tasks"),
		makeStubHostTool("start_agent_task"),
		makeStubHostTool("create_skill"),
		makeStubHostTool("create_mcp"),
		makeStubHostTool("get_task_worker_trace"),
		makeStubHostTool("update_finding_report"),
	}
	gotAuto := autoDeferredBuiltinHostTools("auto", autoTools)
	wantAuto := []string{"create_skill", "create_mcp", "get_task_worker_trace", "update_finding_report"}
	if !reflect.DeepEqual(gotAuto, wantAuto) {
		t.Fatalf("auto deferred tools: got %v, want %v", gotAuto, wantAuto)
	}

	var nilServer *Server
	if id := nilServer.auxLLMProfileID(); id != nil {
		t.Fatalf("expected nil aux profile on nil server, got %v", *id)
	}
	if p, model, ok := nilServer.auxProvider(); ok || p != nil || model != "" {
		t.Fatalf("expected false auxProvider on nil server, got (%v, %q, %v)", p, model, ok)
	}
	emptyServer := &Server{}
	if p, model, ok := emptyServer.auxProvider(); ok || p != nil || model != "" {
		t.Fatalf("expected false auxProvider on empty server, got (%v, %q, %v)", p, model, ok)
	}
}

func TestExecutorSteerCapabilitiesAndBudgetErrorNoOuterRetry(t *testing.T) {
	noDB := &Server{}
	if !noDB.supportsMidRunSteer("chat") || !noDB.supportsMidRunSteer("pentest") || !noDB.supportsMidRunSteer("auto") {
		t.Fatalf("expected native xbai executors to support mid-run steer")
	}
	if noDB.supportsMidRunSteer("claude_sdk") || noDB.supportsMidRunSteer("c2_agent") {
		t.Fatalf("expected claude_sdk and c2_agent to report mid-run steer unsupported")
	}

	budgetErr := &harness.ContextBudgetError{
		Breakdown: harness.ContextBudgetBreakdown{
			Model:           "tiny-10k",
			WindowTokens:    10000,
			OutputReserve:   4096,
			ThresholdTokens: 5404,
			EstimatedTotal:  7200,
		},
	}
	if retryableWorkerModelError(session.ReasonModelError, budgetErr) {
		t.Fatalf("deterministic context budget error must NOT trigger outer worker retries")
	}
	if isRetryableStreamError(budgetErr) {
		t.Fatalf("deterministic context budget error must NOT trigger task_llm retries")
	}
	wrapped := llm.FinalModelFailure(budgetErr)
	if intentInfraRequeueable(session.ReasonModelError, wrapped) {
		t.Fatalf("deterministic context budget error must NOT requeue the intent")
	}
	if got := intentLLMBlockedReason(session.ReasonModelError, wrapped); got != db.IntentBlockedContextBudget {
		t.Fatalf("context budget error blocked reason = %q, want %q", got, db.IntentBlockedContextBudget)
	}
	transient := errors.New("model HTTP 503: upstream unavailable")
	if !intentInfraRequeueable(session.ReasonModelError, transient) {
		t.Fatalf("transient upstream failures must still requeue")
	}
	if got := intentLLMBlockedReason(session.ReasonModelError, transient); got != db.IntentBlockedLLMInfra {
		t.Fatalf("transient blocked reason = %q, want %q", got, db.IntentBlockedLLMInfra)
	}

	// Verify chatSwitching flag is cleanly distinct from chatBusy and does not mark running.
	s := &Server{
		ctx:           context.Background(),
		chatBusy:      map[string]bool{},
		chatSwitching: map[string]bool{"conv-7": true},
	}
	if s.chatBusy["conv-7"] {
		t.Fatalf("branch switching must never set chatBusy")
	}
	// Smoke check 409 formatting helper doesn't panic.
	rec := httptest.NewRecorder()
	rec.Header().Set("Retry-After", "2")
	writeErr(rec, http.StatusConflict, "会话正在切换分支，请稍后重试")
	if rec.Code != http.StatusConflict || rec.Header().Get("Retry-After") != "2" || !strings.Contains(rec.Body.String(), "切换分支") {
		t.Fatalf("unexpected 409 switching response: code=%d header=%q body=%q", rec.Code, rec.Header().Get("Retry-After"), rec.Body.String())
	}
}
