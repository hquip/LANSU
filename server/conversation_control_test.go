package server

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"lansu/agent"
	"xbai/harness"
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
