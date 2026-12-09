package server

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"lansu/agent"
	"lansu/db"
	"xbai/harness"
	"xbai/llm"
	"xbai/transcript"
)

type stubHTTPReqProvider struct {
	onComplete func(ctx context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error)
}

func (p stubHTTPReqProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	if p.onComplete != nil {
		return p.onComplete(ctx, req)
	}
	return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("summary bullet")}), "end_turn", llm.TokenUsage{}, nil
}

func (p stubHTTPReqProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop, u, err := p.Complete(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: msg.Text()}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop, Usage: u}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

type faultInjectControlStore struct {
	mu      sync.Mutex
	loadErr error
	saveErr error
	blockCh chan struct{}
	entered chan struct{}
	steer   []string
	follow  []string
}

func (s *faultInjectControlStore) Load() ([]string, []string, error) {
	return s.LoadContext(context.Background())
}

func (s *faultInjectControlStore) LoadContext(ctx context.Context) ([]string, []string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return nil, nil, s.loadErr
	}
	return append([]string(nil), s.steer...), append([]string(nil), s.follow...), nil
}

func (s *faultInjectControlStore) Save(steer, followUp []string) error {
	return s.SaveContext(context.Background(), steer, followUp)
}

func (s *faultInjectControlStore) SaveContext(ctx context.Context, steer, followUp []string) error {
	if s.entered != nil {
		select {
		case s.entered <- struct{}{}:
		default:
		}
	}
	if s.blockCh != nil {
		select {
		case <-s.blockCh:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.saveErr != nil {
		return s.saveErr
	}
	s.steer = append([]string(nil), steer...)
	s.follow = append([]string(nil), followUp...)
	return nil
}

func newZeroDBChatTestServer(t *testing.T) *Server {
	t.Helper()
	dir := t.TempDir()
	prov := stubHTTPReqProvider{}
	ca := agent.NewChatAgent(prov, "test-model", dir, nil, 64000)
	return &Server{
		m:             &Manager{dir: dir},
		ctx:           context.Background(),
		chatAgent:     ca,
		chatBusy:      map[string]bool{},
		chatSwitching: map[string]bool{},
		chatCancel:    map[string]context.CancelCauseFunc{},
		chatControl:   map[string]*harness.ControlQueue{},
	}
}

func TestHTTPConcurrentBranchSwitchRejectsSendWith409(t *testing.T) {
	s := newZeroDBChatTestServer(t)
	conv := &db.Conversation{ID: 101, AgentKey: "chat"}
	busyKey := s.convBusyKey(conv.ID)

	// Seed a real transcript with one turn so switching to root triggers summary.
	tx := transcript.NewConversationStore(filepath.Join(s.m.dir, "transcripts"))
	w := tx.Writer(busyKey, "", "")
	if err := w.Checkpoint([]llm.ChatMessage{
		llm.UserText("old prompt"),
		{Role: llm.RoleAssistant, Content: "old reply"},
	}); err != nil {
		t.Fatal(err)
	}

	enteredSummary := make(chan struct{}, 1)
	releaseSummary := make(chan struct{})
	s.auxProviderOverride = func() (llm.RequestProvider, string, bool) {
		return stubHTTPReqProvider{
			onComplete: func(ctx context.Context, _ llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
				enteredSummary <- struct{}{}
				<-releaseSummary
				return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("- abandoned old prompt")}), "end_turn", llm.TokenUsage{}, nil
			},
		}, "aux-fast", true
	}

	switchDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, "/api/conversations/101/branches/switch", strings.NewReader(`{"target_entry_id":"","summarize":true,"label":"retry"}`))
		rec := httptest.NewRecorder()
		s.serveSwitchConversationBranch(rec, req, nil, conv)
		switchDone <- rec
	}()

	select {
	case <-enteredSummary:
	case <-time.After(3 * time.Second):
		t.Fatal("branch switch did not enter summary phase")
	}

	// While branch switch is in flight, chatBusy MUST stay false and concurrent POST /messages MUST get 409 + Retry-After.
	s.chatMu.Lock()
	isBusy := s.chatBusy[busyKey]
	isSwitching := s.chatSwitching[busyKey]
	s.chatMu.Unlock()
	if isBusy || !isSwitching {
		t.Fatalf("expected chatBusy=false chatSwitching=true during switch, got busy=%v switching=%v", isBusy, isSwitching)
	}

	sendReq := httptest.NewRequest(http.MethodPost, "/api/conversations/101/messages", strings.NewReader(`{"message":"concurrent message"}`))
	sendRec := httptest.NewRecorder()
	s.serveConversationMessage(sendRec, sendReq, nil, conv, "")
	if sendRec.Code != http.StatusConflict || sendRec.Header().Get("Retry-After") != "2" {
		t.Fatalf("expected 409 + Retry-After during branch switch, got code=%d header=%q body=%s",
			sendRec.Code, sendRec.Header().Get("Retry-After"), sendRec.Body.String())
	}

	// Ensure NO message was stranded in ControlQueue.
	s.chatMu.Lock()
	ctrl := s.chatControl[busyKey]
	s.chatMu.Unlock()
	if ctrl != nil {
		if ps, pf := ctrl.Pending(); ps != 0 || pf != 0 {
			t.Fatalf("expected zero stranded messages during switch, got steer=%d follow=%d", ps, pf)
		}
	}

	close(releaseSummary)
	swRec := <-switchDone
	if swRec.Code != http.StatusOK {
		t.Fatalf("expected branch switch 200, got %d: %s", swRec.Code, swRec.Body.String())
	}
	var payload struct {
		MessageCount          int `json:"message_count"`
		ActiveMessagesPreview []struct {
			Role    string `json:"role"`
			Preview string `json:"preview"`
		} `json:"active_messages_preview"`
	}
	if err := json.Unmarshal(swRec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode switch response: %v", err)
	}
	if payload.MessageCount != 1 || len(payload.ActiveMessagesPreview) != 1 || strings.Contains(payload.ActiveMessagesPreview[0].Preview, "old prompt") {
		t.Fatalf("root-with-summary leaked old branch or missed preview: %+v", payload)
	}
}

func TestHTTPCorruptTranscriptReturns500AndMidToolNodeReturns400(t *testing.T) {
	s := newZeroDBChatTestServer(t)

	// 1) Missing transcript: GET -> 200 empty, POST switch -> 404.
	cMissing := &db.Conversation{ID: 201, AgentKey: "chat"}
	recGet := httptest.NewRecorder()
	s.serveConversationBranches(recGet, httptest.NewRequest(http.MethodGet, "/", nil), cMissing)
	if recGet.Code != http.StatusOK {
		t.Fatalf("missing transcript GET expected 200, got %d", recGet.Code)
	}
	recSw := httptest.NewRecorder()
	s.serveSwitchConversationBranch(recSw, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"target_entry_id":""}`)), nil, cMissing)
	if recSw.Code != http.StatusNotFound {
		t.Fatalf("missing transcript POST expected 404, got %d", recSw.Code)
	}

	// 2) Corrupt JSONL transcript: BOTH GET and POST MUST return 500 (never masked as 200/404).
	cCorrupt := &db.Conversation{ID: 202, AgentKey: "chat"}
	txDir := filepath.Join(s.m.dir, "transcripts")
	if err := os.MkdirAll(txDir, 0o700); err != nil {
		t.Fatal(err)
	}
	corruptPath := filepath.Join(txDir, "session-"+s.convBusyKey(cCorrupt.ID)+".jsonl")
	if err := os.WriteFile(corruptPath, []byte("{broken json line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	recGet = httptest.NewRecorder()
	s.serveConversationBranches(recGet, httptest.NewRequest(http.MethodGet, "/", nil), cCorrupt)
	if recGet.Code != http.StatusInternalServerError {
		t.Fatalf("corrupt transcript GET expected 500, got %d: %s", recGet.Code, recGet.Body.String())
	}
	recSw = httptest.NewRecorder()
	s.serveSwitchConversationBranch(recSw, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"target_entry_id":""}`)), nil, cCorrupt)
	if recSw.Code != http.StatusInternalServerError {
		t.Fatalf("corrupt transcript POST expected 500, got %d: %s", recSw.Code, recSw.Body.String())
	}

	// 3) Unsafe mid-tool-exchange node: GET marks safe=false, POST switch returns 400.
	cTool := &db.Conversation{ID: 203, AgentKey: "chat"}
	tx := transcript.NewConversationStore(txDir)
	w := tx.Writer(s.convBusyKey(cTool.ID), "", "")
	if err := w.Checkpoint([]llm.ChatMessage{
		llm.UserText("inspect"),
		{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{{ID: "tc1", Name: "Read", Arguments: `{"path":"a"}`}}},
		{Role: llm.RoleTool, ToolCallID: "tc1", Content: "body"},
		{Role: llm.RoleAssistant, Content: "done"},
	}); err != nil {
		t.Fatal(err)
	}
	recGet = httptest.NewRecorder()
	s.serveConversationBranches(recGet, httptest.NewRequest(http.MethodGet, "/", nil), cTool)
	if recGet.Code != http.StatusOK {
		t.Fatalf("GET branches failed: %d %s", recGet.Code, recGet.Body.String())
	}
	var treeResp struct {
		Nodes []struct {
			EntryID string `json:"entry_id"`
			Safe    bool   `json:"safe"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(recGet.Body.Bytes(), &treeResp); err != nil {
		t.Fatal(err)
	}
	if len(treeResp.Nodes) != 4 || treeResp.Nodes[1].Safe {
		t.Fatalf("expected node[1] (assistant tool_use) marked safe=false, got %+v", treeResp.Nodes)
	}
	badBody, _ := json.Marshal(map[string]any{"target_entry_id": treeResp.Nodes[1].EntryID, "summarize": true})
	recSw = httptest.NewRecorder()
	s.serveSwitchConversationBranch(recSw, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(badBody))), nil, cTool)
	if recSw.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting mid-tool branch target, got %d: %s", recSw.Code, recSw.Body.String())
	}
}

func TestHTTPBranchesPreviewIncludesLatestActiveTurn(t *testing.T) {
	s := newZeroDBChatTestServer(t)
	c := &db.Conversation{ID: 204, AgentKey: "chat"}
	tx := transcript.NewConversationStore(filepath.Join(s.m.dir, "transcripts"))
	w := tx.Writer(s.convBusyKey(c.ID), "", "")
	if err := w.Checkpoint([]llm.ChatMessage{llm.UserText("abandoned turn")}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.SwitchBranch("", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := w.Checkpoint([]llm.ChatMessage{
		llm.UserText("new turn"),
		{Role: llm.RoleAssistant, Content: "new reply\nmore detail"},
	}); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.serveConversationBranches(rec, httptest.NewRequest(http.MethodGet, "/", nil), c)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET branches failed: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		LeafID                string                    `json:"leaf_id"`
		MessageCount          int                       `json:"message_count"`
		ActiveMessagesPreview []branchMessagePreviewDTO `json:"active_messages_preview"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.LeafID != w.LeafID() || resp.MessageCount != 2 || len(resp.ActiveMessagesPreview) != 2 ||
		resp.ActiveMessagesPreview[0] != (branchMessagePreviewDTO{Role: "user", Preview: "new turn"}) ||
		resp.ActiveMessagesPreview[1] != (branchMessagePreviewDTO{Role: "assistant", Preview: "new reply"}) {
		t.Fatalf("expected only the latest active turn in the preview, got %+v", resp)
	}
}

func TestHTTPEnqueueStoreFailureReturns503AndSlowStoreDoesNotBlockOtherConvStop(t *testing.T) {
	s := newZeroDBChatTestServer(t)
	c1 := &db.Conversation{ID: 301, AgentKey: "chat"}
	c2 := &db.Conversation{ID: 302, AgentKey: "chat"}
	k1, k2 := s.convBusyKey(c1.ID), s.convBusyKey(c2.ID)

	// Part 1: failing save returns 503 (never 202) and keeps in-memory queue empty.
	failStore := &faultInjectControlStore{saveErr: errors.New("pg write timeout")}
	s.controlStoreFactory = func(convID int64) harness.ControlStore {
		if convID == c1.ID {
			return failStore
		}
		return nil
	}
	s.chatMu.Lock()
	s.chatBusy[k1] = true
	s.chatMu.Unlock()

	rec := httptest.NewRecorder()
	s.serveConversationMessage(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"message":"must fail","mode":"follow_up"}`)), nil, c1, "")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on control store save failure, got %d: %s", rec.Code, rec.Body.String())
	}
	if ps, pf := s.chatControl[k1].Pending(); ps != 0 || pf != 0 {
		t.Fatalf("expected failed save not accepted in memory, got steer=%d follow=%d", ps, pf)
	}

	// Part 2: slow/blocking DB store on conv 1 MUST NOT block conv 2's manual stop!
	slowStore := &faultInjectControlStore{
		blockCh: make(chan struct{}),
		entered: make(chan struct{}, 1),
	}
	s.chatMu.Lock()
	delete(s.chatControl, k1)
	s.chatBusy[k2] = true
	_, cancel2 := context.WithCancelCause(context.Background())
	s.chatCancel[k2] = cancel2
	s.chatMu.Unlock()
	s.controlStoreFactory = func(convID int64) harness.ControlStore {
		if convID == c1.ID {
			return slowStore
		}
		return nil
	}

	enqDone := make(chan int, 1)
	go func() {
		r := httptest.NewRecorder()
		s.serveConversationMessage(r, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"message":"slow db","mode":"follow_up"}`)), nil, c1, "")
		enqDone <- r.Code
	}()

	select {
	case <-slowStore.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("conv 1 did not enter slow store save")
	}

	// While conv 1 is stuck inside SaveContext, conv 2's stop MUST finish immediately (<200ms).
	stopStart := time.Now()
	stopRec := httptest.NewRecorder()
	s.serveStopConversation(stopRec, httptest.NewRequest(http.MethodPost, "/", nil), c2)
	if elapsed := time.Since(stopStart); elapsed > 500*time.Millisecond || stopRec.Code != http.StatusOK {
		t.Fatalf("conv 2 stop was blocked by conv 1's slow DB store: elapsed=%v code=%d", elapsed, stopRec.Code)
	}

	close(slowStore.blockCh)
	if code := <-enqDone; code != http.StatusAccepted {
		t.Fatalf("expected conv 1 enqueue 202 after slow store unblocked, got %d", code)
	}
}

func TestHTTPStopReportsQueueClearFailureWithoutFailingCancellation(t *testing.T) {
	s := newZeroDBChatTestServer(t)
	c := &db.Conversation{ID: 303, AgentKey: "chat"}
	key := s.convBusyKey(c.ID)
	runCtx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	s.chatBusy[key] = true
	s.chatCancel[key] = cancel
	store := &faultInjectControlStore{}
	s.controlStoreFactory = func(int64) harness.ControlStore {
		return store
	}
	sendRec := httptest.NewRecorder()
	s.serveConversationMessage(sendRec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"message":"queued","mode":"follow_up"}`)), nil, c, "")
	if sendRec.Code != http.StatusAccepted {
		t.Fatalf("queue message failed: %d %s", sendRec.Code, sendRec.Body.String())
	}

	rec := httptest.NewRecorder()
	store.saveErr = errors.New("pg write timeout")
	s.serveStopConversation(rec, httptest.NewRequest(http.MethodPost, "/", nil), c)
	if rec.Code != http.StatusOK || runCtx.Err() != context.Canceled {
		t.Fatalf("stop failed: %d %s; run error: %v", rec.Code, rec.Body.String(), runCtx.Err())
	}
	var resp struct {
		Status          string `json:"status"`
		QueueClearError string `json:"queue_clear_error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.Status != "stopping" || resp.QueueClearError != "pg write timeout" {
		t.Fatalf("expected stopping with queue clear warning, got %+v", resp)
	}
}

func TestHTTPNonNativeExecutorRejectsSteerWith409(t *testing.T) {
	s := newZeroDBChatTestServer(t)
	for _, role := range []string{"claude_sdk", db.C2AgentKey} {
		conv := &db.Conversation{ID: 401, AgentKey: role}
		k := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		s.chatBusy[k] = true
		s.chatMu.Unlock()

		rec := httptest.NewRecorder()
		s.serveConversationMessage(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"message":"steer me","mode":"steer"}`)), nil, conv, "")
		if rec.Code != http.StatusConflict {
			t.Fatalf("role %q expected 409 for mid-run steer, got %d: %s", role, rec.Code, rec.Body.String())
		}
	}
}

func TestHTTPMidRunSteerChecksConfiguredExecutor(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	s := newZeroDBChatTestServer(t)
	s.m.pg = m.pg

	for _, tc := range []struct {
		key, executor string
		wantSupported bool
		wantStatus    int
	}{
		{"steer_native_fixture", "native", true, http.StatusAccepted},
		{"steer_sdk_fixture", "claude_sdk", false, http.StatusConflict},
		{db.C2AgentKey, "", false, http.StatusConflict},
	} {
		t.Run(tc.key, func(t *testing.T) {
			if tc.executor != "" {
				a, err := m.pg.CreateAgent(tc.key, tc.key, "")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = m.pg.DeleteAgent(a.Key) })
				if err := m.pg.SetAgentExecutor(a.Key, tc.executor); err != nil {
					t.Fatal(err)
				}
			}
			c, err := m.pg.CreateConversation(tc.key, "fixture", nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = m.pg.DeleteConversation(c.ID) })
			s.chatBusy[s.convBusyKey(c.ID)] = true

			id := strconv.FormatInt(c.ID, 10)
			for _, query := range []string{"?limit=20", "?since=0"} {
				req := httptest.NewRequest(http.MethodGet, "/api/conversations/"+id+"/messages"+query, nil)
				req.SetPathValue("id", id)
				rec := httptest.NewRecorder()
				s.pgConversationMessages(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("GET messages%s: expected 200, got %d: %s", query, rec.Code, rec.Body.String())
				}
				var resp struct {
					SupportsSteer *bool `json:"supports_steer"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
					t.Fatal(err)
				}
				if resp.SupportsSteer == nil || *resp.SupportsSteer != tc.wantSupported {
					t.Fatalf("GET messages%s: expected supports_steer=%v, got %s", query, tc.wantSupported, rec.Body.String())
				}
			}

			rec := httptest.NewRecorder()
			s.serveConversationMessage(rec, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"message":"clarify","mode":"steer"}`)), m.pg, c, "")
			if rec.Code != tc.wantStatus {
				t.Fatalf("executor %q: expected %d, got %d: %s", tc.executor, tc.wantStatus, rec.Code, rec.Body.String())
			}
		})
	}
	if s.supportsMidRunSteer(db.C2AgentKey) {
		t.Fatal("C2 must remain excluded by key")
	}
	if !s.supportsMidRunSteer("steer_missing_fixture") {
		t.Fatal("a missing agent must not add a new exclusion")
	}
}
