package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"lansu/agent"
	"lansu/db"
	"lansu/intercept"
	"lansu/llmrec"
	"lansu/sidequestion"
	"xbai/harness"
	"xbai/llm"
	"xbai/transcript"
)

const (
	maxConversationRequestBytes  = 64 << 10
	maxConversationAgentKeyRunes = 120
	maxConversationTitleRunes    = 200
)

func decodeConversationRequest(w http.ResponseWriter, r *http.Request, value any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxConversationRequestBytes)
	if err := decode(r, value); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return false
	}
	return true
}

// ---------- conversations (chat page) ----------
//
// A conversation is a ChatGPT-style thread bound to an agent key, independent of
// the pentest task graph. Turns run on ChatAgent; steps persist to
// conversation_activities and the browser POLLS ?since=cursor for live updates
// (no per-conversation SSE broadcaster needed).

type conversationListItem struct {
	*db.Conversation
	ParentConversationID *int64               `json:"parent_conversation_id,omitempty"`
	Executions           []*taskExecutionView `json:"executions,omitempty"`
	Running              bool                 `json:"running"`
	RunState             string               `json:"run_state"`
}

// running remains the busy/cancellable flag for API compatibility. run_state
// distinguishes a delegation waiting for a slot from an executing conversation.
// Caller holds chatMu.
func (s *Server) conversationRunStateLocked(key string) string {
	if !s.chatBusy[key] {
		return "idle"
	}
	if s.chatQueued[key] {
		return "queued"
	}
	return "running"
}

func (s *Server) pgListConversations(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	cs, err := pg.ListConversations()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	projects, err := pg.ListConversationProjects(r.Context())
	if err != nil {
		writeConversationProjectError(w, err)
		return
	}
	items := make([]conversationListItem, 0, len(cs))
	executions, err := s.conversationExecutions(r.Context())
	if err != nil {
		writeErr(w, 500, "读取任务执行状态失败")
		return
	}
	delegationParents, err := pg.DelegationParentByChildID(r.Context())
	if err != nil {
		log.Printf("[conversations] load delegation parents failed: %v", err)
	}
	s.chatMu.Lock()
	for _, c := range cs {
		key := s.convBusyKey(c.ID)
		var parentID *int64
		if pid, ok := delegationParents[c.ID]; ok && pid > 0 {
			pidCopy := pid
			parentID = &pidCopy
		}
		items = append(items, conversationListItem{
			Conversation:         c,
			ParentConversationID: parentID,
			Running:              s.chatBusy[key],
			RunState:             s.conversationRunStateLocked(key),
			Executions:           executions[c.ID],
		})
	}
	s.chatMu.Unlock()
	writeJSON(w, 200, map[string]any{"conversations": items, "projects": projects})
}

func (s *Server) pgCreateConversation(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		AgentKey     string `json:"agent_key"`
		Title        string `json:"title"`
		LLMProfileID *int64 `json:"llm_profile_id"`
		TaskContext  string `json:"task_context"`
		ProjectID    *int64 `json:"project_id"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	if !validConversationProjectID(w, req.ProjectID) {
		return
	}
	if len(req.TaskContext) > 16000 {
		writeErr(w, 400, "任务背景最多 16000 字节")
		return
	}
	req.AgentKey = strings.TrimSpace(req.AgentKey)
	if req.AgentKey == "" {
		writeErr(w, 400, "agent_key 不能为空")
		return
	}
	if utf8.RuneCountInString(req.AgentKey) > maxConversationAgentKeyRunes {
		writeErr(w, 400, fmt.Sprintf("agent_key 最多 %d 个字符", maxConversationAgentKeyRunes))
		return
	}
	a, err := pg.GetAgentByKey(req.AgentKey)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if a == nil {
		writeErr(w, 404, "agent 不存在")
		return
	}
	if req.LLMProfileID != nil {
		if p, err := pg.ProfileByID(*req.LLMProfileID); err == nil && p != nil && p.Format == "jev" {
			writeErr(w, 400, db.ErrJevProfileJudgeOnly.Error())
			return
		}
		if _, ok := s.loadProfileConfig(*req.LLMProfileID); !ok {
			writeErr(w, 400, "指定的 LLM 配置不存在或未设置 API Key")
			return
		}
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = "新对话"
	}
	if utf8.RuneCountInString(title) > maxConversationTitleRunes {
		writeErr(w, 400, fmt.Sprintf("标题最多 %d 个字符", maxConversationTitleRunes))
		return
	}
	c, err := pg.CreateConversationInProject(r.Context(), req.AgentKey, title, req.LLMProfileID, req.TaskContext, req.ProjectID)
	if err != nil {
		if errors.Is(err, db.ErrConversationProjectNotFound) {
			writeConversationProjectError(w, err)
		} else {
			writeErr(w, 500, err.Error())
		}
		return
	}
	writeJSON(w, 200, c)
}

func (s *Server) pgUpdateConversation(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	var req struct {
		LLMProfileID *int64 `json:"llm_profile_id"` // null clears the override
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	if req.LLMProfileID != nil {
		if p, err := pg.ProfileByID(*req.LLMProfileID); err == nil && p != nil && p.Format == "jev" {
			writeErr(w, 400, db.ErrJevProfileJudgeOnly.Error())
			return
		}
		if _, ok := s.loadProfileConfig(*req.LLMProfileID); !ok {
			writeErr(w, 400, "指定的 LLM 配置不存在或未设置 API Key")
			return
		}
	}
	if err := pg.UpdateConversationProfile(c.ID, req.LLMProfileID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// convByID resolves the {id} path value to a conversation (404 if absent).
func (s *Server) convByID(w http.ResponseWriter, r *http.Request) (*db.DB, *db.Conversation, bool) {
	pg := s.pg(w)
	if pg == nil {
		return nil, nil, false
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad conversation id")
		return nil, nil, false
	}
	c, err := pg.GetConversation(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return nil, nil, false
	}
	if c == nil {
		writeErr(w, 404, "conversation not found")
		return nil, nil, false
	}
	return pg, c, true
}

func (s *Server) pgRenameConversation(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	var req struct {
		Title       *string `json:"title"`
		Pinned      *bool   `json:"pinned"`
		TaskContext *string `json:"task_context"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	if req.Title == nil && req.Pinned == nil && req.TaskContext == nil {
		writeErr(w, 400, "至少需要提供 title、pinned 或 task_context")
		return
	}
	if req.TaskContext != nil && len(*req.TaskContext) > 16000 {
		writeErr(w, 400, "任务背景最多 16000 字节")
		return
	}
	if req.Title != nil {
		title := strings.TrimSpace(*req.Title)
		if title == "" {
			writeErr(w, 400, "标题不能为空")
			return
		}
		if utf8.RuneCountInString(title) > maxConversationTitleRunes {
			writeErr(w, 400, fmt.Sprintf("标题最多 %d 个字符", maxConversationTitleRunes))
			return
		}
		req.Title = &title
	}
	updated, err := pg.UpdateConversation(c.ID, db.ConversationPatch{Title: req.Title, Pinned: req.Pinned, TaskContext: req.TaskContext})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if updated == nil {
		writeErr(w, 404, "conversation not found")
		return
	}
	writeJSON(w, 200, updated)
}

func (s *Server) pgDeleteConversation(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	release, err := s.prepareConversationDelete(r.Context(), c.ID)
	if err != nil {
		if errors.Is(err, errConversationDrainTimeout) {
			w.Header().Set("Retry-After", "2")
			writeErr(w, http.StatusConflict, "会话仍有活跃任务正在中止，请稍后重试删除")
			return
		}
		writeErr(w, 500, "暂停关联任务失败，未删除会话")
		return
	}
	defer release()
	s.cancelSideWhere(func(p sidequestion.Parent) bool { return p.ConversationID == c.ID })
	if err := pg.DeleteConversation(c.ID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.dropConversationControl(c.ID)
	writeJSON(w, 200, map[string]any{"deleted": c.ID})
}

const maxConversationDeleteBatch = 100

type conversationDeleteItem struct {
	ID    int64  `json:"id"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

const conversationDeleteDrainTimeout = 5 * time.Second

var errConversationDrainTimeout = errors.New("conversation drain timed out")

func (s *Server) cancelConversation(id int64) error {
	return s.cancelConversationCtx(context.Background(), id)
}

func (s *Server) cancelConversationCtx(ctx context.Context, id int64) error {
	release, err := s.prepareConversationDelete(ctx, id)
	if release != nil {
		release()
	}
	return err
}

func (s *Server) cancelChildDelegations(ctx context.Context, parentConvID int64) []int64 {
	if s.m == nil || s.m.pg == nil || parentConvID <= 0 {
		return nil
	}
	qCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	rows, err := s.m.pg.QueryContext(qCtx, `SELECT DISTINCT child_conversation_id FROM agent_delegations
		WHERE (parent_conversation_id=$1 OR root_conversation_id=$1)
		  AND state IN ('queued','running')
		  AND child_conversation_id IS NOT NULL`, parentConvID)
	if err != nil {
		log.Printf("[conv %d] list active child delegations failed: %v", parentConvID, err)
		return nil
	}
	defer rows.Close()
	var childIDs []int64
	for rows.Next() {
		var childID int64
		if rows.Scan(&childID) == nil && childID > 0 && childID != parentConvID {
			childIDs = append(childIDs, childID)
		}
	}
	for _, childID := range childIDs {
		childKey := s.convBusyKey(childID)
		s.chatMu.Lock()
		childCtrl := s.chatControl[childKey]
		childCancel := s.chatCancel[childKey]
		if childCtrl != nil {
			childCtrl.Abort("chat_stopped_by_user")
		}
		if childCancel != nil {
			childCancel(agent.AbortChatStoppedByUser)
		}
		s.chatMu.Unlock()
	}
	return childIDs
}

func (s *Server) hasActiveWorkflowStepsForController(controller int64) bool {
	s.workflowRunsMu.Lock()
	defer s.workflowRunsMu.Unlock()
	for _, run := range s.workflowRuns {
		if run != nil && run.step.ControllerID == controller {
			return true
		}
	}
	return false
}

func (s *Server) hasActiveChildConversations(childIDs []int64) bool {
	if len(childIDs) == 0 {
		return false
	}
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	for _, id := range childIDs {
		key := s.convBusyKey(id)
		if s.chatBusy[key] || s.chatFinalizing[key] {
			return true
		}
	}
	return false
}

// prepareConversationDelete stops the conversation, its queued inputs, child
// delegations, workflow steps, and linked managed tasks, and drains active turns
// / branch switches while holding admission.stopping until the returned release
// function is invoked (after DB deletion completes).
func (s *Server) prepareConversationDelete(ctx context.Context, id int64) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	busyKey := s.convBusyKey(id)
	s.chatMu.Lock()
	admission := s.retainConversationAdmissionLocked(busyKey)
	admission.stopping++
	cancel := s.chatCancel[busyKey]
	if cancel != nil && s.chatBusy[busyKey] {
		admission.stopped = true
	}
	ctrl := s.chatControl[busyKey]
	if ctrl != nil {
		ctrl.Abort("chat_stopped_by_user")
	}
	if cancel != nil {
		cancel(agent.AbortChatStoppedByUser)
	}
	s.chatMu.Unlock()

	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			s.chatMu.Lock()
			admission.stopping--
			s.notifyConversationAdmissionLocked(busyKey)
			s.chatMu.Unlock()
			s.releaseConversationAdmission(busyKey, admission)
		})
	}

	drainCtx, drainCancel := context.WithTimeout(ctx, conversationDeleteDrainTimeout)
	defer drainCancel()
	if ctrl != nil {
		if err := admission.lock(drainCtx); err == nil {
			if clearErr := ctrl.ClearCtx(drainCtx); clearErr != nil {
				log.Printf("[conv %d] clear queued inputs on delete failed: %v", id, clearErr)
			}
			admission.unlock()
		}
	} else if store := s.controlStoreForConv(id); store != nil {
		if err := admission.lock(drainCtx); err == nil {
			type ctxSaver interface {
				SaveContext(ctx context.Context, steer, followUp []string) error
			}
			var clearErr error
			if cs, ok := store.(ctxSaver); ok {
				clearErr = cs.SaveContext(drainCtx, nil, nil)
			} else {
				clearErr = store.Save(nil, nil)
			}
			admission.unlock()
			if clearErr != nil {
				log.Printf("[conv %d] clear persisted queued inputs on delete failed: %v", id, clearErr)
			}
		}
	}

	// Cancel active child delegations (even if the parent turn already ended) and
	// all running/queued workflow steps belonging to this controller conversation.
	childIDs := s.cancelChildDelegations(drainCtx, id)
	s.cancelWorkflowSteps(id, "")

	if s.m != nil && s.m.pg != nil {
		rows, err := s.m.pg.AgentTaskRuns(id)
		if err != nil {
			release()
			return nil, err
		}
		for _, row := range rows {
			if task := s.m.ResolveTask(fmt.Sprint(row.TaskID)); task != nil && (!row.Collected || !isTerminalStatus(task.lifecycleSnapshot().Status)) {
				if err := s.blockAgentTask(&row, task, "总控会话被删除，已保留并暂停关联任务；可以在任务空间查看记录"); err != nil {
					release()
					return nil, err
				}
			}
		}
	}

	// Wait for any active turn, branch switch, workflow step, or child delegation
	// to finish cleanup before deleting the conversation row.
	for {
		s.chatMu.Lock()
		busy := s.chatBusy[busyKey] || s.chatSwitching[busyKey]
		changed := admission.changed
		s.chatMu.Unlock()
		wfBusy := s.hasActiveWorkflowStepsForController(id)
		childBusy := s.hasActiveChildConversations(childIDs)
		if !busy && !wfBusy && !childBusy {
			break
		}
		if busy {
			select {
			case <-changed:
			case <-drainCtx.Done():
				log.Printf("[conv %d] delete timed out waiting for active turn/branch-switch to drain: %v", id, drainCtx.Err())
				release()
				return nil, fmt.Errorf("%w: %v", errConversationDrainTimeout, drainCtx.Err())
			}
			continue
		}
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-timer.C:
		case <-drainCtx.Done():
			timer.Stop()
			log.Printf("[conv %d] delete timed out waiting for workflow/child delegations to drain: %v", id, drainCtx.Err())
			release()
			return nil, fmt.Errorf("%w: %v", errConversationDrainTimeout, drainCtx.Err())
		}
	}
	return release, nil
}

func (s *Server) dropConversationControl(id int64) {
	busyKey := s.convBusyKey(id)
	s.chatMu.Lock()
	if !s.chatBusy[busyKey] {
		delete(s.chatControl, busyKey)
	}
	s.chatMu.Unlock()
}

// pgDeleteConversationsBatch deletes up to 100 selected conversations in one
// database statement. Missing ids are reported per item so a stale list does not
// hide what was actually removed.
func (s *Server) pgDeleteConversationsBatch(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var request struct {
		IDs []int64 `json:"ids"`
	}
	if !decodeConversationRequest(w, r, &request) {
		return
	}
	ids := make([]int64, 0, len(request.IDs))
	seen := make(map[int64]struct{}, len(request.IDs))
	for _, id := range request.IDs {
		if id <= 0 {
			writeErr(w, http.StatusBadRequest, "对话 id 无效")
			return
		}
		if _, exists := seen[id]; exists {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	if len(ids) == 0 || len(ids) > maxConversationDeleteBatch {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("ids 数量必须为 1-%d", maxConversationDeleteBatch))
		return
	}
	releases := make([]func(), 0, len(ids))
	defer func() {
		for i := len(releases) - 1; i >= 0; i-- {
			releases[i]()
		}
	}()
	for _, id := range ids {
		release, err := s.prepareConversationDelete(r.Context(), id)
		if err != nil {
			if errors.Is(err, errConversationDrainTimeout) {
				w.Header().Set("Retry-After", "2")
				writeErr(w, http.StatusConflict, "部分会话仍有活跃任务正在中止，请稍后重试删除")
				return
			}
			writeErr(w, 500, "暂停关联任务失败，未删除会话")
			return
		}
		releases = append(releases, release)
		s.cancelSideWhere(func(p sidequestion.Parent) bool { return p.ConversationID == id })
	}
	deleted, err := pg.DeleteConversations(ids)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, id := range deleted {
		s.dropConversationControl(id)
	}
	deletedSet := make(map[int64]struct{}, len(deleted))
	for _, id := range deleted {
		deletedSet[id] = struct{}{}
	}
	items := make([]conversationDeleteItem, 0, len(ids))
	for _, id := range ids {
		_, ok := deletedSet[id]
		item := conversationDeleteItem{ID: id, OK: ok}
		if !ok {
			item.Error = "conversation not found"
		}
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) convBusyKey(id int64) string { return "conv-" + strconv.FormatInt(id, 10) }

// gate serializes queue persistence with settlement and stop for one conversation.
// The other fields are guarded by chatMu.
type conversationAdmission struct {
	gate     chan struct{}
	changed  chan struct{}
	refs     int
	stopping int
	stopped  bool
}

func (s *Server) retainConversationAdmissionLocked(key string) *conversationAdmission {
	a := s.chatAdmission[key]
	if a == nil {
		if s.chatAdmission == nil {
			s.chatAdmission = make(map[string]*conversationAdmission)
		}
		a = &conversationAdmission{gate: make(chan struct{}, 1), changed: make(chan struct{})}
		s.chatAdmission[key] = a
	}
	a.refs++
	return a
}

func (s *Server) releaseConversationAdmission(key string, a *conversationAdmission) {
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	a.refs--
	if a.refs == 0 && !a.stopped {
		delete(s.chatAdmission, key)
	}
}

func (a *conversationAdmission) lock(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case a.gate <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (a *conversationAdmission) unlock() { <-a.gate }

func (s *Server) notifyConversationAdmissionLocked(key string) {
	if a := s.chatAdmission[key]; a != nil {
		close(a.changed)
		a.changed = make(chan struct{})
	}
}

func (s *Server) clearConversationRunLocked(key string) {
	delete(s.chatBusy, key)
	delete(s.chatQueued, key)
	delete(s.chatCancel, key)
	if a := s.chatAdmission[key]; a != nil {
		a.stopped = false
		if a.refs == 0 {
			delete(s.chatAdmission, key)
		} else {
			s.notifyConversationAdmissionLocked(key)
		}
	}
}

// ensureChatControlLocked returns or allocates the in-memory ControlQueue for
// busyKey without performing any DB I/O while holding s.chatMu.
func (s *Server) ensureChatControlLocked(busyKey string) *harness.ControlQueue {
	if s.chatControl == nil {
		s.chatControl = map[string]*harness.ControlQueue{}
	}
	ctrl := s.chatControl[busyKey]
	if ctrl == nil {
		ctrl = harness.NewControlQueue()
		s.chatControl[busyKey] = ctrl
	}
	return ctrl
}

func (s *Server) controlStoreForConv(convID int64) harness.ControlStore {
	if s == nil || convID <= 0 {
		return nil
	}
	if s.controlStoreFactory != nil {
		return s.controlStoreFactory(convID)
	}
	if s.m != nil && s.m.pg != nil {
		return db.ConversationControlStore{DB: s.m.pg, ConversationID: convID}
	}
	return nil
}

// getOrCreateChatControl retrieves the conversation's ControlQueue under
// s.chatMu and attaches/loads its durable DB store OUTSIDE s.chatMu using ctx
// so slow DB calls never stall other conversations or manual stop requests.
func (s *Server) getOrCreateChatControl(ctx context.Context, busyKey string, convID int64) (*harness.ControlQueue, error) {
	s.chatMu.Lock()
	existed := s.chatControl[busyKey] != nil
	ctrl := s.ensureChatControlLocked(busyKey)
	s.chatMu.Unlock()
	if store := s.controlStoreForConv(convID); store != nil {
		if err := ctrl.EnsureStoreContext(ctx, store); err != nil {
			if !existed {
				s.chatMu.Lock()
				if s.chatControl[busyKey] == ctrl && !s.chatBusy[busyKey] {
					delete(s.chatControl, busyKey)
				}
				s.chatMu.Unlock()
			}
			return ctrl, err
		}
	}
	return ctrl, nil
}

// supportsMidRunSteer excludes the Claude SDK and C2 keys and any configured
// non-native executor. A missing agent or failed lookup adds no new exclusion.
func (s *Server) supportsMidRunSteer(agentKey string) bool {
	if agentKey == "claude_sdk" || agentKey == db.C2AgentKey {
		return false
	}
	if s.m == nil || s.m.pg == nil {
		return true
	}
	a, err := s.m.pg.GetAgentByKey(agentKey)
	return err != nil || a == nil || a.Executor == "" || a.Executor == "native"
}

type branchNodeDTO struct {
	*transcript.TreeNode
	Safe bool `json:"safe"`
}

type branchMessagePreviewDTO struct {
	Role    string `json:"role"`
	Preview string `json:"preview"`
}

func branchMessagePreviews(messages []llm.ChatMessage) []branchMessagePreviewDTO {
	previews := make([]branchMessagePreviewDTO, 0, min(len(messages), 20))
	for _, m := range messages[max(0, len(messages)-20):] {
		text := strings.TrimSpace(m.Content)
		if text == "" && len(m.ToolCalls) > 0 {
			text = "tool_call: " + m.ToolCalls[0].Name
		}
		previews = append(previews, branchMessagePreviewDTO{
			Role:    string(m.Role),
			Preview: firstLine(text, 160),
		})
	}
	return previews
}

// pgConversationBranches exposes the intra-session transcript branch tree for
// one conversation so the Web UI can inspect branches and rewind dead ends.
func (s *Server) pgConversationBranches(w http.ResponseWriter, r *http.Request) {
	_, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	s.serveConversationBranches(w, r, c)
}

func (s *Server) serveConversationBranches(w http.ResponseWriter, r *http.Request, c *db.Conversation) {
	busyKey := s.convBusyKey(c.ID)
	s.chatMu.Lock()
	running := s.chatBusy[busyKey]
	switching := s.chatSwitching != nil && s.chatSwitching[busyKey]
	s.chatMu.Unlock()

	var records []transcript.Record
	if s.m != nil && strings.TrimSpace(s.m.dir) != "" {
		store := transcript.NewConversationStore(filepath.Join(s.m.dir, "transcripts"))
		var err error
		records, err = store.Load(busyKey, "")
		if err != nil && !os.IsNotExist(err) {
			writeErr(w, 500, fmt.Sprintf("读取会话分支历史失败：%v", err))
			return
		}
	}
	tree := transcript.BuildTree(records)
	rawNodes := tree.Nodes()
	nodes := make([]branchNodeDTO, 0, len(rawNodes))
	for _, n := range rawNodes {
		nodes = append(nodes, branchNodeDTO{
			TreeNode: n,
			Safe:     tree.SafeBranchTarget(n.EntryID),
		})
	}
	messages := tree.ActiveMessages()
	writeJSON(w, 200, map[string]any{
		"session_id":              busyKey,
		"leaf_id":                 tree.LeafID(),
		"running":                 running,
		"switching":               switching,
		"nodes":                   nodes,
		"branches":                tree.Branches(),
		"message_count":           len(messages),
		"active_messages_preview": branchMessagePreviews(messages),
	})
}

// pgSwitchConversationBranch rewinds or switches the active leaf inside a
// conversation's append-only transcript tree, optionally recording a summary of
// the abandoned branch. Uses chatSwitching (separate from chatBusy) so
// concurrent sends receive retryable 409 instead of being enqueued into an idle
// control queue with no running consumer.
func (s *Server) pgSwitchConversationBranch(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	s.serveSwitchConversationBranch(w, r, pg, c)
}

func (s *Server) serveSwitchConversationBranch(w http.ResponseWriter, r *http.Request, pg *db.DB, c *db.Conversation) {
	var req struct {
		TargetEntryID string `json:"target_entry_id"`
		Summarize     bool   `json:"summarize"`
		Summary       string `json:"summary"`
		Label         string `json:"label"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	busyKey := s.convBusyKey(c.ID)
	s.chatMu.Lock()
	admission := s.retainConversationAdmissionLocked(busyKey)
	defer s.releaseConversationAdmission(busyKey, admission)
	if s.chatBusy[busyKey] || admission.stopping > 0 {
		s.chatMu.Unlock()
		writeErr(w, 409, "会话运行中，请等待当前回合结束或停止后再切换分支")
		return
	}
	if s.chatSwitching == nil {
		s.chatSwitching = map[string]bool{}
	}
	if s.chatSwitching[busyKey] {
		s.chatMu.Unlock()
		w.Header().Set("Retry-After", "2")
		writeErr(w, 409, "会话正在切换分支，请稍后重试")
		return
	}
	s.chatSwitching[busyKey] = true
	s.chatMu.Unlock()
	defer func() {
		s.chatMu.Lock()
		delete(s.chatSwitching, busyKey)
		s.notifyConversationAdmissionLocked(busyKey)
		s.chatMu.Unlock()
	}()

	if s.m == nil || strings.TrimSpace(s.m.dir) == "" {
		writeErr(w, 400, "会话历史目录不可用")
		return
	}
	store := transcript.NewConversationStore(filepath.Join(s.m.dir, "transcripts"))
	records, err := store.Load(busyKey, "")
	if err != nil {
		if os.IsNotExist(err) {
			writeErr(w, 404, "该会话尚无历史分支记录")
			return
		}
		writeErr(w, 500, fmt.Sprintf("读取会话分支历史失败：%v", err))
		return
	}
	tree := transcript.BuildTree(records)
	targetID := strings.TrimSpace(req.TargetEntryID)
	if targetID != "" {
		if _, exists := tree.Node(targetID); !exists {
			writeErr(w, 404, "目标分支节点不存在")
			return
		}
		if !tree.SafeBranchTarget(targetID) {
			writeErr(w, 400, "不能切换到工具调用尚未返回结果的中间节点，请选择完整的对话回合边界")
			return
		}
	}
	prevLeaf := tree.LeafID()
	abandoned := tree.AbandonedPath(prevLeaf, targetID)
	summary := strings.TrimSpace(req.Summary)
	if req.Summarize && summary == "" && len(abandoned) > 0 {
		fallback := transcript.DefaultBranchSummary(abandoned, 0)
		summary = fallback
		if auxProv, _, ok := s.auxProvider(); ok && auxProv != nil {
			sumCtx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
			if generated, err := agent.SummarizeAbandonedBranch(sumCtx, auxProv, fallback); err == nil && generated != "" {
				summary = generated
			}
			cancel()
		}
	}
	// Serialize queue cleanup with send, stop and hydration. Enabling the new
	// branch only after durable cleanup also protects against a process restart.
	if err := admission.lock(r.Context()); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "会话暂时不可用，请稍后重试")
		return
	}
	defer admission.unlock()
	ctrl, err := s.getOrCreateChatControl(r.Context(), busyKey, c.ID)
	if err == nil {
		err = ctrl.ClearCtx(r.Context())
	}
	if err != nil {
		log.Printf("[conv %d] clear queued inputs on branch switch failed: %v", c.ID, err)
		w.Header().Set("Retry-After", "2")
		writeErr(w, http.StatusServiceUnavailable, "旧分支待处理消息清理失败，分支未切换，请稍后重试")
		return
	}
	s.chatMu.Lock()
	delete(s.chatControl, busyKey)
	s.chatMu.Unlock()
	writer := store.Writer(busyKey, "", "")
	writer.SetLeaf(prevLeaf, len(tree.ActiveMessages()))
	newLeaf, newMsgs, err := writer.SwitchBranch(targetID, summary, strings.TrimSpace(req.Label))
	if err != nil {
		writeErr(w, 500, "待处理消息已清理，但提交分支失败："+err.Error())
		return
	}

	note := fmt.Sprintf("已切换会话分支至节点 %s（保留分支历史，归档 %d 条旧路径消息；当前分支 %d 条有效上下文）", targetID, len(abandoned), len(newMsgs))
	if targetID == "" {
		note = fmt.Sprintf("已回退到会话根分支（归档 %d 条旧路径消息；当前分支 %d 条有效上下文）", len(abandoned), len(newMsgs))
	}
	detail := note
	if summary != "" {
		detail += "\n\n[分支摘要]\n" + summary
	}
	if pg != nil {
		if _, err := pg.AppendConvActivity(c.ID, db.Activity{
			Worker:  c.AgentKey,
			Kind:    "progress",
			Summary: note,
			Detail:  detail,
		}); err != nil {
			log.Printf("[conv %d] append branch switch activity failed: %v", c.ID, err)
		}
		_ = pg.TouchConversation(c.ID)
	}

	resp := map[string]any{
		"previous_leaf_id":        prevLeaf,
		"target_entry_id":         targetID,
		"leaf_id":                 newLeaf,
		"summary":                 summary,
		"abandoned_count":         len(abandoned),
		"message_count":           len(newMsgs),
		"active_messages_preview": branchMessagePreviews(newMsgs),
	}
	writeJSON(w, 200, resp)
}

func (s *Server) chatControlSnapshotLocked(busyKey string) harness.ControlSnapshot {
	if s.chatControl == nil {
		return harness.ControlSnapshot{}
	}
	if ctrl := s.chatControl[busyKey]; ctrl != nil {
		return ctrl.Snapshot()
	}
	return harness.ControlSnapshot{}
}

// hydratePersistedChatControl checks the durable control store when a
// conversation has no in-memory ControlQueue yet (e.g. after a process crash/
// restart) so recovered pending inputs are immediately visible to the Web UI
// without allocating empty map entries for idle conversations.
func (s *Server) hydratePersistedChatControl(ctx context.Context, busyKey string, convID int64) harness.ControlSnapshot {
	s.chatMu.Lock()
	admission := s.retainConversationAdmissionLocked(busyKey)
	s.chatMu.Unlock()
	defer s.releaseConversationAdmission(busyKey, admission)
	if err := admission.lock(ctx); err != nil {
		return harness.ControlSnapshot{}
	}
	defer admission.unlock()
	s.chatMu.Lock()
	if s.chatSwitching[busyKey] {
		s.chatMu.Unlock()
		return harness.ControlSnapshot{}
	}
	if ctrl := s.chatControl[busyKey]; ctrl != nil {
		snap := ctrl.Snapshot()
		s.chatMu.Unlock()
		return snap
	}
	s.chatMu.Unlock()

	store := s.controlStoreForConv(convID)
	if store == nil {
		return harness.ControlSnapshot{}
	}
	probe := harness.NewControlQueue()
	if err := probe.EnsureStoreContext(ctx, store); err != nil {
		log.Printf("[conv %d] hydrate persisted queue failed: %v", convID, err)
		return harness.ControlSnapshot{}
	}
	ps, pf := probe.Pending()
	if ps == 0 && pf == 0 {
		return harness.ControlSnapshot{}
	}
	s.chatMu.Lock()
	if s.chatControl == nil {
		s.chatControl = map[string]*harness.ControlQueue{}
	}
	if s.chatControl[busyKey] == nil {
		s.chatControl[busyKey] = probe
	}
	snap := s.chatControl[busyKey].Snapshot()
	s.chatMu.Unlock()
	return snap
}

// pgConversationMessages returns steps after ?since=cursor plus whether a turn is
// still running (so the client knows to keep polling). Same item shape as the task
// activity stream, so the frontend transcript renderer is reused verbatim.
func (s *Server) pgConversationMessages(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	limit := atoiDefault(q.Get("limit"), 200)
	busyKey := s.convBusyKey(c.ID)
	s.chatMu.Lock()
	running := s.chatBusy[busyKey]
	runState := s.conversationRunStateLocked(busyKey)
	ctrlSnap := s.chatControlSnapshotLocked(busyKey)
	hasMemCtrl := s.chatControl != nil && s.chatControl[busyKey] != nil
	s.chatMu.Unlock()
	if !hasMemCtrl && q.Get("since") == "" && q.Get("before") == "" {
		ctrlSnap = s.hydratePersistedChatControl(r.Context(), busyKey, c.ID)
	}
	supportsSteer := s.supportsMidRunSteer(c.AgentKey)

	// Incremental tail: ?since=N returns steps after id N (ASC) — used by the live
	// poll and the post-send fetch. A generous cap so a burst is never dropped.
	if sv := q.Get("since"); sv != "" {
		since, _ := strconv.ParseInt(sv, 10, 64)
		items, cursor, err := pg.ConvActivityList(c.ID, since, max(limit, 1000))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{
			"items":                   activityDTOs(items),
			"cursor":                  cursor,
			"running":                 running,
			"run_state":               runState,
			"hasMore":                 false,
			"supports_steer":          supportsSteer,
			"pending_steer":           len(ctrlSnap.PendingSteer),
			"pending_follow_up":       len(ctrlSnap.PendingFollowUp),
			"pending_steer_items":     ctrlSnap.PendingSteer,
			"pending_follow_up_items": ctrlSnap.PendingFollowUp,
		})
		return
	}

	// History page (reverse pagination): no ?since → the latest page; ?before=N →
	// the page of older steps ending before id N. hasMore lets the client stop
	// loading earlier history once the top of the thread is reached.
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	items, hasMore, err := pg.ConvActivityPage(c.ID, before, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cursor := before
	if n := len(items); n > 0 {
		cursor = items[n-1].ID
	}
	writeJSON(w, 200, map[string]any{
		"items":                   activityDTOs(items),
		"cursor":                  cursor,
		"running":                 running,
		"run_state":               runState,
		"hasMore":                 hasMore,
		"supports_steer":          supportsSteer,
		"pending_steer":           len(ctrlSnap.PendingSteer),
		"pending_follow_up":       len(ctrlSnap.PendingFollowUp),
		"pending_steer_items":     ctrlSnap.PendingSteer,
		"pending_follow_up_items": ctrlSnap.PendingFollowUp,
	})
}

// pgConversationMsgDetail lazily returns one step's full detail blob.
func (s *Server) pgConversationMsgDetail(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	seq, ok := pathInt(r, "seq")
	if !ok {
		writeErr(w, 400, "bad seq")
		return
	}
	detail, err := pg.ConvActivityDetail(c.ID, seq)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"detail": detail})
}

// pgStopConversation aborts the in-flight run for one conversation (manual stop —
// the run/stop button in the chat UI). It cancels only THIS session's agent run;
// the P3 trigger queue is untouched, so the agent's next queued fire still starts.
func (s *Server) pgStopConversation(w http.ResponseWriter, r *http.Request) {
	_, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	s.serveStopConversation(w, r, c)
}

func (s *Server) serveStopConversation(w http.ResponseWriter, r *http.Request, c *db.Conversation) {
	busyKey := s.convBusyKey(c.ID)
	s.chatMu.Lock()
	admission := s.retainConversationAdmissionLocked(busyKey)
	admission.stopping++
	cancel := s.chatCancel[busyKey]
	if cancel != nil && s.chatBusy[busyKey] {
		admission.stopped = true
	}
	ctrl := s.chatControl[busyKey]
	// Abort active run immediately without waiting for DB persistence.
	if ctrl != nil {
		ctrl.Abort("chat_stopped_by_user")
	}
	if cancel != nil {
		cancel(agent.AbortChatStoppedByUser)
	}
	s.chatMu.Unlock()
	defer s.releaseConversationAdmission(busyKey, admission)
	defer func() {
		s.chatMu.Lock()
		admission.stopping--
		s.notifyConversationAdmissionLocked(busyKey)
		s.chatMu.Unlock()
	}()
	var clearErr error
	if ctrl != nil {
		if clearErr = admission.lock(r.Context()); clearErr == nil {
			clearErr = ctrl.ClearCtx(r.Context())
			admission.unlock()
		}
		if clearErr != nil {
			log.Printf("[conv %d] clear queued inputs on stop failed: %v", c.ID, clearErr)
		}
	} else if store := s.controlStoreForConv(c.ID); store != nil {
		// Even after a cold restart with no in-memory ControlQueue yet, manual
		// stop must clear any persisted queued inputs left over from before crash.
		if clearErr = admission.lock(r.Context()); clearErr == nil {
			type ctxSaver interface {
				SaveContext(ctx context.Context, steer, followUp []string) error
			}
			if cs, ok := store.(ctxSaver); ok {
				clearErr = cs.SaveContext(r.Context(), nil, nil)
			} else {
				clearErr = store.Save(nil, nil)
			}
			admission.unlock()
		}
		if clearErr != nil {
			log.Printf("[conv %d] clear persisted queued inputs on stop failed: %v", c.ID, clearErr)
		}
	}
	s.cancelChildDelegations(r.Context(), c.ID)
	s.cancelWorkflowSteps(c.ID, "")
	status := "stopping"
	if cancel == nil {
		status = "idle"
	}
	resp := map[string]any{"status": status}
	if clearErr != nil {
		resp["queue_clear_error"] = clearErr.Error()
	}
	writeJSON(w, 200, resp)
}

// pgSteerConversation queues a mid-run steering message (or starts a run if idle).
func (s *Server) pgSteerConversation(w http.ResponseWriter, r *http.Request) {
	s.handleConversationMessage(w, r, "steer")
}

// pgFollowUpConversation queues a post-turn follow-up message (or starts a run if idle).
func (s *Server) pgFollowUpConversation(w http.ResponseWriter, r *http.Request) {
	s.handleConversationMessage(w, r, "follow_up")
}

// pgSendConversationMessage persists the human turn, then either starts a new
// background run or enqueues the input into the active run's steer / follow-up
// queue (never returning 409 just because a turn is already in flight).
func (s *Server) pgSendConversationMessage(w http.ResponseWriter, r *http.Request) {
	s.handleConversationMessage(w, r, "")
}

func (s *Server) handleConversationMessage(w http.ResponseWriter, r *http.Request, forcedMode string) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	s.serveConversationMessage(w, r, pg, c, forcedMode)
}

func (s *Server) serveConversationMessage(w http.ResponseWriter, r *http.Request, pg *db.DB, c *db.Conversation, forcedMode string) {
	if pg != nil {
		if delegated, err := pg.DelegationForChild(c.ID); err != nil {
			writeErr(w, 500, err.Error())
			return
		} else if delegated != nil {
			writeErr(w, 409, "这是委派执行记录，请从父会话发起后续任务")
			return
		}
	}
	var req struct {
		Message       string           `json:"message"`
		Attachments   []chatAttachment `json:"attachments,omitempty"`    // 方式1 上传的文件(路径相对会话工作目录)
		Mode          string           `json:"mode,omitempty"`           // "steer" | "follow_up" (default "follow_up" when busy)
		ThinkingLevel string           `json:"thinking_level,omitempty"` // "" | "adaptive" | "off" | "low" | "medium" | "high"
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if forcedMode != "" {
		mode = forcedMode
	}
	if mode != "" && mode != "steer" && mode != "follow_up" {
		writeErr(w, 400, "mode 仅支持 steer 或 follow_up")
		return
	}
	thinkingLevel := strings.ToLower(strings.TrimSpace(req.ThinkingLevel))
	switch thinkingLevel {
	case "", "adaptive", "off", "low", "medium", "high":
	default:
		writeErr(w, 400, "thinking_level 仅支持 adaptive/off/low/medium/high")
		return
	}
	msg := strings.TrimSpace(req.Message)
	if msg == "" && len(req.Attachments) == 0 {
		writeErr(w, 400, "消息不能为空")
		return
	}
	agentMessage, ok := s.prepareChatMentionMessage(w, msg)
	if !ok {
		return
	}
	// Same resolution as the background runner: honour the agent binding / this
	// conversation's chosen profile before falling back to the global config, so a
	// conversation that picked a valid LLM is not rejected just because no global
	// config is active.
	if s.resolveChatAgent(c) == nil {
		writeErr(w, 503, s.chatUnavailableReason())
		return
	}

	busyKey := s.convBusyKey(c.ID)
	baseDir := ""
	if s.m != nil {
		baseDir = filepath.Join(s.m.dir, "sessions", busyKey)
	}
	composed := composeAgentMessage(agentMessage, req.Attachments, baseDir)
	rejectSteer := mode == "steer" && !s.supportsMidRunSteer(c.AgentKey)
	ua := userActivityWithAttachments(c.AgentKey, msg, req.Attachments)
	ua.Summary = firstLine(msg, 200)
	if ua.Detail == "" {
		ua.Detail = msg
	}

	s.chatMu.Lock()
	admission := s.retainConversationAdmissionLocked(busyKey)
	s.chatMu.Unlock()
	defer s.releaseConversationAdmission(busyKey, admission)
	if err := admission.lock(r.Context()); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "会话暂时不可用，请稍后重试")
		return
	}
	defer admission.unlock()

	s.chatMu.Lock()
	if s.chatSwitching != nil && s.chatSwitching[busyKey] {
		s.chatMu.Unlock()
		w.Header().Set("Retry-After", "2")
		writeErr(w, 409, "会话正在切换分支，请稍后重试")
		return
	}
	if admission.stopping > 0 || admission.stopped {
		s.chatMu.Unlock()
		w.Header().Set("Retry-After", "2")
		writeErr(w, 409, "会话正在停止，请稍后重试")
		return
	}
	if s.chatBusy[busyKey] {
		if mode == "" {
			mode = "follow_up"
		}
		if rejectSteer {
			s.chatMu.Unlock()
			writeErr(w, 409, "当前 Agent 执行器不支持运行中插话纠偏，请使用排队续问或先停止")
			return
		}
		existed := s.chatControl[busyKey] != nil
		ctrl := s.ensureChatControlLocked(busyKey)
		// Release global chatMu BEFORE any DB I/O so slow persistence never blocks
		// other conversations or manual stop requests.
		s.chatMu.Unlock()

		store := s.controlStoreForConv(c.ID)
		if store != nil {
			if err := ctrl.EnsureStoreContext(r.Context(), store); err != nil {
				if !existed {
					s.chatMu.Lock()
					if s.chatControl[busyKey] == ctrl {
						delete(s.chatControl, busyKey)
					}
					s.chatMu.Unlock()
				}
				writeErr(w, 503, fmt.Sprintf("加载会话队列状态失败，请稍后重试：%v", err))
				return
			}
		}
		item := harness.ControlItem{
			Text:          composed,
			ThinkingLevel: thinkingLevel,
		}
		var persist func(context.Context, []string, []string) error
		if durable, ok := store.(db.ConversationControlStore); ok {
			persist = func(ctx context.Context, steer, followUp []string) error {
				return durable.SaveWithActivity(ctx, steer, followUp, ua)
			}
		}
		_, enqErr := ctrl.EnqueueItemCtx(r.Context(), item, mode == "follow_up", persist)
		if enqErr != nil {
			if errors.Is(enqErr, harness.ErrControlQueueFull) {
				writeErr(w, 429, "排队消息已满，请等待当前消息处理完成")
				return
			}
			writeErr(w, 503, fmt.Sprintf("队列持久化失败，未受理消息：%v", enqErr))
			return
		}
		pendingSteer, pendingFollowUp := ctrl.Pending()

		if pg != nil {
			_ = pg.TouchConversation(c.ID)
		}
		status := "queued"
		if mode == "steer" {
			status = "steered"
		}
		writeJSON(w, 202, map[string]any{
			"status":            status,
			"mode":              mode,
			"pending_steer":     pendingSteer,
			"pending_follow_up": pendingFollowUp,
		})
		return
	}
	ctrlExisted := s.chatControl[busyKey] != nil
	runCtx, cancel := s.conversationRunContextLocked(c.ID, busyKey)
	ctrl := s.chatControl[busyKey]
	s.chatMu.Unlock()

	rejectRun := func(err error, message string, dropCtrl bool) {
		cancel(err)
		s.chatMu.Lock()
		s.clearConversationRunLocked(busyKey)
		if dropCtrl && !ctrlExisted && s.chatControl[busyKey] == ctrl {
			delete(s.chatControl, busyKey)
		}
		s.chatMu.Unlock()
		writeErr(w, http.StatusServiceUnavailable, message)
	}
	if store := s.controlStoreForConv(c.ID); store != nil {
		if err := ctrl.EnsureStoreContext(r.Context(), store); err != nil {
			log.Printf("[conv %d] load durable queue before run failed: %v", c.ID, err)
			rejectRun(err, "加载会话队列状态失败，请稍后重试", true)
			return
		}
	}

	// Make the accepted input visible in history before starting the run.
	writeCtx, stopWrite := context.WithTimeout(r.Context(), activityWriteTimeout)
	var activityErr error
	if pg != nil {
		_, activityErr = pg.AppendConvActivityContext(writeCtx, c.ID, ua)
	}
	stopWrite()
	if activityErr != nil {
		log.Printf("[conv %d] append user msg failed: %v", c.ID, activityErr)
		rejectRun(activityErr, "保存对话消息失败，请稍后重试", false)
		return
	}
	if c.Title == "" || c.Title == "新对话" {
		title := firstLine(msg, 40)
		if title == "" {
			title = "附件消息"
		}
		_ = pg.RenameConversation(c.ID, title)
		if s.m.pg.GetBool(db.SettingChatAutoTitle, false) {
			conversationID := c.ID
			agentKey := c.AgentKey
			pinnedProfile := c.LLMProfileID
			promptContent := msg
			if len(req.Attachments) > 0 {
				var names []string
				for _, attachment := range req.Attachments {
					if name := strings.TrimSpace(attachment.Name); name != "" {
						names = append(names, name)
					}
				}
				if len(names) > 0 {
					if promptContent != "" {
						promptContent += "\n"
					}
					promptContent += "附件：" + strings.Join(names, "、")
				}
			}
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				defer cancel()
				var prov llm.RequestProvider
				providerOK := false
				var profileID *int64
				if auxProv, _, ok := s.auxProvider(); ok && auxProv != nil {
					prov, providerOK = auxProv, true
				}
				if !providerOK {
					profileID = s.effectiveProfileForAgent(agentKey, pinnedProfile)
					if profileID != nil {
						prov, _, providerOK = s.providerForProfile(*profileID)
					}
				}
				if !providerOK {
					if active, activeErr := s.m.pg.ActiveProfile(); activeErr == nil && active != nil {
						profileID = &active.ID
						prov, _, providerOK = s.providerForProfile(active.ID)
					} else if activeErr != nil {
						log.Printf("[auto-title] conversation %d active profile lookup failed: %v", conversationID, activeErr)
					}
				}
				if !providerOK || prov == nil {
					log.Printf("[auto-title] conversation %d: no effective profile", conversationID)
					return
				}
				generated, err := agent.GenerateAutoTitle(ctx, prov, promptContent)
				if err != nil {
					log.Printf("[auto-title] conversation %d: %v", conversationID, err)
					return
				}
				if !autoTitleIsUsable(generated) {
					log.Printf("[auto-title] conversation %d: generated title is empty or placeholder", conversationID)
					return
				}
				if err := s.m.pg.RenameConversationIfTitle(conversationID, generated, title); err != nil {
					log.Printf("[auto-title] conversation %d rename failed: %v", conversationID, err)
				}
			}()
		}
	}
	_ = pg.TouchConversation(c.ID)

	// Append the uploaded files' ABSOLUTE paths so the ChatAgent opens them with its
	// Read/Bash tools. baseDir = the agent's per-session CWD (<workDir>/sessions/
	// conv-<id>/), matching chatUpload's landing dir and agent/chat.go's sessionWorkDir
	// — busyKey == convBusyKey(c.ID) == "conv-<id>" == that session id.
	s.launchConversation(runCtx, cancel, c, composed, busyKey, thinkingLevel, msg)
	writeJSON(w, 202, map[string]any{"status": "accepted"})
}

// autoTitleMayReplace protects a user's later rename while allowing the
// asynchronous title completion to replace the initial placeholder/preview.
func autoTitleMayReplace(current, initial string) bool {
	return current == "" || current == "新对话" || current == initial
}

func autoTitleIsUsable(generated string) bool {
	return generated != "" && generated != "新对话"
}

// runConversation launches a background turn for an internal conversation caller.
func (s *Server) runConversation(c *db.Conversation, msg, busyKey string, userMessage ...string) {
	ctx, cancel := s.conversationRunContext(c.ID, busyKey)
	s.launchConversation(ctx, cancel, c, msg, busyKey, "", userMessage...)
}

func (s *Server) launchConversation(ctx context.Context, cancel context.CancelCauseFunc, c *db.Conversation, msg, busyKey, thinkingLevel string, userMessage ...string) {
	if thinkingLevel != "" {
		ctx = agent.WithTurnThinking(ctx, thinkingLevel)
	}
	if auxProv, auxModel, ok := s.auxProvider(); ok && auxProv != nil {
		ctx = agent.WithAuxFastModel(ctx, auxProv, auxModel)
	}
	// Only the human-message handler supplies this field, before adding the
	// attachment manifest. Scheduler/retest prompts must not be labelled as users.
	if len(userMessage) == 1 {
		ctx = intercept.WithReviewContext(ctx, "", intercept.ReviewBackground{Source: intercept.BackgroundUserMessage, Text: userMessage[0]})
	}
	go s.runConversationTurn(ctx, cancel, c, msg, busyKey)
}

func (s *Server) runConversationSync(c *db.Conversation, msg, busyKey string) {
	ctx, cancel := s.conversationRunContext(c.ID, busyKey)
	s.runConversationTurn(ctx, cancel, c, msg, busyKey)
}

// Register cancellation before returning 202, so an immediate stop/delete cannot
// miss a background goroutine which has not started yet.
func (s *Server) conversationRunContext(id int64, busyKey string) (context.Context, context.CancelCauseFunc) {
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	return s.conversationRunContextLocked(id, busyKey)
}

func (s *Server) conversationRunContextLocked(id int64, busyKey string) (context.Context, context.CancelCauseFunc) {
	ctx, cancel := context.WithCancelCause(intercept.WithConvID(s.ctx, id))
	s.chatBusy[busyKey] = true
	s.chatCancel[busyKey] = cancel
	ctrl := s.ensureChatControlLocked(busyKey)
	return agent.WithSessionControl(ctx, ctrl), cancel
}

func (s *Server) settleConversationTurn(ctx context.Context, cancel context.CancelCauseFunc, c *db.Conversation, busyKey string, executionErr error) {
	defer cancel(agent.AbortChatTurnFinished)
	s.chatMu.Lock()
	admission := s.retainConversationAdmissionLocked(busyKey)
	s.chatMu.Unlock()
	defer s.releaseConversationAdmission(busyKey, admission)
	_ = admission.lock(context.Background())
	defer admission.unlock()
	s.chatMu.Lock()
	ctrl := s.chatControl[busyKey]
	s.chatMu.Unlock()

	// The gate prevents a sender from publishing to an old queue after we go idle.
	cleanCtx, cleanCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cleanCancel()
	stopped := errors.Is(context.Cause(ctx), agent.AbortChatStoppedByUser)
	if ctrl != nil {
		if stopped {
			if err := ctrl.ClearCtx(cleanCtx); err != nil {
				log.Printf("[conv %d] clear queue after user stop failed: %v", c.ID, err)
			}
		} else if err := ctrl.ClearSteerCtx(cleanCtx); err != nil {
			log.Printf("[conv %d] clear leftover steer failed: %v", c.ID, err)
		}
	}

	// The runner acknowledges this item after checkpointing its prompt.
	// Keep the idempotent fallback for executors without that hook.
	if turnItemID := agent.TurnControlItemFrom(ctx); ctrl != nil && turnItemID != "" {
		if err := ctrl.AckCtx(cleanCtx, turnItemID); err != nil {
			log.Printf("[conv %d] ack follow-up %s failed: %v", c.ID, turnItemID, err)
		}
	}

	var next harness.ControlItem
	if executionErr == nil && ctx.Err() == nil && ctrl != nil {
		owner := harness.ControlOwner{RunID: fmt.Sprintf("conv-%d-%d", c.ID, time.Now().UnixNano())}
		claimed, err := ctrl.ClaimFollowUpCtx(cleanCtx, owner, harness.DeliveryOneAtATime)
		if err != nil {
			log.Printf("[conv %d] claim follow-up failed: %v", c.ID, err)
		} else if len(claimed) > 0 {
			next = claimed[0]
		}
	}
	s.chatMu.Lock()
	// Stop cancels under chatMu. Either it cancels this context before the
	// handoff, or it sees the next cancel registered here.
	if next.ID != "" && ctx.Err() == nil && admission.stopping == 0 {
		nextCtx, nextCancel := s.conversationRunContextLocked(c.ID, busyKey)
		s.chatMu.Unlock()
		nextConv := c
		if s.m != nil && s.m.pg != nil {
			fresh, err := s.m.pg.GetConversation(c.ID)
			if err == nil && fresh == nil {
				nextCancel(agent.AbortChatStoppedByUser)
				s.chatMu.Lock()
				s.clearConversationRunLocked(busyKey)
				delete(s.chatControl, busyKey)
				s.chatMu.Unlock()
				return
			}
			if err == nil && fresh != nil {
				nextConv = fresh
			}
		}
		nextCtx = agent.WithTurnControlItem(nextCtx, next.ID)
		s.launchConversation(nextCtx, nextCancel, nextConv, next.Text, busyKey, next.ThinkingLevel, next.Text)
		return
	}
	if !stopped && errors.Is(context.Cause(ctx), agent.AbortChatStoppedByUser) && ctrl != nil {
		s.chatMu.Unlock()
		if err := ctrl.ClearCtx(cleanCtx); err != nil {
			log.Printf("[conv %d] clear queue after user stop failed: %v", c.ID, err)
		}
		s.chatMu.Lock()
	}
	s.clearConversationRunLocked(busyKey)
	if ctrl == nil || !ctrl.HasFollowUp() {
		delete(s.chatControl, busyKey)
	}
	s.chatMu.Unlock()
}

func (s *Server) runConversationTurn(ctx context.Context, cancel context.CancelCauseFunc, c *db.Conversation, msg, busyKey string) (executionErr error) {
	ctx = agent.WithConversationTaskContext(ctx, c.TaskContext)
	ctx = s.prepareDelegationContext(ctx, c)
	if c.AgentKey == "review_assistant" {
		var taskID int64
		if s.m.pg.QueryRow(`SELECT r.task_id FROM agent_task_runs r JOIN agent_delegations d ON d.id=r.review_delegation_id WHERE d.child_conversation_id=$1`, c.ID).Scan(&taskID) == nil {
			ctx = agent.WithTaskEvidenceReview(ctx, taskID)
		}
	}
	executionErr = fmt.Errorf("Agent 未能启动")
	defer func() {
		reason, _, _, _ := agent.AbortReason(ctx)
		stoppedByUser := reason == "chat_stopped_by_user"
		if stoppedByUser {
			if frame, _ := ctx.Value(delegationContextKey{}).(*delegationContext); frame != nil && frame.Depth == 0 {
				s.cancelWorkflowSteps(c.ID, frame.RunID)
				if rows, err := s.m.pg.AgentTaskRuns(c.ID); err == nil {
					for _, row := range rows {
						if row.RootRunID == frame.RunID && !row.Collected {
							if task := s.m.ResolveTask(fmt.Sprint(row.TaskID)); task != nil {
								_ = s.blockAgentTask(&row, task, "用户停止了总控会话；已保留当前进度，等待明确恢复")
							}
						}
					}
				}
			}
		}
		s.settleConversationTurn(ctx, cancel, c, busyKey, executionErr)
	}()
	if c.AgentKey == db.C2AgentKey && !s.c2Available() {
		_, _ = s.m.pg.AppendConvActivity(c.ID, db.Activity{Kind: "result", Worker: db.C2AgentKey, IsError: true, Summary: "C2 Agent开关关闭或模拟服务未配置", Detail: "C2 Agent未启动，未发出适配器请求。"})
		return errors.New("C2 Agent开关关闭或模拟服务未配置")
	}
	// Only the first turn executes a historical retest. Follow-up conversation
	// turns may explain the sealed result; the result tool refuses to overwrite it.
	finishStatus, finishReason := "failed", "Agent 未能启动"
	if c.AgentKey == "reporter" {
		manualReview, err := s.isHistoricalFindingReview(c.ID)
		if err != nil {
			finishReason = err.Error()
			_, _ = s.m.pg.Exec(`UPDATE finding_case_review_runs SET state='failed',error=$2 WHERE conversation_id=$1`, c.ID, finishReason)
			return
		}
		if manualReview {
			ctx = agent.WithFindingCaseReview(ctx)
		}
		defer func() {
			state := "done"
			reason := ""
			if finishStatus != "completed" || ctx.Err() != nil {
				state = "failed"
				reason = finishReason
				if ctx.Err() != nil {
					reason = "整理已停止或服务关闭"
				}
			}
			if state == "done" && manualReview {
				if err := s.validateFindingReviewCompletion(c.ID); err != nil {
					state, reason = "failed", err.Error()
				}
			}
			_, _ = s.m.pg.Exec(`UPDATE finding_case_review_runs SET state=$2,error=$3 WHERE conversation_id=$1 AND state='running'`, c.ID, state, reason)
		}()
	}
	if c.AgentKey == db.FindingRetestAgentKey {
		// Read without the run cancellation so an immediate stop still seals pending.
		r, err := s.m.pg.FindingRetestForConversation(context.Background(), c.ID)
		if err != nil {
			// The sealing defer below needs r.ID, which we do not have here. Seal by
			// conversation instead, otherwise the row stays 'pending' forever.
			log.Printf("[conv %d] load retest: %v", c.ID, err)
			if err := s.m.pg.FailPendingRetestForConversation(c.ID, "复测状态读取失败，请重新发起"); err != nil {
				log.Printf("[conv %d] seal retest: %v", c.ID, err)
			}
			return
		}
		if r != nil && r.Status == "pending" {
			defer func() {
				if ctx.Err() != nil {
					finishStatus, finishReason = "stopped", "复测已停止或服务已关闭"
				}
				s.finishRetest(r.ID, finishStatus, finishReason)
			}()
			var cleanup func()
			ctx, cleanup, err = s.retestRunContext(ctx, r)
			if err != nil {
				finishReason = err.Error()
				return
			}
			defer cleanup()
			if ctx.Err() != nil {
				return
			}
			started, err := s.m.pg.StartFindingRetest(ctx, r.ID)
			if err != nil {
				finishReason = err.Error()
				return
			}
			if !started {
				return
			}
		}
		if r == nil {
			finishReason = "未关联漏洞复现/复测记录，请从业务入口发起"
			return
		}
		if r.Status != "pending" {
			var cleanup func()
			ctx, cleanup, err = s.retestRunContext(ctx, r)
			if err != nil {
				finishReason = err.Error()
				return
			}
			defer cleanup()
		}
	}
	if ctx.Err() != nil {
		return
	}
	// precedence: the conversation agent's own binding → this conversation's pin → global.
	ca := s.resolveChatAgent(c)
	if ca == nil {
		finishReason = s.chatUnavailableReason()
		return
	}
	pg := s.m.pg
	maxTurns := s.agentMaxTurns(c.AgentKey)
	maxDuration := time.Duration(s.agentRunSeconds(c.AgentKey)) * time.Second
	webSearch := false
	if a, err := pg.GetAgentByKey(c.AgentKey); err == nil && a != nil {
		webSearch = a.WebSearch
	}
	sessionID := s.convBusyKey(c.ID) // "conv-<id>" transcript session
	var lastThinkingPersist time.Time
	emit := func(rec db.Activity) {
		if rec.Kind == "progress" && strings.HasPrefix(rec.Summary, "思考中（") {
			now := time.Now()
			if !lastThinkingPersist.IsZero() && now.Sub(lastThinkingPersist) < 5*time.Second {
				return
			}
			lastThinkingPersist = now
		}
		baseCtx := context.WithoutCancel(ctx)
		timeout := activityWriteTimeout
		if rec.Kind == "progress" {
			baseCtx = ctx
			timeout = progressActivityWriteTimeout
		}
		writeCtx, cancelWrite := context.WithTimeout(baseCtx, timeout)
		defer cancelWrite()
		if _, err := pg.AppendConvActivityContext(writeCtx, c.ID, rec); err != nil {
			log.Printf("[conv %d] append activity failed: %v", c.ID, err)
		}
	}
	// On a manual stop ctx is cancelled; Chat already emits a clean "已手动停止"
	// step, so skip the raw-error entry — only surface genuine failures.
	if _, err := ca.Chat(ctx, c.AgentKey, sessionID, msg, maxTurns, maxDuration, webSearch, emit); err != nil {
		executionErr = err
		finishReason = err.Error()
		if ctx.Err() == nil {
			_, _ = pg.AppendConvActivity(c.ID, db.Activity{Worker: c.AgentKey, Kind: "text", IsError: true,
				Summary: "（出错：" + err.Error() + "）", Detail: err.Error()})
		}
	} else {
		executionErr = nil
		finishStatus, finishReason = "completed", ""
	}
	_ = pg.TouchConversation(c.ID)
	return executionErr
}

// triggerBehavior is an agent's cached P3 trigger post-processing策略 (see the
// agents table trigger_* columns). Read once per fire in StartTriggeredRun so the
// pump never touches the DB while holding queueMu.
type triggerBehavior struct {
	runMode     string // serial | parallel
	mergeMode   string // by_task | all | none (serial 用;parallel 忽略,每条各自一个会话)
	maxParallel int    // parallel 用的每 agent 并发上限;<=0=不限
}

// readTriggerBehavior loads an agent's策略, falling back to safe defaults
// (serial / all / 5) on any error or unknown enum value.
func (s *Server) readTriggerBehavior(agentKey string) triggerBehavior {
	b := triggerBehavior{runMode: "serial", mergeMode: "all", maxParallel: 5}
	if s.m.pg == nil {
		return b
	}
	a, err := s.m.pg.GetAgentByKey(agentKey)
	if err != nil || a == nil {
		return b
	}
	if a.TriggerRunMode == "parallel" {
		b.runMode = "parallel"
	}
	switch a.TriggerMergeMode {
	case "by_task", "all", "none":
		b.mergeMode = a.TriggerMergeMode
	}
	b.maxParallel = a.TriggerMaxParallel
	return b
}

// StartTriggeredRun enqueues a P3 trigger fire for agentKey and pumps the queue. The
// agent's策略 decides concurrency + merge: serial → run one at a time (optionally
// merging by task / all / none); parallel → run each fire in its own concurrent
// conversation up to trigger_max_parallel. Distinct agents always run concurrently.
func (s *Server) StartTriggeredRun(agentKey, title, message string, taskID int64, mergeable bool, taskDesc, taskGoal string) {
	s.startTriggeredRun(agentKey, title, message, taskID, mergeable, taskDesc, taskGoal, 0)
}

func (s *Server) StartTriggeredRunWithConversation(agentKey, title, message string, taskID int64, mergeable bool, taskDesc, taskGoal string, conversationID int64) {
	s.startTriggeredRun(agentKey, title, message, taskID, mergeable, taskDesc, taskGoal, conversationID)
}

func (s *Server) isFlagFastTrackTask(taskID int64, taskDesc, taskGoal string) bool {
	if strings.TrimSpace(taskDesc) == "" && strings.TrimSpace(taskGoal) == "" && taskID > 0 && s.m != nil {
		if t := s.m.ResolveTask(strconv.FormatInt(taskID, 10)); t != nil {
			taskDesc, taskGoal = t.Description, t.Goal
		} else if s.m.pg != nil {
			if row, err := s.m.pg.GetTask(taskID); err == nil && row != nil {
				taskDesc, taskGoal = row.Description, row.Goal
			}
		}
	}
	return agent.ShouldUseFlagFastTrack(taskDesc, taskGoal)
}

func (s *Server) startTriggeredRun(agentKey, title, message string, taskID int64, mergeable bool, taskDesc, taskGoal string, conversationID int64) {
	if s.m.pg == nil || s.resolveChatAgent(&db.Conversation{AgentKey: agentKey}) == nil {
		return
	}
	// On Flag / TSecBench fast-track tasks, skip automatic background reporter
	// runs so flag scoring does not burn minutes generating SRC Markdown dossiers
	// (manual user-initiated report runs with conversationID > 0 remain allowed).
	if agentKey == "reporter" && conversationID == 0 && s.isFlagFastTrackTask(taskID, taskDesc, taskGoal) {
		log.Printf("[fast-track] skip automatic reporter for flag/benchmark task #%d", taskID)
		return
	}
	// A trigger body can outlive a prompt/trigger migration when it was queued
	// before a restart. Never let the retired structured-reproduction contract
	// enter a new reporter conversation; keep the tool event context after the
	// marker so the report still has the original finding payload.
	if agentKey == "reporter" && strings.Contains(message, "update_finding_reproduction") {
		message = normalizeReporterTriggerMessage(message)
	}
	cfg := s.readTriggerBehavior(agentKey) // DB read BEFORE the lock (never under queueMu)
	s.queueMu.Lock()
	s.triggerCfg[agentKey] = cfg
	s.triggerQ[agentKey] = append(s.triggerQ[agentKey], triggeredRun{conversationID: conversationID, agentKey: agentKey, title: title, message: message, taskID: taskID, taskDesc: taskDesc, taskGoal: taskGoal, mergeable: mergeable})
	s.pumpLocked(agentKey)
	s.queueMu.Unlock()
}

func normalizeReporterTriggerMessage(message string) string {
	const marker = "【本次由工具调用触发】"
	if i := strings.Index(message, marker); i >= 0 {
		return reporterToolCallMessage + message[i:]
	}
	return reporterToolCallMessage
}

const defaultEvolverDeferInterval = 30 * time.Second

func (s *Server) shouldDeferAutoEvolver(agentKey string) bool {
	if agentKey != evolverAgentKey {
		return false
	}
	if s.evolverBusyCheck != nil {
		return s.evolverBusyCheck()
	}
	if s.m == nil || s.engine == nil {
		return false
	}
	return s.runningTaskCount("") > 0
}

// scheduleEvolverRetryLocked schedules one coalesced re-pump for deferred
// automatic evolver triggers. Caller holds queueMu.
func (s *Server) scheduleEvolverRetryLocked() {
	if s.evolverDeferTimer != nil {
		return
	}
	delay := s.evolverDeferInterval
	if delay <= 0 {
		delay = defaultEvolverDeferInterval
	}
	s.evolverDeferTimer = time.AfterFunc(delay, func() {
		s.queueMu.Lock()
		s.evolverDeferTimer = nil
		if s.ctx == nil || s.ctx.Err() == nil {
			s.pumpLocked(evolverAgentKey)
		}
		s.queueMu.Unlock()
	})
}

// wakeDeferredEvolver re-checks deferred background evolver triggers once
// active tasks finish so offline reflection starts promptly when idle.
func (s *Server) wakeDeferredEvolver() {
	if s == nil {
		return
	}
	s.queueMu.Lock()
	defer s.queueMu.Unlock()
	if len(s.triggerQ[evolverAgentKey]) == 0 {
		return
	}
	if s.evolverDeferTimer != nil {
		s.evolverDeferTimer.Stop()
		s.evolverDeferTimer = nil
	}
	s.pumpLocked(evolverAgentKey)
}

// pumpLocked launches queued fires for one agent up to its concurrency limit, then
// returns. Serial → limit 1; parallel → limit = maxParallel (<=0 → unlimited). Each
// launched run re-pumps on completion (runAndPump) to fill the freed slot. Caller
// holds queueMu.
func (s *Server) pumpLocked(agentKey string) {
	if s.ctx != nil && s.ctx.Err() != nil {
		return
	}
	if agentKey == evolverAgentKey && len(s.triggerQ[agentKey]) > 0 && s.triggerQ[agentKey][0].conversationID == 0 && s.shouldDeferAutoEvolver(agentKey) {
		s.scheduleEvolverRetryLocked()
		return
	}
	cfg := s.triggerCfg[agentKey]
	limit := 1
	if cfg.runMode == "parallel" {
		if cfg.maxParallel <= 0 {
			limit = math.MaxInt
		} else {
			limit = cfg.maxParallel
		}
	}
	for s.triggerActive[agentKey] < limit && len(s.triggerQ[agentKey]) > 0 {
		if agentKey == evolverAgentKey && s.triggerQ[agentKey][0].conversationID == 0 && s.shouldDeferAutoEvolver(agentKey) {
			s.scheduleEvolverRetryLocked()
			break
		}
		item := s.nextTriggerRun(agentKey, cfg)
		s.triggerActive[agentKey]++
		go s.runAndPump(agentKey, item)
	}
}

// runAndPump runs one fire to completion, then decrements the active counter and
// re-pumps to fill the freed slot (cleaning up the agent's maps when fully idle).
func (s *Server) runAndPump(agentKey string, item triggeredRun) {
	s.runTriggeredRun(item)
	s.queueMu.Lock()
	s.triggerActive[agentKey]--
	if s.triggerActive[agentKey] <= 0 && len(s.triggerQ[agentKey]) == 0 {
		delete(s.triggerActive, agentKey)
		delete(s.triggerQ, agentKey)
		delete(s.triggerCfg, agentKey)
	} else {
		s.pumpLocked(agentKey)
	}
	s.queueMu.Unlock()
}

// nextTriggerRun pops the next run from the agent's queue per the merge mode:
//
//	parallel / none → one head item, no merge
//	by_task         → head + all queued same-task mergeable fires merged into one
//	all             → the ENTIRE queue merged into one run (regardless of task/type)
//
// Caller holds queueMu.
func (s *Server) nextTriggerRun(agentKey string, cfg triggerBehavior) triggeredRun {
	q := s.triggerQ[agentKey]
	if q[0].conversationID > 0 || cfg.runMode == "parallel" || cfg.mergeMode == "none" {
		s.triggerQ[agentKey] = q[1:]
		return q[0]
	}
	hasManual := false
	for _, item := range q {
		if item.conversationID > 0 {
			hasManual = true
		}
	}
	if cfg.mergeMode == "all" && !hasManual {
		s.triggerQ[agentKey] = q[:0:0]
		return mergeAllRuns(q)
	}
	// by_task: head + same-task mergeable fires.
	head := q[0]
	if !head.mergeable || head.taskID == 0 {
		s.triggerQ[agentKey] = q[1:]
		return head
	}
	group := []triggeredRun{head}
	rest := q[:0:0] // keep non-matching items in order
	for _, it := range q[1:] {
		if it.conversationID == 0 && it.mergeable && it.taskID == head.taskID {
			group = append(group, it)
		} else {
			rest = append(rest, it)
		}
	}
	s.triggerQ[agentKey] = rest
	return mergeTriggeredRuns(group)
}

// taskContextHeader renders a task's description/goal once. Same-task fires share
// this block, so the scheduler no longer repeats it per event (a long task goal
// times N fires was the dominant bloat). Returns "" for interval/none triggers
// (taskID==0, no task context). desc/goal are truncated to keep even a single copy
// bounded.
func taskContextHeader(taskID int64, desc, goal string) string {
	if desc == "" && goal == "" {
		// No task context to show (interval/none fire, or a merged run that already
		// embedded its per-task headers and cleared these fields).
		return ""
	}
	if goal != "" {
		return fmt.Sprintf("【任务 #%d %s（目标：%s）】", taskID, trunc(desc, 200), trunc(goal, 500))
	}
	return fmt.Sprintf("【任务 #%d %s】", taskID, trunc(desc, 200))
}

// finalTriggerMessage renders the message actually sent to the agent for a single
// (non-merged) fire: the task-context header (written once) followed by the event
// body. Merged runs embed their per-task headers inline and clear taskDesc/taskGoal,
// so this returns their message unchanged.
func finalTriggerMessage(item triggeredRun) string {
	if h := taskContextHeader(item.taskID, item.taskDesc, item.taskGoal); h != "" {
		return h + "\n" + item.message
	}
	return item.message
}

// mergeTriggeredRuns folds several same-task event fires into one run: the shared
// task-context header written ONCE, then each fire's event body, so the agent handles
// the task's burst in a single conversation without repeating the (possibly long)
// task description/goal per event.
func mergeTriggeredRuns(items []triggeredRun) triggeredRun {
	if len(items) == 1 {
		return items[0]
	}
	first := items[0]
	var b strings.Builder
	fmt.Fprintf(&b, "【本会话合并了任务 #%d 的 %d 条触发事件，请一并处理】\n", first.taskID, len(items))
	if h := taskContextHeader(first.taskID, first.taskDesc, first.taskGoal); h != "" {
		fmt.Fprintf(&b, "%s\n", h) // same task → task context appears once
	}
	for i, it := range items {
		fmt.Fprintf(&b, "\n── 触发 %d ──\n%s\n", i+1, it.message)
	}
	return triggeredRun{
		agentKey:  first.agentKey,
		title:     fmt.Sprintf("合并触发 · task#%d · %d 条", first.taskID, len(items)),
		message:   b.String(),
		taskID:    first.taskID,
		mergeable: true,
		// taskDesc/taskGoal left empty: header already embedded above.
	}
}

// mergeAllRuns folds the ENTIRE queued burst into one run (merge_mode='all'),
// regardless of type. Events are grouped by task (tasks in first-appearance order,
// events in their original order within a task), so each task's context header — and
// its possibly long description/goal — is written exactly ONCE even when fires from
// different tasks interleave in the queue. Cross-task chronology is not preserved
// (event bodies carry no timestamps, so per-task grouping reads better for the agent).
func mergeAllRuns(items []triggeredRun) triggeredRun {
	if len(items) == 1 {
		return items[0]
	}
	first := items[0]
	order := []int64{}
	groups := map[int64][]triggeredRun{}
	for _, it := range items {
		if _, seen := groups[it.taskID]; !seen {
			order = append(order, it.taskID)
		}
		groups[it.taskID] = append(groups[it.taskID], it)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "【本会话合并了队列中的 %d 条触发事件（共 %d 个任务），请一并处理】\n", len(items), len(order))
	seq := 0
	for _, tid := range order {
		g := groups[tid]
		if h := taskContextHeader(tid, g[0].taskDesc, g[0].taskGoal); h != "" {
			fmt.Fprintf(&b, "\n%s\n", h) // same task → context appears once, even if interleaved
		}
		for _, it := range g {
			seq++
			fmt.Fprintf(&b, "\n── 触发 %d（task#%d）──\n%s\n", seq, tid, it.message)
		}
	}
	return triggeredRun{
		agentKey:  first.agentKey,
		title:     fmt.Sprintf("合并触发 · 全部 · %d 条", len(items)),
		message:   b.String(),
		taskID:    first.taskID,
		taskIDs:   order,
		mergeable: true,
		// taskDesc/taskGoal left empty: per-task headers already embedded above.
	}
}

// runTriggeredRun creates the conversation for one queued fire, records the human
// turn, and runs it synchronously (blocks until the run ends). recover keeps a
// panic from killing the drain loop and wedging the agent's queue.
func (s *Server) admitTriggeredConversation(c *db.Conversation, busyKey string) (context.Context, context.CancelCauseFunc) {
	s.chatMu.Lock()
	admission := s.retainConversationAdmissionLocked(busyKey)
	defer s.releaseConversationAdmission(busyKey, admission)
	for s.ctx.Err() == nil {
		if !s.chatBusy[busyKey] && !s.chatSwitching[busyKey] && admission.stopping == 0 {
			ctx, cancel := s.conversationRunContextLocked(c.ID, busyKey)
			s.chatMu.Unlock()
			return ctx, cancel
		}
		changed := admission.changed
		s.chatMu.Unlock()
		select {
		case <-changed:
		case <-s.ctx.Done():
		}
		s.chatMu.Lock()
	}
	s.chatMu.Unlock()
	return nil, nil
}

func (s *Server) runTriggeredRun(item triggeredRun) {
	defer func() {
		if r := recover(); r != nil {
			if item.conversationID > 0 {
				_, _ = s.m.pg.Exec(`UPDATE finding_case_review_runs SET state='failed',error=$2 WHERE conversation_id=$1`, item.conversationID, fmt.Sprint(r))
			}
			log.Printf("[trigger] run for %s panicked: %v", item.agentKey, r)
		}
	}()
	pg := s.m.pg
	var task *db.Task
	if item.taskID > 0 {
		var err error
		task, err = pg.GetTask(item.taskID)
		if err != nil || task == nil {
			log.Printf("[trigger] linked task %d unavailable for %s", item.taskID, item.agentKey)
			return
		}
	}
	var c *db.Conversation
	var err error
	if item.conversationID > 0 {
		c, err = pg.GetConversation(item.conversationID)
	} else {
		c, err = pg.CreateConversation(item.agentKey, firstLine(item.title, 60), nil)
	}
	if err != nil || c == nil {
		if item.conversationID > 0 {
			_, _ = pg.Exec(`UPDATE finding_case_review_runs SET state='failed',error='整理会话不可用' WHERE conversation_id=$1`, item.conversationID)
		}
		log.Printf("[trigger] create conversation for %s failed: %v", item.agentKey, err)
		return
	}
	busyKey := s.convBusyKey(c.ID)
	ctx, cancel := s.admitTriggeredConversation(c, busyKey)
	if cancel == nil {
		return
	}
	if item.conversationID > 0 {
		fresh, getErr := pg.GetConversation(c.ID)
		if getErr != nil || fresh == nil {
			cancel(agent.AbortChatStoppedByUser)
			s.chatMu.Lock()
			s.clearConversationRunLocked(busyKey)
			s.chatMu.Unlock()
			return
		}
		c = fresh
		_, _ = pg.Exec(`UPDATE finding_case_review_runs SET state='running' WHERE conversation_id=$1`, item.conversationID)
	}
	msg := finalTriggerMessage(item) // prepend the task-context header for single (non-merged) fires
	if _, err := pg.AppendConvActivity(c.ID, db.Activity{Worker: item.agentKey, Kind: "user", Summary: firstLine(msg, 200), Detail: msg}); err != nil {
		if isFKViolation(err) {
			cancel(agent.AbortChatStoppedByUser)
			s.chatMu.Lock()
			s.clearConversationRunLocked(busyKey)
			s.chatMu.Unlock()
			return
		}
		log.Printf("[trigger] append msg failed: %v", err)
	}
	if task != nil {
		ctx = agent.WithRunInfo(ctx, agent.RunInfo{TaskID: task.ID, ExplorationID: task.ExplorationID})
		ctx = agent.WithBatchTaskIDs(ctx, batchTaskIDs(item.taskIDs))
		ctx = llmrec.WithTaskID(ctx, strconv.FormatInt(task.ID, 10))
	}
	s.runConversationTurn(ctx, cancel, c, msg, busyKey)
}

// batchTaskIDs keeps only real task ids of a merged batch; nil unless it spans several tasks.
func batchTaskIDs(ids []int64) []int64 {
	var out []int64
	for _, id := range ids {
		if id > 0 {
			out = append(out, id)
		}
	}
	if len(out) < 2 {
		return nil
	}
	return out
}

// firstLine returns a single-line, length-capped preview (shared with summaries).
func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len([]rune(s)) > max {
		s = string([]rune(s)[:max]) + "…"
	}
	return s
}
