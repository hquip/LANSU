package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"lansu/agent"
	"lansu/db"
	authstate "lansu/identity"
	"lansu/intercept"
	actool "xbai/tool"
)

type authenticationWaitState struct {
	mu           sync.Mutex
	logins       map[string]*sync.Mutex
	waitDuration time.Duration // tests may shorten the bounded human wait
}

func (s *Server) identityLoginLock(taskID int64, profileID string) *sync.Mutex {
	s.authWait.mu.Lock()
	defer s.authWait.mu.Unlock()
	if s.authWait.logins == nil {
		s.authWait.logins = map[string]*sync.Mutex{}
	}
	key := identityBrowserKey(taskID, profileID)
	if s.authWait.logins[key] == nil {
		s.authWait.logins[key] = &sync.Mutex{}
	}
	return s.authWait.logins[key]
}

func (s *Server) completeIdentityWaits(ctx context.Context, p authstate.Profile) error {
	if p.State != "verified" || !p.ValidUntil.After(time.Now()) {
		return nil
	}
	_, err := s.m.pg.CompleteAuthRequests(ctx, p.TaskID, p.ID, p.Version)
	return err
}

func (s *Server) publishAuthWait(r *db.AuthRequest, summary string) {
	metadata, _ := json.Marshal(map[string]any{"auth_request": map[string]any{"id": r.ID, "task_id": fmt.Sprint(r.TaskID), "profile_id": r.ProfileID, "kind": r.Kind, "state": r.State}})
	activity := db.Activity{Worker: r.AgentKey, Kind: "progress", Summary: summary, Metadata: metadata}
	if task := s.m.ResolveTask(fmt.Sprint(r.TaskID)); task != nil {
		if s.engine != nil {
			s.engine.emitActivity(task, activity)
		} else {
			_, _ = task.Store.AppendActivity(activity)
			task.Notify()
		}
	}
	seen := map[int64]bool{}
	for _, id := range []*int64{r.ConversationID, r.ControllerConversationID} {
		if id != nil && !seen[*id] {
			seen[*id] = true
			_, _ = s.m.pg.AppendConvActivity(*id, activity)
		}
	}
	if r.State == "pending" {
		s.sendOperatorAlertAsync(OperatorAlert{
			TaskID:    r.TaskID,
			Kind:      "auth_wait",
			Title:     fmt.Sprintf("登录身份认证等待处理（%s）", r.Kind),
			Detail:    fmt.Sprintf("%s（身份引用：%s）", summary, r.ProfileID),
			DedupeKey: fmt.Sprintf("auth_wait|%d|%s|%s", r.TaskID, r.ProfileID, r.Kind),
			Cooldown:  5 * time.Minute,
		})
	}
}

func (s *Server) awaitIdentityAuthentication(ctx context.Context, taskID int64, p authstate.Profile, kind string, reserved ...*db.AuthRequest) (authstate.Profile, error) {
	if p.State == "verified" && p.ValidUntil.After(time.Now()) {
		return p, nil
	}
	info := agent.RunInfoFrom(ctx)
	request := db.AuthRequest{TaskID: taskID, ProfileID: p.ID, ProfileVersion: p.Version, AgentKey: "mainagent", OwnerKey: "main", Kind: kind}
	if info.IntentID > 0 {
		request.IntentID = &info.IntentID
		request.OwnerKey = fmt.Sprintf("intent:%d", info.IntentID)
		request.AgentKey = "worker"
		if row, e := s.m.pg.AgentTaskRun(taskID); e == nil && row != nil {
			request.AgentKey = row.ExecutionAgent
		}
	}
	if conversation := intercept.ConvIDFromContext(ctx); conversation > 0 {
		request.ConversationID = &conversation
		request.OwnerKey = fmt.Sprintf("conversation:%d", conversation)
		if c, e := s.m.pg.GetConversation(conversation); e == nil && c != nil {
			request.AgentKey = c.AgentKey
		}
	}
	var controller int64
	if s.m.pg.QueryRowContext(ctx, "SELECT conversation_id FROM agent_task_runs WHERE task_id=$1", taskID).Scan(&controller) == nil && controller > 0 {
		request.ControllerConversationID = &controller
	}
	duration := s.authWait.waitDuration
	if duration <= 0 {
		duration = 15 * time.Minute
	}
	request.ExpiresAt = time.Now().Add(duration)
	var r *db.AuthRequest
	created := false
	var err error
	if len(reserved) > 0 && reserved[0] != nil {
		r = reserved[0]
	} else {
		latest, _, e := s.identityStore().Load(ctx, taskID, p.ID)
		if e != nil {
			return p, e
		}
		if latest.State == "verified" && latest.ValidUntil.After(time.Now()) {
			return latest, nil
		}
		r, created, err = s.m.pg.CreateAuthRequest(ctx, request)
		if err != nil {
			return p, err
		}
	}
	continued := false
	defer func() {
		if continued {
			return
		}
		finish, stop := context.WithTimeout(context.Background(), 4*time.Second)
		defer stop()
		_ = s.m.pg.EndAuthRequest(finish, r.ID, "cancelled", "execution_stopped")
	}()
	if err = ctx.Err(); err != nil {
		return p, err
	}
	if created {
		s.publishAuthWait(r, "等待你完成登录认证；请处理认证卡片，原执行会保留在此处")
	}
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	for {
		if err = ctx.Err(); err != nil {
			return p, err
		}
		current, e := s.m.pg.AuthRequest(ctx, r.ID)
		if e != nil {
			return p, errors.New("认证请求已撤销或任务已移除")
		}
		if (current.TaskPaused || isTerminalStatus(current.TaskStatus)) && !s.liveRetestAuthentication(ctx, taskID) {
			return p, errors.New("原执行已暂停或结束；认证不会自动恢复该任务")
		}
		if !current.ExpiresAt.After(time.Now()) && current.State == "pending" {
			_ = s.m.pg.EndAuthRequest(ctx, r.ID, "expired", "authentication_timeout")
			return p, errors.New("等待人工认证已超时，执行进度已保留")
		}
		switch current.State {
		case "verified":
			latest, _, e := s.identityStore().Load(ctx, taskID, p.ID)
			if e != nil || latest.State != "verified" || !latest.ValidUntil.After(time.Now()) || latest.Version < current.ProfileVersion {
				return p, errors.New("登录资料已变化，请重新核对身份")
			}
			if err = ctx.Err(); err != nil {
				return p, err
			}
			consumed, e := s.m.pg.ConsumeAuthRequest(ctx, r.ID, latest.Version)
			if e != nil {
				return p, errors.New("认证结果交接失败")
			}
			if !consumed {
				if current.ResumedAt != nil {
					return p, errors.New("认证结果已被原执行收取")
				}
				select {
				case <-ctx.Done():
					return p, ctx.Err()
				case <-tick.C:
					continue
				}
			}
			continued = true
			s.publishAuthWait(current, "登录身份已核对，结果已交回原 Agent；继续原有执行")
			return latest, nil
		case "cancelled", "expired", "interrupted":
			return p, errors.New("人工认证已取消、过期或中断；不要自动重试登录")
		}
		select {
		case <-ctx.Done():
			return p, ctx.Err()
		case <-tick.C:
		}
	}
}

func (s *Server) loginIdentityWithHuman(ctx context.Context, taskID int64, profileID string) (authstate.Profile, error) {
	p, _, err := s.identityStore().Load(ctx, taskID, profileID)
	if err != nil {
		return p, err
	}
	lock := s.identityLoginLock(taskID, profileID)
	lock.Lock()
	p, _, err = s.identityStore().Load(ctx, taskID, profileID)
	if err != nil {
		lock.Unlock()
		return p, err
	}
	if p.State == "verified" && p.ValidUntil.After(time.Now()) {
		lock.Unlock()
		return p, nil
	}
	pending, err := s.m.pg.PendingAuthForProfile(ctx, taskID, profileID)
	if err != nil {
		lock.Unlock()
		return p, err
	}
	if !pending && p.State != "needs_human" && p.State != "needs_recheck" {
		p, err = s.identityStore(ctx).Login(ctx, taskID, profileID)
	}
	if err != nil {
		lock.Unlock()
		return p, err
	}
	if p.State == "needs_human" || p.State == "needs_login" || p.State == "needs_recheck" || pending {
		if p.State != "needs_human" {
			p, err = s.identityStore().MarkHuman(ctx, taskID, p.ID, "等待人工认证，不重复提交登录")
			if err != nil {
				lock.Unlock()
				return p, err
			}
		}
		// Reserve the pending request before releasing the login mutex so another
		// worker sees it and never replays the same login submission.
		info := agent.RunInfoFrom(ctx)
		owner := "main"
		agentKey := "mainagent"
		var intent, conversation, controller *int64
		if info.IntentID > 0 {
			intent = &info.IntentID
			owner = fmt.Sprintf("intent:%d", info.IntentID)
			agentKey = "worker"
		}
		if id := intercept.ConvIDFromContext(ctx); id > 0 {
			conversation = &id
			owner = fmt.Sprintf("conversation:%d", id)
			if c, e := s.m.pg.GetConversation(id); e == nil && c != nil {
				agentKey = c.AgentKey
			}
		}
		var controllerID int64
		if s.m.pg.QueryRowContext(ctx, "SELECT conversation_id FROM agent_task_runs WHERE task_id=$1", taskID).Scan(&controllerID) == nil && controllerID > 0 {
			controller = &controllerID
		}
		duration := s.authWait.waitDuration
		if duration <= 0 {
			duration = 15 * time.Minute
		}
		reserved, created, e := s.m.pg.CreateAuthRequest(ctx, db.AuthRequest{TaskID: taskID, ProfileID: p.ID, ProfileVersion: p.Version, AgentKey: agentKey, OwnerKey: owner, Kind: "login_confirmation", IntentID: intent, ConversationID: conversation, ControllerConversationID: controller, ExpiresAt: time.Now().Add(duration)})
		err = e
		if err == nil && created {
			s.publishAuthWait(reserved, "等待你完成登录认证；请处理认证卡片，原执行会保留在此处")
		}
		lock.Unlock()
		if err != nil {
			return p, err
		}
		return s.awaitIdentityAuthentication(ctx, taskID, p, "login_confirmation", reserved)
	}
	lock.Unlock()
	if err = s.completeIdentityWaits(ctx, p); err != nil {
		return p, err
	}
	return p, nil
}

func (s *Server) authWaitTool() actool.Tool {
	return wrTool("auth_wait_for_human", "在已打开的隔离登录浏览器中需要验证码、扫码、短信或MFA时请求人工认证。展示认证卡片并在当前工具调用处等待，验证实际账号后返回身份引用；用户暂停/停止或超时不会自动恢复。不要重复提交登录，也不要把密码、Cookie、Token或验证码写进摘要。", objSchema(map[string]any{"profile_id": strParam("当前任务身份引用"), "kind": map[string]any{"type": "string", "enum": []string{"captcha", "qr", "otp", "mfa", "login_confirmation"}}}, "profile_id", "kind"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		id, err := s.identityTask(ctx, true)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		var input struct {
			ProfileID string `json:"profile_id"`
			Kind      string `json:"kind"`
		}
		if json.Unmarshal(raw, &input) != nil {
			return actool.Errorf("人工认证参数无效"), nil
		}
		switch input.Kind {
		case "captcha", "qr", "otp", "mfa", "login_confirmation":
		default:
			return actool.Errorf("人工认证类型无效"), nil
		}
		p, _, err := s.identityStore().Load(ctx, id, input.ProfileID)
		if err != nil {
			return actool.Errorf("当前任务身份不可用"), nil
		}
		p, err = s.identityStore().MarkHuman(ctx, id, p.ID, "等待人工认证后核对实际账号")
		if err != nil {
			return actool.Errorf("身份状态更新失败"), nil
		}
		p, err = s.awaitIdentityAuthentication(ctx, id, p, input.Kind)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(map[string]any{"identity": p, "authenticated": true, "continue_original_execution": true, "secrets_returned": false})
	})
}

func (s *Server) authRequestsAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		var taskID, conversationID int64
		var parseErr error
		if raw := r.URL.Query().Get("task_id"); raw != "" {
			taskID, parseErr = strconv.ParseInt(raw, 10, 64)
			if taskID <= 0 {
				parseErr = errors.New("invalid task")
			}
		}
		if raw := r.URL.Query().Get("conversation_id"); raw != "" {
			var e error
			conversationID, e = strconv.ParseInt(raw, 10, 64)
			if e != nil || conversationID <= 0 {
				parseErr = errors.New("invalid conversation")
			}
		}
		if parseErr != nil {
			writeErr(w, 400, "认证请求范围无效")
			return
		}
		items, err := s.m.pg.ListAuthRequests(r.Context(), taskID, conversationID, r.URL.Query().Get("include_resolved") == "1")
		if err != nil {
			writeErr(w, 500, "认证等待列表不可用")
			return
		}
		writeJSON(w, 200, map[string]any{"requests": items})
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "认证请求ID无效")
		return
	}
	request, err := s.m.pg.AuthRequest(r.Context(), id)
	if err != nil {
		writeErr(w, 404, "认证请求不可用")
		return
	}
	if r.PathValue("action") == "cancel" {
		if request.ResumedAt != nil || request.State != "pending" && request.State != "verified" {
			writeErr(w, 409, "认证请求已经结束或交回执行")
			return
		}
		if task := s.m.ResolveTask(fmt.Sprint(request.TaskID)); task != nil && !request.TaskPaused && !isTerminalStatus(request.TaskStatus) {
			if _, err = s.applyTaskControlWithCause(task, "pause", agent.AbortPausedByUser); err != nil {
				writeErr(w, 409, "暂停原任务失败，未撤销认证等待")
				return
			}
		}
		if err = s.m.pg.EndAuthRequest(r.Context(), id, "cancelled", "cancelled_by_user"); err != nil {
			writeErr(w, 500, "取消失败")
			return
		}
		writeJSON(w, 200, map[string]any{"cancelled": true})
		return
	}
	if r.PathValue("action") != "verify" {
		writeErr(w, 400, "认证动作无效")
		return
	}
	if request.State != "pending" || !request.ExpiresAt.After(time.Now()) {
		writeErr(w, 409, "认证请求已结束或过期，请查看最新状态")
		return
	}
	ctx := agent.WithRunInfo(r.Context(), agent.RunInfo{TaskID: request.TaskID})
	ctx = s.authRequestBusinessContext(ctx, request)
	if _, err = s.identityTask(ctx, true); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	var input struct {
		Capture         bool   `json:"capture"`
		TokenStorageKey string `json:"token_storage_key"`
	}
	if r.Body != nil && json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&input) != nil {
		writeErr(w, 400, "认证参数无效")
		return
	}
	s.identityBrowsers.mu.Lock()
	entry := s.identityBrowsers.entries[identityBrowserKey(request.TaskID, request.ProfileID)]
	s.identityBrowsers.mu.Unlock()
	didCapture := input.Capture && entry != nil
	if didCapture {
		if _, err = s.identityBrowser(ctx, request.TaskID, identityBrowserInput{ProfileID: request.ProfileID, Action: "capture", TokenStorageKey: input.TokenStorageKey}); err != nil {
			writeErr(w, 409, err.Error())
			return
		}
	}
	var p authstate.Profile
	if didCapture {
		p, _, err = s.identityStore().Load(ctx, request.TaskID, request.ProfileID)
	} else {
		p, err = s.identityStore(ctx).Verify(ctx, request.TaskID, request.ProfileID)
	}
	if err != nil {
		writeErr(w, 409, "实际账号尚未核对，请刷新登录状态")
		return
	}
	if p.State != "verified" {
		writeJSON(w, 200, map[string]any{"verified": false, "identity": p, "reason": p.Reason})
		return
	}
	if err = s.completeIdentityWaits(ctx, p); err != nil {
		writeErr(w, 500, "身份已核对，结果交接失败，请重试校验")
		return
	}
	writeJSON(w, 200, map[string]any{"verified": true, "identity": p, "secrets_returned": false})
}
