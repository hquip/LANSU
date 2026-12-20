package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"lansu/agent"
	authstate "lansu/identity"
	"net/http"
	"net/url"
	"os"
	"strings"
	"xbai/llm"
	"xbai/scope"
	actool "xbai/tool"
)

func (s *Server) identityStore(contexts ...context.Context) *authstate.Store {
	if s.identityHTTPClient != nil {
		return &authstate.Store{DB: s.m.pg, Directory: s.m.dir, Client: s.identityHTTPClient}
	}
	if len(contexts) > 0 {
		routing := agent.BusinessRunFrom(contexts[0])
		if routing.Mode == "active_retest" {
			if routing.Proxy == "" {
				return &authstate.Store{DB: s.m.pg, Directory: s.m.dir, Client: &http.Client{Transport: identityUnavailableTransport{}}}
			}
			proxy, err := url.Parse(routing.Proxy)
			if err == nil {
				transport, e := buildProbeTransport(proxy, routing.ProxyCA)
				if e == nil {
					return &authstate.Store{DB: s.m.pg, Directory: s.m.dir, Client: &http.Client{Transport: transport}}
				}
			}
			return &authstate.Store{DB: s.m.pg, Directory: s.m.dir, Client: &http.Client{Transport: identityUnavailableTransport{}}}
		}
	}
	return &authstate.Store{DB: s.m.pg, Directory: s.m.dir, Client: &http.Client{Transport: s.repeaterTransport(s.m.TrafficEnabled(), false)}}
}

type identityUnavailableTransport struct{}

func (identityUnavailableTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("当前业务身份采集路由不可用，未退回直连")
}
func (s *Server) identityTask(ctx context.Context, network bool) (int64, error) {
	id, err := s.researchTask(ctx)
	if err != nil {
		return 0, err
	}
	if err = s.captureTaskWritable(id); err != nil {
		return 0, err
	}
	if network {
		task, e := s.m.pg.GetTask(id)
		if e != nil || task == nil || (task.Paused || isTerminalStatus(task.Status)) && !s.liveRetestAuthentication(ctx, id) {
			return 0, errors.New("任务未处于可执行状态，请先恢复任务再验证登录或发送请求")
		}
	}
	return id, nil
}
func (s *Server) identityTools() []actool.Tool {
	profileSchema := objSchema(map[string]any{"profile_id": strParam("当前任务身份引用，不是Cookie/Token")}, "profile_id")
	return []actool.Tool{
		s.authWaitTool(),
		roTool("auth_list_identities", "列出当前任务身份引用、实际用户/角色、适用域名范围及验证状态，不返回密码、Cookie 或 Token。标签不等于当前身份，未验证/过期要先 auth_verify_identity。Google 账号身份（scope_domains 含 *.google.com）通吃全部 https://*.google.com 业务子域并自动计算 SAPISIDHASH，不同账号使用不同 profile_id。", objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			id, err := s.identityTask(ctx, false)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			profiles, err := s.identityStore().List(ctx, id)
			if err != nil {
				return actool.Errorf("身份配置不可用"), nil
			}
			return jsonResult(map[string]any{"identities": profiles})
		}),
		wrTool("auth_verify_identity", "只读校验配置的用户信息接口，核对实际用户标识与角色，并用不带任何登录态的匿名请求排除公开页面/伪登录；状态码200和本地会话存在均不算成功。不会重放业务请求。", profileSchema, func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			return s.identityToolAction(ctx, raw, "verify")
		}),
		wrTool("auth_login_identity", "对已配置的同源登录接口发起一次登录，再校验实际身份。凭据由当前任务加密身份引用解析，不在模型参数中复制；未知结果不重试，需要验证码/扫码/MFA时保存 needs_human。", profileSchema, func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			return s.identityToolAction(ctx, raw, "login")
		}),
		wrTool("auth_request", "携带当前任务已验证身份发送一次HTTP请求（常规站点限同源；Google 账号身份自动支持全部 https://*.google.com 与 *.googleapis.com 业务子域，按域过滤 Cookie 并自动生成 SAPISIDHASH）。不跟跳、不自动重试；401需重新检查身份，403也可能是正常授权拒绝，不将它自动判成登录失效。写请求必须明确业务效果及恢复方案。", objSchema(map[string]any{"profile_id": strParam("身份引用"), "method": strParam("GET/HEAD/POST/PUT/PATCH/DELETE/OPTIONS"), "url": strParam("目标URL（常规站点同源；Google 身份支持任意 https://*.google.com 业务子域）"), "headers": map[string]any{"type": "object"}, "body": map[string]any{}, "effect": map[string]any{"type": "string", "enum": []string{"query", "controlled-write"}}, "basis": strParam("请求业务效果依据"), "test_object": strParam("受控测试对象"), "recovery": strParam("受控写恢复方案")}, "profile_id", "url", "effect", "basis"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			id, err := s.identityTask(ctx, true)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var input identityRequestInput
			if json.Unmarshal(raw, &input) != nil {
				return actool.Errorf("身份请求参数无效"), nil
			}
			result, err := s.requestIdentity(ctx, id, input)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(result)
		}),
		s.authDiffReadonlyTool(),
		s.apiInventoryTool(),
		wrTool("auth_browser", "在当前任务身份独占的后台隔离浏览器中登录：open/snapshot/fill_login/submit/capture/screenshot/click/fill/close。capture 仅提取目标源登录态并保存到身份引用，再校验账号。验证码、扫码、MFA需人工配合，不能伪造登录成功。不会接管现有用户Chrome或共享其他账号上下文。", objSchema(map[string]any{"profile_id": strParam("身份引用"), "action": map[string]any{"type": "string", "enum": []string{"open", "snapshot", "fill_login", "submit", "capture", "screenshot", "click", "fill", "close"}}, "url": strParam("配置允许源内的登录页面"), "username_selector": strParam("账号输入框选择器"), "password_selector": strParam("密码输入框选择器"), "selector": strParam("提交/手动字段选择器"), "value": strParam("人工输入的一次性验证码等值"), "token_storage_key": strParam("明确的localStorage Token键，原始值不返回模型"), "x": map[string]any{"type": "integer"}, "y": map[string]any{"type": "integer"}}, "profile_id", "action"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			id, err := s.identityTask(ctx, true)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var input identityBrowserInput
			if json.Unmarshal(raw, &input) != nil {
				return actool.Errorf("浏览器身份参数无效"), nil
			}
			result, err := s.identityBrowser(ctx, id, input)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if input.Action == "screenshot" {
				delete(result, "png")
				result["note"] = "登录截图可在登录身份界面查看"
			}
			if input.Action == "submit" {
				// A simple form may already have logged in. Capture and verify before
				// asking for human intervention; a captcha/SSO stage remains pending.
				if captured, e := s.identityBrowser(ctx, id, identityBrowserInput{ProfileID: input.ProfileID, Action: "capture", TokenStorageKey: input.TokenStorageKey}); e == nil {
					if p, ok := captured["identity"].(authstate.Profile); ok && p.State == "verified" {
						return jsonResult(captured)
					}
				}
				p, _, e := s.identityStore().Load(ctx, id, input.ProfileID)
				if e != nil {
					return actool.Errorf("登录身份不可用"), nil
				}
				p, e = s.awaitIdentityAuthentication(ctx, id, p, "login_confirmation")
				if e != nil {
					return actool.Errorf(e.Error()), nil
				}
				return jsonResult(map[string]any{"identity": p, "authenticated": true, "continue_original_execution": true, "secrets_returned": false})
			}
			return jsonResult(result)
		}),
	}
}
func (s *Server) identityToolAction(ctx context.Context, raw json.RawMessage, action string) (actool.Result, error) {
	id, err := s.identityTask(ctx, true)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	var input struct {
		ProfileID string `json:"profile_id"`
	}
	if json.Unmarshal(raw, &input) != nil {
		return actool.Errorf("身份引用无效"), nil
	}
	var result authstate.Profile
	if action == "verify" {
		result, err = s.identityStore(ctx).Verify(ctx, id, input.ProfileID)
	} else {
		result, err = s.loginIdentityWithHuman(ctx, id, input.ProfileID)
	}
	if err != nil {
		return actool.Errorf("身份操作未完成，可能配置已变化；请重新读取身份状态"), nil
	}
	if err = s.completeIdentityWaits(ctx, result); err != nil {
		return actool.Errorf("登录身份已核对，但结果交接失败，请重试身份校验"), nil
	}
	return jsonResult(result)
}

type identityRequestInput struct {
	ProfileID  string            `json:"profile_id"`
	Method     string            `json:"method"`
	URL        string            `json:"url"`
	Headers    map[string]string `json:"headers"`
	Body       any               `json:"body"`
	Effect     string            `json:"effect"`
	Basis      string            `json:"basis"`
	TestObject string            `json:"test_object"`
	Recovery   string            `json:"recovery"`
}

func (s *Server) requestIdentity(ctx context.Context, taskID int64, input identityRequestInput) (authstate.Response, error) {
	if input.Effect != "query" && input.Effect != "controlled-write" || strings.TrimSpace(input.Basis) == "" {
		return authstate.Response{}, errors.New("先声明请求业务效果，未知副作用不执行")
	}
	if input.Effect == "controlled-write" && (input.TestObject == "" || input.Recovery == "") {
		return authstate.Response{}, errors.New("受控写需要测试对象与恢复计划")
	}
	return s.identityStore(ctx).Request(ctx, taskID, input.ProfileID, input.Method, input.URL, input.Headers, input.Body)
}
func (s *Server) identityAPI(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "任务ID无效")
		return
	}
	if err := s.captureTaskWritable(taskID); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	store := s.identityStore()
	profileID := r.PathValue("profile")
	if r.Method == "GET" {
		profiles, err := store.List(r.Context(), taskID)
		if err != nil {
			writeErr(w, 500, "身份列表不可用")
			return
		}
		for i := range profiles {
			profiles[i].Keepalive.ProfileDirReady = s.identityKeeperProfileReady(taskID, profiles[i].ID)
		}
		writeJSON(w, 200, map[string]any{"identities": profiles})
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 524288))
	if err != nil {
		writeErr(w, 400, "身份数据超过预算")
		return
	}
	if profileID == "" {
		var input authstate.Import
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil {
			writeErr(w, 400, "身份导入格式无效")
			return
		}
		p, err := store.Import(r.Context(), taskID, input)
		if err != nil {
			writeErr(w, 409, err.Error())
			return
		}
		writeJSON(w, 201, p)
		return
	}
	var input struct {
		Action      string                `json:"action"`
		Version     int64                 `json:"version"`
		Credentials authstate.Credentials `json:"credentials"`
		Browser     identityBrowserInput  `json:"browser"`
	}
	if json.Unmarshal(raw, &input) != nil {
		writeErr(w, 400, "身份操作参数无效")
		return
	}
	if input.Action == "revoke" {
		if err = store.DB.DeleteAuthProfile(r.Context(), taskID, profileID, input.Version); err != nil {
			writeErr(w, 409, "身份配置已变化")
			return
		}
		s.closeIdentityBrowser(taskID, profileID)
		if s.keeper != nil {
			key := identityBrowserKey(taskID, profileID)
			if sess := s.keeper.getSession(key); sess != nil {
				s.keeper.setSession(key, nil)
				sess.close()
			}
		}
		_ = os.RemoveAll(s.identityKeeperProfileDir(taskID, profileID))
		writeJSON(w, 200, map[string]bool{"revoked": true})
		return
	}
	if input.Action == "replace" {
		p, err := store.Replace(r.Context(), taskID, profileID, input.Version, input.Credentials)
		if err != nil {
			writeErr(w, 409, err.Error())
			return
		}
		s.closeIdentityBrowser(taskID, profileID)
		writeJSON(w, 200, p)
		return
	}
	ctx := agent.WithRunInfo(r.Context(), agent.RunInfo{TaskID: taskID})
	if waits, e := s.m.pg.ListAuthRequests(ctx, taskID, 0, false); e == nil {
		for _, wait := range waits {
			if wait.ProfileID == profileID {
				ctx = s.authRequestBusinessContext(ctx, &wait)
				break
			}
		}
	}
	store = s.identityStore(ctx)
	if _, err = s.identityTask(ctx, true); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if input.Action == "browser" {
		input.Browser.ProfileID = profileID
		value, err := s.identityBrowser(ctx, taskID, input.Browser)
		if err != nil {
			writeErr(w, 409, err.Error())
			return
		}
		writeJSON(w, 200, value)
		return
	}
	var p authstate.Profile
	if input.Action == "verify" {
		p, err = store.Verify(ctx, taskID, profileID)
	} else if input.Action == "login" {
		p, err = store.Login(ctx, taskID, profileID)
	} else {
		writeErr(w, 400, "未知身份动作")
		return
	}
	if err != nil {
		writeErr(w, 409, "身份操作未完成，请刷新状态")
		return
	}
	if err = s.completeIdentityWaits(ctx, p); err != nil {
		writeErr(w, 500, "身份已核对，但等待结果交接失败，请重试校验")
		return
	}
	writeJSON(w, 200, p)
}

type identityMCPTool struct {
	actool.Tool
	s      *Server
	taskID int64
}

func (t identityMCPTool) Spec() llm.ToolSpec {
	return t.augmentSpec(t.Tool.Spec())
}

func (t identityMCPTool) ResolveSpec(ctx context.Context) (llm.ToolSpec, error) {
	spec, err := actool.ResolveSpec(ctx, t.Tool)
	if err != nil {
		return llm.ToolSpec{}, err
	}
	return t.augmentSpec(spec), nil
}

func (t identityMCPTool) augmentSpec(spec llm.ToolSpec) llm.ToolSpec {
	raw, _ := json.Marshal(spec.Parameters)
	var schema map[string]any
	_ = json.Unmarshal(raw, &schema)
	if schema == nil {
		schema = map[string]any{"type": "object"}
	}
	props, _ := schema["properties"].(map[string]any)
	if props == nil {
		props = map[string]any{}
		schema["properties"] = props
	}
	props["auth_profile_id"] = strParam("当前任务已验证身份引用；不用在模型参数复制Cookie/Token。httpRaw只支持同源URL模式。")
	if spec.Name == "mcp__apitest__httpRaw" {
		props["execution"] = objSchema(map[string]any{"effect": map[string]any{"type": "string", "enum": []string{"query", "controlled-write"}}, "basis": strParam("请求业务效果依据"), "testObject": strParam("受控测试对象"), "recovery": strParam("恢复方案")}, "effect", "basis")
	}
	if identities, ok := props["identities"].(map[string]any); ok {
		if item, ok := identities["items"].(map[string]any); ok {
			p, _ := item["properties"].(map[string]any)
			if p == nil {
				p = map[string]any{}
				item["properties"] = p
			}
			p["auth_profile_id"] = strParam("本身份引用；双账号对照要求实际用户不同")
		}
	}
	spec.Parameters = schema
	spec.Description += " 使用 auth_profile_id 可从任务统一登录态取当前身份，先 auth_verify_identity。浏览器登录可由 auth_browser capture 接入。"
	return spec
}
func (t identityMCPTool) Call(ctx context.Context, input string, bounds scope.Scope) (string, error) {
	var args map[string]any
	if json.Unmarshal([]byte(input), &args) != nil {
		return "", errors.New("身份请求参数无效")
	}
	name := strings.TrimPrefix(t.Tool.Spec().Name, "mcp__apitest__")
	profile, _ := args["auth_profile_id"].(string)
	if profile != "" {
		if name != "httpRaw" {
			return "", errors.New("此工具请使用身份数组里的 auth_profile_id，或改用 auth_request/authRequest")
		}
		if args["raw"] != nil || args["host"] != nil {
			return "", errors.New("身份引用只支持同源URL请求，不注入原始socket报文")
		}
		execution, _ := args["execution"].(map[string]any)
		request := identityRequestInput{ProfileID: profile}
		request.Method, _ = args["method"].(string)
		request.URL, _ = args["url"].(string)
		request.Body = args["body"]
		if h, ok := args["headers"].(map[string]any); ok {
			request.Headers = map[string]string{}
			for k, v := range h {
				if value, ok := v.(string); ok {
					request.Headers[k] = value
				}
			}
		}
		request.Effect, _ = execution["effect"].(string)
		request.Basis, _ = execution["basis"].(string)
		request.TestObject, _ = execution["testObject"].(string)
		request.Recovery, _ = execution["recovery"].(string)
		if id, err := t.s.identityTask(ctx, true); err != nil || id != t.taskID {
			if err == nil {
				err = errors.New("身份请求任务上下文不匹配")
			}
			return "", err
		}
		result, err := t.s.requestIdentity(ctx, t.taskID, request)
		if err != nil {
			return "", err
		}
		raw, _ := json.Marshal(result)
		return string(raw), nil
	}
	credentials := []authstate.Credentials{}
	verifiedIdentities := []map[string]any{}
	subjects := map[string]bool{}
	used := false
	if entries, ok := args["identities"].([]any); ok {
		for _, raw := range entries {
			if entry, ok := raw.(map[string]any); ok {
				delete(entry, "_lansu_identity_injected")
			}
		}
		for _, raw := range entries {
			entry, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			ref, _ := entry["auth_profile_id"].(string)
			if ref == "" {
				continue
			}
			used = true
			if id, err := t.s.identityTask(ctx, true); err != nil || id != t.taskID {
				if err == nil {
					err = errors.New("身份对照任务上下文不匹配")
				}
				return "", err
			}
			target, _ := args["url"].(string)
			p, secret, headers, err := t.s.identityStore().AuthorizedSnapshot(ctx, t.taskID, ref, target)
			if err != nil {
				return "", err
			}
			if subjects[p.Subject] {
				return "", errors.New("两个身份引用实际是同一账号，不能当作双账号对照")
			}
			subjects[p.Subject] = true
			verifiedIdentities = append(verifiedIdentities, map[string]any{"profile_id": p.ID, "subject": p.Subject, "role": p.Role, "verified_at": p.VerifiedAt})
			credentials = append(credentials, secret)
			h := map[string]any{}
			if existing, ok := entry["headers"].(map[string]any); ok && len(existing) > 0 {
				return "", errors.New("已验证身份项不能再混入手工请求头；认证及必要CSRF头请配置在对应身份")
			}
			if token, _ := entry["token"].(string); token != "" {
				return "", errors.New("不能将手工Token与已验证身份混用")
			}
			for k, v := range headers {
				h[k] = strings.Join(v, ", ")
				names, _ := args["credentialHeaders"].([]any)
				args["credentialHeaders"] = append(names, k)
			}
			entry["headers"] = h
			entry["_lansu_identity_injected"] = true
			delete(entry, "token")
			delete(entry, "auth_profile_id")
		}
	}
	if !used {
		return t.Tool.Call(ctx, input, bounds)
	}
	// An unreferenced matrix entry is an anonymous control, not an
	// additional manually labeled identity that could duplicate A or B.
	if entries, ok := args["identities"].([]any); ok {
		for _, raw := range entries {
			entry, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if verified, _ := entry["_lansu_identity_injected"].(bool); verified {
				delete(entry, "_lansu_identity_injected")
				continue
			}
			if token, _ := entry["token"].(string); token != "" {
				return "", errors.New("使用身份引用的对照中，无引用项须为匿名，不能携带手工Token")
			}
			if h, ok := entry["headers"].(map[string]any); ok && len(h) > 0 {
				return "", errors.New("使用身份引用的对照中，无引用项须为空凭据匿名")
			}
		}
	}
	args["followRedirects"] = false
	args["allowInsecure"] = false
	raw, _ := json.Marshal(args)
	result, err := t.Tool.Call(ctx, string(raw), bounds)
	if err != nil {
		return "", errors.New("身份对照未完整完成，不能据此判定目标安全")
	}
	var value any
	if json.Unmarshal([]byte(result), &value) != nil {
		value = result
	}
	for _, secret := range credentials {
		value = authstate.Scrub(value, secret)
	}
	if object, ok := value.(map[string]any); ok {
		object["auth_identities"] = verifiedIdentities
	}
	raw, _ = json.Marshal(value)
	return string(raw), nil
}
func wrapIdentityMCPTool(s *Server, taskID int64, tool actool.Tool) actool.Tool {
	if taskID > 0 && (tool.Spec().Name == "mcp__apitest__httpRaw" || tool.Spec().Name == "mcp__apitest__authMatrixTest") {
		return identityMCPTool{tool, s, taskID}
	}
	return tool
}
