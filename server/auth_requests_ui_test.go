package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lansu/db"
	authstate "lansu/identity"
	"xbai/llm"
	session "xbai/session"
)

func TestAuthenticationBrowserUIAndNativeContinuation(t *testing.T) {
	if os.Getenv("LANSU_AUTH_UI_SMOKE") != "1" {
		t.Skip("opt-in embedded UI/browser smoke required")
	}
	root := liveAcceptanceRoot(t)
	s, record, _ := trafficEvidenceServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	s.ctx = session.WithRuntimeResolver(ctx, s.resolveAgentRuntime)
	t.Cleanup(func() { cancel(); s.Close() })
	finding, _ := s.m.pg.GetFinding(record.FindingID)
	taskID := *finding.TaskID
	var loginCalls, otpCalls, businessCalls, modelCalls atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			loginCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"requires_mfa":true}`)
		case "/otp":
			otpCalls.Add(1)
			r.ParseForm()
			if r.FormValue("otp") != "123456" {
				w.WriteHeader(401)
				fmt.Fprint(w, "wrong fixture code")
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "sid", Value: "owned-ui-auth-complete", Path: "/", HttpOnly: true})
			http.Redirect(w, r, "/done", http.StatusSeeOther)
		case "/me":
			w.Header().Set("Content-Type", "application/json")
			cookie, _ := r.Cookie("sid")
			if cookie == nil || cookie.Value != "owned-ui-auth-complete" {
				w.WriteHeader(401)
				fmt.Fprint(w, `{"anonymous":true}`)
				return
			}
			fmt.Fprint(w, `{"user":{"id":"fixture-A","role":"member"}}`)
		case "/protected":
			cookie, _ := r.Cookie("sid")
			if cookie == nil || cookie.Value != "owned-ui-auth-complete" {
				w.WriteHeader(401)
				return
			}
			businessCalls.Add(1)
			fmt.Fprint(w, `{"protected":"AUTH_CONTINUATION_OK"}`)
		case "/done":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, "<!doctype html><title>Owned MFA complete</title><h1>本地模拟认证完成</h1><p>用户 fixture-A 已完成验证。</p>")
		default:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprint(w, `<!doctype html><html><head><title>Owned MFA fixture</title></head><body style="font:20px sans-serif;padding:50px;background:#eef2ff"><h1>本地模拟 MFA 登录</h1><p>仅验证认证交接，不涉及真实账号。</p><form action="/otp" method="post"><label>一次性码 <input name="otp" autocomplete="one-time-code" style="font-size:24px"></label><button type="submit" style="font-size:20px;margin-left:15px">确认认证</button></form></body></html>`)
		}
	}))
	defer target.Close()
	s.identityHTTPClient = &http.Client{Transport: &http.Transport{Proxy: nil}}
	p, err := s.identityStore().Import(ctx, taskID, authstate.Import{Label: "本机模拟 MFA 身份", Origin: target.URL, Probe: authstate.Probe{URL: target.URL + "/me", SubjectPath: "user.id", ExpectedSubject: "fixture-A", RolePath: "user.role", ExpectedRole: "member"}, Login: authstate.Login{URL: target.URL + "/login"}, Credentials: authstate.Credentials{Username: "fixture-user", Password: "fixture-password"}})
	if err != nil {
		t.Fatal(err)
	}
	var source struct {
		Servers []*db.MCPServer `json:"servers"`
	}
	liveSourceAPI(t, "/mcp", &source)
	var browser *db.MCPServer
	for _, row := range source.Servers {
		if row.Name == "browser" {
			copy := *row
			browser = &copy
		}
	}
	if browser == nil {
		t.Fatal("installed browser MCP unavailable")
	}
	// Remove the option together with its value. Both UI and login browser only
	// access these owned local test servers, independently of the live proxy.
	args := []string{}
	original := jsonStrSlice(browser.Args)
	for i := 0; i < len(original); i++ {
		if original[i] == "--proxy-server" {
			i++
			continue
		}
		if strings.HasPrefix(original[i], "--proxy-server=") {
			continue
		}
		args = append(args, original[i])
	}
	browser.ID = 0
	if rows, e := s.m.pg.ListMCP(); e == nil {
		for _, row := range rows {
			if row.Name == "browser" {
				browser.ID = row.ID
			}
		}
	}
	browser.Enabled = true
	browser.Args, _ = json.Marshal(args)
	if _, err = s.m.pg.SaveMCP(browser); err != nil {
		t.Fatal(err)
	}
	if role, e := s.m.pg.GetAgentByKey("pentest"); e == nil {
		_ = s.m.pg.SetAgentVisibilityKind(role.ID, "mcp", nil)
	}
	setRetestProvider(s, retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		n := modelCalls.Add(1)
		if n == 1 {
			input, _ := json.Marshal(map[string]any{"profile_id": p.ID})
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "owned-login-once", Name: "auth_login_identity", Input: input}}), "tool_use", llm.TokenUsage{}, nil
		}
		if n == 2 {
			input, _ := json.Marshal(map[string]any{"profile_id": p.ID, "url": target.URL + "/protected", "method": "GET", "effect": "query", "basis": "Read the owned local authentication fixture once"})
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "owned-business-once", Name: "auth_request", Input: input}}), "tool_use", llm.TokenUsage{}, nil
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("AUTH_RESUMED_OK: verified identity returned to this native run")}), "end_turn", llm.TokenUsage{}, nil
	}})
	c, err := s.m.pg.CreateConversation("pentest", "本地认证等待与继续验证", nil)
	if err != nil {
		t.Fatal(err)
	}
	s.chatMu.Lock()
	s.chatBusy[s.convBusyKey(c.ID)] = true
	s.chatMu.Unlock()
	go s.runTriggeredRun(triggeredRun{agentKey: "pentest", conversationID: c.ID, taskID: taskID, message: "Owned local authentication fixture only"})
	requests := waitForAuthentication(t, s, taskID, 1)
	if modelCalls.Load() != 1 || businessCalls.Load() != 0 {
		t.Fatal("native loop advanced before human authentication")
	}
	app := httptest.NewServer(s.Handler())
	defer app.Close()
	response, err := http.Get(app.URL + "/chat")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatal("embedded UI build tag/assets required")
	}
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	artifactDir := filepath.Join(root, "dist", "auth-handoff-20261114")
	if err = os.MkdirAll(artifactDir, 0700); err != nil {
		t.Fatal(err)
	}
	uiBrowser := *browser
	uiArgs := append([]string{}, args...)
	uiArgs = append(uiArgs, "--output-dir", artifactDir)
	uiBrowser.Args, _ = json.Marshal(uiArgs)
	client, err := connectMCP(ctx, &uiBrowser)
	if err != nil {
		t.Fatal("UI browser connection failed")
	}
	defer client.Close()
	connected, ok := client.(*nativeMCPConnection)
	if !ok {
		t.Fatal("native browser client required")
	}
	definitions, err := connected.client.ListTools(ctx)
	if err != nil {
		t.Fatal(err)
	}
	toolName := ""
	for _, tool := range definitions {
		if tool.Name == "browser_run_code" || tool.Name == "browser_run_code_unsafe" {
			toolName = tool.Name
		}
	}
	if toolName == "" {
		t.Fatal("browser code runner unavailable")
	}
	config, _ := json.Marshal(map[string]any{"origin": app.URL, "token": token, "conversation": c.ID, "task": fmt.Sprint(taskID), "profile": p.ID, "pending_png": filepath.Join(artifactDir, "auth-pending-card.png"), "human_png": filepath.Join(artifactDir, "auth-human-login-page.png"), "verified_png": filepath.Join(artifactDir, "auth-verified-page.png")})
	script := `async(page)=>{const cfg=` + string(config) + `;await page.setViewportSize({width:1440,height:1100});await page.context().addInitScript(({origin,token})=>{if(location.origin===origin){localStorage.setItem('lansu_token',token);document.cookie='lansu_token='+token+'; path=/';}},{origin:cfg.origin,token:cfg.token});await page.goto(cfg.origin+'/chat?c='+cfg.conversation,{waitUntil:'domcontentloaded'});await page.getByRole('button',{name:'处理认证',exact:true}).first().waitFor({timeout:20000});await page.getByRole('button',{name:'处理认证',exact:true}).first().click();const dialog=page.getByRole('dialog').last();await dialog.getByText('本机模拟 MFA 身份',{exact:false}).first().waitFor();await dialog.evaluate(async el=>{await Promise.all(el.getAnimations({subtree:true}).map(animation=>animation.finished.catch(()=>{})));});await page.screenshot({path:cfg.pending_png});await dialog.getByRole('link',{name:'打开认证页面',exact:true}).click();await page.getByRole('heading',{name:'登录身份',exact:true}).waitFor({timeout:15000});await page.getByRole('heading',{name:'本机模拟 MFA 身份',exact:true}).waitFor({timeout:15000});await page.getByRole('button',{name:'打开',exact:true}).click();await page.getByRole('button',{name:'查看 / 更新登录截图',exact:true}).click();await page.getByAltText('当前身份的隔离登录浏览器').waitFor({timeout:15000});await page.screenshot({path:cfg.human_png});await page.getByText('表单定位与人工认证',{exact:true}).click();await page.getByLabel('一次性码',{exact:true}).fill('123456');await page.getByRole('button',{name:'填入一次性码',exact:true}).click();await page.getByRole('button',{name:'提交一次登录表单',exact:true}).click();await page.getByRole('button',{name:'登录完成，导入并核对实际账号',exact:true}).click();await page.getByText('身份已核对',{exact:false}).first().waitFor({timeout:15000});await page.screenshot({path:cfg.verified_png});return {ui_completed:true,selected_task:cfg.task,profile_selected:true};}`
	result, err := connected.client.CallTool(ctx, toolName, map[string]any{"code": script})
	if err != nil || result.IsError {
		t.Fatal("UI authentication interaction failed; inspect the isolated UI test artifacts")
	}
	if !strings.Contains(result.Text(), "ui_completed") {
		liveArtifact(t, "auth-ui-diagnostic.json", map[string]any{"result": result.Text()})
		t.Fatal("UI script did not complete")
	}
	liveCollectConversation(t, s, c.ID, "auth-ui-native")
	if loginCalls.Load() != 1 || otpCalls.Load() != 1 || businessCalls.Load() != 1 || modelCalls.Load() != 3 {
		t.Fatalf("unexpected replay: login=%d otp=%d business=%d model=%d", loginCalls.Load(), otpCalls.Load(), businessCalls.Load(), modelCalls.Load())
	}
	r, err := s.m.pg.AuthRequest(ctx, requests[0].ID)
	if err != nil || r.State != "verified" || r.ResumedAt == nil {
		t.Fatal("UI did not resume the original authentication wait")
	}
	validation := map[string]any{"ui_completed": true, "native_continued": true, "login_requests": loginCalls.Load(), "otp_requests": otpCalls.Load(), "business_requests": businessCalls.Load(), "model_calls": modelCalls.Load(), "request_state": r.State, "resumed_at": r.ResumedAt, "profile_reference": p.ID, "test_database": os.Getenv("LANSU_TEST_EXPECT_DATABASE")}
	body, _ := json.MarshalIndent(validation, "", "  ")
	os.WriteFile(filepath.Join(artifactDir, "ui-validation.json"), body, 0600)
	t.Logf("Authentication UI passed; login=%d, OTP=%d, protected request=%d; same native loop continued", loginCalls.Load(), otpCalls.Load(), businessCalls.Load())
}
