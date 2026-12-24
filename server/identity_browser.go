package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"lansu/agent"
	"lansu/db"
	authstate "lansu/identity"
	"net/url"
	"strings"
	"sync"
	"time"
	"xbai/mcp"
)

type identityBrowserInput struct {
	ProfileID        string `json:"profile_id"`
	Action           string `json:"action"`
	URL              string `json:"url"`
	UsernameSelector string `json:"username_selector"`
	PasswordSelector string `json:"password_selector"`
	Selector         string `json:"selector"`
	Value            string `json:"value"`
	TokenStorageKey  string `json:"token_storage_key"`
	X                int    `json:"x"`
	Y                int    `json:"y"`
	X2               int    `json:"x2"`
	Y2               int    `json:"y2"`
}
type identityBrowserEntry struct {
	mu        sync.Mutex
	client    *mcp.Client
	loaded    bool
	toolName  string
	signature string
	stopWatch context.CancelFunc
	idleTimer *time.Timer
}

func (e *identityBrowserEntry) closeClientLocked() {
	if e.stopWatch != nil {
		e.stopWatch()
		e.stopWatch = nil
	}
	if e.idleTimer != nil {
		e.idleTimer.Stop()
		e.idleTimer = nil
	}
	if e.client != nil {
		e.client.Close()
		e.client = nil
	}
}
type identityBrowserPool struct {
	mu      sync.Mutex
	entries map[string]*identityBrowserEntry
}

func identityBrowserKey(taskID int64, profileID string) string {
	return fmt.Sprintf("%d/%s", taskID, profileID)
}
func (s *Server) closeIdentityBrowser(taskID int64, profileID string) {
	key := identityBrowserKey(taskID, profileID)
	s.identityBrowsers.mu.Lock()
	entry := s.identityBrowsers.entries[key]
	delete(s.identityBrowsers.entries, key)
	s.identityBrowsers.mu.Unlock()
	if entry != nil {
		entry.mu.Lock()
		entry.closeClientLocked()
		entry.mu.Unlock()
	}
}
func (s *Server) closeIdentityBrowsers() {
	s.identityBrowsers.mu.Lock()
	entries := s.identityBrowsers.entries
	s.identityBrowsers.entries = nil
	s.identityBrowsers.mu.Unlock()
	for _, entry := range entries {
		entry.mu.Lock()
		entry.closeClientLocked()
		entry.mu.Unlock()
	}
}
func identityBrowserArgs(args []string) []string {
	out := []string{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		skip := false
		for _, name := range []string{"--user-data-dir", "--storage-state", "--cdp-endpoint", "--extension", "--config", "--init-page", "--init-script", "--shared-browser-context", "--save-session", "--isolated", "--viewport-size"} {
			if arg == name {
				if name != "--extension" && name != "--shared-browser-context" && name != "--save-session" && name != "--isolated" {
					i++
				}
				skip = true
				break
			}
			if strings.HasPrefix(arg, name+"=") {
				skip = true
				break
			}
		}
		if !skip {
			out = append(out, arg)
		}
	}
	// ensureBrowserMCPArgs guarantees --headless, --no-sandbox, --isolated, and
	// --ignore-https-errors (required so MITM recording proxy TLS works).
	return ensureBrowserMCPArgs(out, false)
}
func (s *Server) identityBrowser(ctx context.Context, taskID int64, input identityBrowserInput) (map[string]any, error) {
	if input.Action == "close" {
		s.closeIdentityBrowser(taskID, input.ProfileID)
		return map[string]any{"closed": true}, nil
	}
	p, c, err := s.identityStore().Load(ctx, taskID, input.ProfileID)
	if err != nil {
		return nil, err
	}
	key := identityBrowserKey(taskID, input.ProfileID)
	s.identityBrowsers.mu.Lock()
	if s.identityBrowsers.entries == nil {
		s.identityBrowsers.entries = map[string]*identityBrowserEntry{}
	}
	entry := s.identityBrowsers.entries[key]
	if entry == nil {
		entry = &identityBrowserEntry{}
		s.identityBrowsers.entries[key] = entry
	}
	s.identityBrowsers.mu.Unlock()
	entry.mu.Lock()
	defer entry.mu.Unlock()
	p, c, err = s.identityStore().Load(ctx, taskID, input.ProfileID)
	if err != nil {
		entry.closeClientLocked()
		return nil, err
	}
	route := agent.BusinessRunFrom(ctx)
	if route.Mode == "active_retest" && route.Proxy == "" {
		return nil, errors.New("复测采集路由已结束，不能退回其他浏览器代理")
	}
	encoded, _ := json.Marshal(map[string]any{"credentials": c, "proxy": route.Proxy})
	signature := sha256.Sum256(encoded)
	currentSignature := hex.EncodeToString(signature[:])
	if entry.loaded && entry.signature != currentSignature {
		entry.closeClientLocked()
		entry.loaded = false
	}
	if entry.client == nil {
		rows, e := s.m.pg.ListMCP()
		if e != nil {
			return nil, e
		}
		var row *db.MCPServer
		for _, candidate := range rows {
			if candidate.Name == browserMCPName {
				row = candidate
				break
			}
		}
		if row == nil || !row.Enabled || row.Transport != "stdio" {
			return nil, errors.New("需要启用本机 stdio browser MCP，登录身份不会自动启用或接管用户浏览器")
		}
		parent := s.ctx
		if parent == nil {
			parent = context.Background()
		}
		connectCtx, cancel := context.WithTimeout(parent, 30*time.Second)
		defer cancel()
		environment := jsonStrMap(row.Env)
		if environment == nil {
			environment = map[string]string{}
		}
		for _, name := range []string{"USER_DATA_DIR", "STORAGE_STATE", "CDP_ENDPOINT", "CONFIG", "INIT_PAGE", "INIT_SCRIPT", "SECRETS_FILE"} {
			environment["PLAYWRIGHT_MCP_"+name] = ""
		}
		for _, name := range []string{"EXTENSION", "SHARED_BROWSER_CONTEXT", "SAVE_SESSION"} {
			environment["PLAYWRIGHT_MCP_"+name] = "false"
		}
		environment["PLAYWRIGHT_MCP_ISOLATED"] = "true"
		environment["PLAYWRIGHT_MCP_IGNORE_HTTPS_ERRORS"] = "true"
		args := identityBrowserArgs(jsonStrSlice(row.Args))
		if route.Mode == "active_retest" && route.Proxy != "" {
			filtered := []string{}
			for i := 0; i < len(args); i++ {
				if args[i] == "--proxy-server" {
					i++
					continue
				}
				if strings.HasPrefix(args[i], "--proxy-server=") {
					continue
				}
				filtered = append(filtered, args[i])
			}
			args = append(filtered, "--proxy-server", route.Proxy)
			environment["PLAYWRIGHT_MCP_PROXY_SERVER"] = route.Proxy
		}
		connection, e := openNativeMCP(connectCtx, "identity-browser", row.Command, environment, args)
		if e != nil {
			return nil, errors.New("隔离登录浏览器启动失败，请检查已安装的浏览器 MCP")
		}
		native, ok := connection.(*nativeMCPConnection)
		if !ok {
			connection.Close()
			return nil, errors.New("登录浏览器类型不可用")
		}
		definitions, e := native.client.ListTools(connectCtx)
		supported := false
		if e == nil {
			for _, tool := range definitions {
				if tool.Name == "browser_run_code" || tool.Name == "browser_run_code_unsafe" {
					supported = true
					entry.toolName = tool.Name
				}
			}
		}
		if !supported {
			connection.Close()
			return nil, errors.New("当前浏览器 MCP 不提供 browser_run_code，无法安全提取 HttpOnly 登录态")
		}
		entry.client = native.client
		watchCtx, stopWatch := context.WithCancel(parent)
		entry.stopWatch = stopWatch
		go func(expected *identityBrowserEntry, wctx context.Context) {
			ticker := time.NewTicker(5 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-wctx.Done():
					if parent.Err() != nil {
						s.closeIdentityBrowserIfCurrent(key, expected)
					}
					return
				case <-ticker.C:
					s.identityBrowsers.mu.Lock()
					current := s.identityBrowsers.entries[key] == expected
					s.identityBrowsers.mu.Unlock()
					if !current {
						return
					}
					task, e := s.m.pg.GetTask(taskID)
					_, profileErr := s.m.pg.AuthProfile(wctx, taskID, input.ProfileID)
					if e != nil || profileErr != nil || task == nil || task.Paused || isTerminalStatus(task.Status) {
						s.closeIdentityBrowserIfCurrent(key, expected)
						return
					}
				}
			}
		}(entry, watchCtx)
		// Only this isolated per-profile client is closed; existing browser contexts
		// and the user's desktop browser are never selected or modified.
		entry.idleTimer = time.AfterFunc(30*time.Minute, func() { s.closeIdentityBrowserIfCurrent(key, entry) })
	}
	if !entry.loaded {
		host, _ := url.Parse(p.Origin)
		cookies := []map[string]any{}
		for _, cookie := range c.Cookies {
			next := map[string]any{"name": cookie.Name, "value": cookie.Value, "domain": host.Hostname(), "path": cookie.Path, "httpOnly": cookie.HTTPOnly, "secure": cookie.Secure}
			if next["path"] == "" {
				next["path"] = "/"
			}
			if cookie.Expires > 0 {
				next["expires"] = cookie.Expires
			}
			cookies = append(cookies, next)
		}
		config := map[string]any{"origin": p.Origin, "origins": p.BrowserOrigins, "cookies": cookies, "local": c.LocalStorage, "session": c.SessionStorage}
		raw, _ := json.Marshal(config)
		setup := `async(page)=>{const cfg=` + string(raw) + `;await page.setViewportSize({width:1280,height:800});await page.context().route('**/*',async route=>{const raw=route.request().url();if(cfg.origins.some(origin=>raw===origin||raw.startsWith(origin+'/'))||raw.startsWith('data:')||raw.startsWith('blob:'))await route.continue();else await route.abort();});if(cfg.cookies.length)await page.context().addCookies(cfg.cookies);await page.context().addInitScript(({origin,local,session})=>{if(location.origin!==origin)return;for(const [k,v]of Object.entries(local||{}))localStorage.setItem(k,v);for(const [k,v]of Object.entries(session||{}))sessionStorage.setItem(k,v);},{origin:cfg.origin,local:cfg.local,session:cfg.session});return {ready:true};}`
		if _, err = identityBrowserCall(ctx, entry.client, entry.toolName, setup); err != nil {
			return nil, err
		}
		entry.loaded = true
		entry.signature = currentSignature
	}
	action := input.Action
	if input.URL == "" {
		input.URL = p.Origin
	}
	allowed := false
	origin, e := authstate.Origin(input.URL)
	if e == nil {
		for _, candidate := range p.BrowserOrigins {
			if candidate == origin {
				allowed = true
			}
		}
	}
	if (action == "open") && !allowed {
		return nil, errors.New("登录页面不属于配置允许的源")
	}
	if input.X < 0 || input.X > 1280 || input.Y < 0 || input.Y > 800 {
		return nil, errors.New("点击位置超出登录视口")
	}
	if input.X2 < 0 || input.X2 > 1280 || input.Y2 < 0 || input.Y2 > 800 {
		return nil, errors.New("拖动位置超出登录视口")
	}
	data, _ := json.Marshal(map[string]any{"action": action, "url": input.URL, "origin": p.Origin, "origins": p.BrowserOrigins, "username": c.Username, "password": c.Password, "userSelector": input.UsernameSelector, "passwordSelector": input.PasswordSelector, "selector": input.Selector, "value": input.Value, "x": input.X, "y": input.Y, "x2": input.X2, "y2": input.Y2})
	script := `async(page)=>{const cfg=` + string(data) + `;const pages=page.context().pages();page=pages[pages.length-1]||page;await page.setViewportSize({width:1280,height:800});
 if(cfg.action==='open'){await page.goto(cfg.url,{waitUntil:'domcontentloaded'});const at=await page.evaluate(()=>({origin:location.origin,path:location.pathname}));return {opened:true,url:at.origin+at.path};}
 const current=await page.evaluate(()=>({origin:location.origin,pathname:location.pathname}));if(!cfg.origins.includes(current.origin))throw new Error('identity origin mismatch');
 if(cfg.action==='fill_login'){if(!cfg.username||!cfg.password)throw new Error('credentials unavailable');await page.locator(cfg.userSelector||'input[name="username"],input[type="email"]').first().fill(cfg.username);await page.locator(cfg.passwordSelector||'input[type="password"]').first().fill(cfg.password);return {filled:true};}
 if(cfg.action==='fill'){if(!cfg.selector)throw new Error('selector required');await page.locator(cfg.selector).first().fill(cfg.value);return {filled:true};}
 if(cfg.action==='submit'){await page.locator(cfg.selector||'button[type="submit"],input[type="submit"]').first().click();return {submitted:true,authentication:'not_verified'};}
 if(cfg.action==='click'){await page.mouse.click(cfg.x,cfg.y);return {clicked:true};}
 if(cfg.action==='drag'){await page.mouse.move(cfg.x,cfg.y);await page.mouse.down();await page.mouse.move(cfg.x2,cfg.y2,{steps:20});await page.mouse.up();return {dragged:true};}
 if(cfg.action==='screenshot'){return {png:(await page.screenshot({type:'png'})).toString('base64'),width:1280,height:800};}
 if(cfg.action==='capture'){if(current.origin!==cfg.origin)throw new Error('return to target origin before capture');const cookies=await page.context().cookies([cfg.origin]);const storage=await page.evaluate(()=>({local:Object.fromEntries(Object.entries(localStorage)),session:Object.fromEntries(Object.entries(sessionStorage))}));return {cookies,local:storage.local,session:storage.session};}
 if(cfg.action==='snapshot'){return {url:current.origin+current.pathname,title:await page.title(),inputs:await page.locator('input').evaluateAll(nodes=>nodes.map(n=>({name:n.name,type:n.type,id:n.id,autocomplete:n.autocomplete}))),buttons:await page.locator('button').allTextContents()};}
 throw new Error('unsupported identity action');}`
	result, err := identityBrowserCall(ctx, entry.client, entry.toolName, script)
	if err != nil {
		return nil, err
	}
	if action == "capture" {
		raw, _ := json.Marshal(result["cookies"])
		var cookies []authstate.Cookie
		if json.Unmarshal(raw, &cookies) != nil {
			return nil, errors.New("浏览器 Cookie 格式无效")
		}
		c.Cookies = cookies
		if local, ok := result["local"].(map[string]any); ok {
			c.LocalStorage = map[string]string{}
			for key, value := range local {
				if text, ok := value.(string); ok {
					c.LocalStorage[key] = text
				}
			}
		}
		if session, ok := result["session"].(map[string]any); ok {
			c.SessionStorage = map[string]string{}
			for key, value := range session {
				if text, ok := value.(string); ok {
					c.SessionStorage[key] = text
				}
			}
		}
		if input.TokenStorageKey != "" {
			token := c.LocalStorage[input.TokenStorageKey]
			if token == "" {
				return nil, errors.New("指定 Token 存储键不存在，未虚构登录态")
			}
			if c.Headers == nil {
				c.Headers = map[string]string{}
			}
			header := p.Login.TokenHeader
			if header == "" {
				header = "Authorization"
			}
			prefix := p.Login.TokenPrefix
			if prefix == "" && header == "Authorization" {
				prefix = "Bearer "
			}
			c.Headers[header] = prefix + token
		}
		profile, e := s.identityStore().Replace(ctx, taskID, p.ID, p.Version, c)
		if e != nil {
			return nil, errors.New("登录态保存冲突，请重新核对身份")
		}
		rawState, _ := json.Marshal(c)
		capturedSignature := sha256.Sum256(rawState)
		entry.signature = hex.EncodeToString(capturedSignature[:])
		profile, e = s.identityStore(ctx).Verify(ctx, taskID, profile.ID)
		if e != nil {
			return nil, errors.New("登录态已保存，身份探针尚需重新核对")
		}
		if e = s.completeIdentityWaits(ctx, profile); e != nil {
			return nil, errors.New("身份已核对，但等待结果交接失败，请重试校验")
		}
		return map[string]any{"identity": profile, "captured": true, "secrets_returned": false}, nil
	}
	if action == "submit" {
		_, _ = s.identityStore().MarkHuman(ctx, taskID, p.ID, "已提交登录表单；需要完成验证码、扫码或确认实际身份后再导入")
	}
	return result, nil
}
func (s *Server) closeIdentityBrowserIfCurrent(key string, expected *identityBrowserEntry) {
	s.identityBrowsers.mu.Lock()
	if s.identityBrowsers.entries[key] != expected {
		s.identityBrowsers.mu.Unlock()
		return
	}
	delete(s.identityBrowsers.entries, key)
	s.identityBrowsers.mu.Unlock()
	expected.mu.Lock()
	expected.closeClientLocked()
	expected.mu.Unlock()
}
func identityBrowserCall(ctx context.Context, client *mcp.Client, name, script string) (map[string]any, error) {
	callCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	result, err := client.CallTool(callCtx, name, map[string]any{"code": script})
	if err != nil || result.IsError {
		return nil, errors.New("登录浏览器操作未完成；未自动重试")
	}
	text := result.Text()
	if marker := strings.Index(text, "### Result"); marker >= 0 {
		text = text[marker+len("### Result"):]
		if end := strings.Index(text, "\n### "); end >= 0 {
			text = text[:end]
		}
	}
	text = strings.TrimSpace(text)
	var decoded any
	if json.Unmarshal([]byte(text), &decoded) != nil {
		return nil, errors.New("浏览器返回格式无效；未输出原始登录数据")
	}
	if value, ok := decoded.(string); ok {
		if json.Unmarshal([]byte(value), &decoded) != nil {
			return nil, errors.New("浏览器返回格式无效")
		}
	}
	output, ok := decoded.(map[string]any)
	if !ok {
		return nil, errors.New("浏览器返回格式无效")
	}
	return output, nil
}
