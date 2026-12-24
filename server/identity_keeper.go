package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/websocket"

	"lansu/db"
	authstate "lansu/identity"
)

const (
	keeperViewportWidth   = 1280
	keeperViewportHeight  = 800
	keeperIdleTimeout     = 20 * time.Minute
	keeperMaxConcurrentBG = 2
)

// keeperManager owns persistent real-Chrome interactive login sessions and the
// per-profile mutexes ensuring interactive sessions and background 8-minute
// keepalive ticks never race on the same --user-data-dir.
type keeperManager struct {
	mu       sync.Mutex
	locks    map[string]*sync.Mutex
	sessions map[string]*keeperLiveSession
	bgSem    chan struct{}
}

func newKeeperManager() *keeperManager {
	return &keeperManager{
		locks:    map[string]*sync.Mutex{},
		sessions: map[string]*keeperLiveSession{},
		bgSem:    make(chan struct{}, keeperMaxConcurrentBG),
	}
}

func (km *keeperManager) profileLock(key string) *sync.Mutex {
	km.mu.Lock()
	defer km.mu.Unlock()
	l := km.locks[key]
	if l == nil {
		l = &sync.Mutex{}
		km.locks[key] = l
	}
	return l
}

func (km *keeperManager) getSession(key string) *keeperLiveSession {
	km.mu.Lock()
	defer km.mu.Unlock()
	return km.sessions[key]
}

func (km *keeperManager) setSession(key string, sess *keeperLiveSession) {
	km.mu.Lock()
	defer km.mu.Unlock()
	if sess == nil {
		delete(km.sessions, key)
	} else {
		km.sessions[key] = sess
	}
}

func (km *keeperManager) closeAll() {
	km.mu.Lock()
	all := make([]*keeperLiveSession, 0, len(km.sessions))
	for k, v := range km.sessions {
		all = append(all, v)
		delete(km.sessions, k)
	}
	km.mu.Unlock()
	for _, s := range all {
		s.close()
	}
}

func (km *keeperManager) closeTask(taskID int64) {
	if km == nil || taskID <= 0 {
		return
	}
	km.mu.Lock()
	var victims []*keeperLiveSession
	for k, v := range km.sessions {
		if v != nil && v.taskID == taskID {
			victims = append(victims, v)
			delete(km.sessions, k)
		}
	}
	km.mu.Unlock()
	for _, s := range victims {
		s.close()
	}
}

// closeTaskIdentityKeepers shuts down any active persistent Chrome/Xvfb sessions
// belonging to taskID and removes its chrome-profiles/task-<id>/ directory so
// deleting a task never leaks browser processes or hundreds of MB of disk space.
func (s *Server) closeTaskIdentityKeepers(taskIDStr string) {
	if s == nil {
		return
	}
	tid, err := strconv.ParseInt(strings.TrimSpace(taskIDStr), 10, 64)
	if err != nil || tid <= 0 {
		return
	}
	if s.keeper != nil {
		s.keeper.closeTask(tid)
	}
	base := s.dataDir
	if base == "" && s.m != nil {
		base = s.m.dir
	}
	if base != "" {
		dir := filepath.Join(base, "runtime", "identities", "chrome-profiles", fmt.Sprintf("task-%d", tid))
		_ = os.RemoveAll(dir)
	}
}

type keeperLiveSession struct {
	key        string
	taskID     int64
	profileID  string
	profileDir string
	chromePath string
	headedXvfb bool
	browser    *persistentChromeProc
	idleTimer  *time.Timer
	mu         sync.Mutex
	closed     bool
}

func (ls *keeperLiveSession) touch(onIdle func()) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if ls.closed {
		return
	}
	if ls.idleTimer != nil {
		ls.idleTimer.Stop()
	}
	ls.idleTimer = time.AfterFunc(keeperIdleTimeout, onIdle)
}

func (ls *keeperLiveSession) close() {
	ls.mu.Lock()
	if ls.closed {
		ls.mu.Unlock()
		return
	}
	ls.closed = true
	if ls.idleTimer != nil {
		ls.idleTimer.Stop()
		ls.idleTimer = nil
	}
	b := ls.browser
	ls.browser = nil
	ls.mu.Unlock()
	if b != nil {
		b.Close()
	}
}

func sanitizeKeeperSegment(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "default"
	}
	return b.String()
}

func (s *Server) identityKeeperProfileDir(taskID int64, profileID string) string {
	base := s.dataDir
	if base == "" && s.m != nil {
		base = s.m.dir
	}
	return filepath.Join(base, "runtime", "identities", "chrome-profiles",
		fmt.Sprintf("task-%d", taskID), sanitizeKeeperSegment(profileID))
}

func (s *Server) identityKeeperProfileReady(taskID int64, profileID string) bool {
	dir := s.identityKeeperProfileDir(taskID, profileID)
	for _, rel := range []string{
		filepath.Join("Default", "Network", "Cookies"),
		filepath.Join("Default", "Cookies"),
		"Local State",
	} {
		if info, err := os.Stat(filepath.Join(dir, rel)); err == nil && info.Size() > 0 {
			return true
		}
	}
	return false
}

// findPersistentChromeBinary locates a real Chrome / Chromium / Edge executable
// so Google login runs in a genuine browser rather than Playwright's flagged harness.
func findPersistentChromeBinary() (string, error) {
	if envBin := strings.TrimSpace(os.Getenv("LANSU_CHROME_BIN")); envBin != "" {
		if info, err := os.Stat(envBin); err == nil && !info.IsDir() {
			return envBin, nil
		}
	}

	var candidates []string
	if runtime.GOOS == "windows" {
		localApp := os.Getenv("LOCALAPPDATA")
		progFiles := os.Getenv("PROGRAMFILES")
		progFilesX86 := os.Getenv("PROGRAMFILES(X86)")
		candidates = append(candidates,
			filepath.Join(progFiles, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(progFilesX86, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(localApp, "Google", "Chrome", "Application", "chrome.exe"),
			filepath.Join(progFilesX86, "Microsoft", "Edge", "Application", "msedge.exe"),
			filepath.Join(progFiles, "Microsoft", "Edge", "Application", "msedge.exe"),
		)
	} else {
		candidates = append(candidates,
			"/usr/bin/google-chrome",
			"/usr/bin/google-chrome-stable",
			"/opt/google/chrome/chrome",
			"/usr/bin/chromium",
			"/usr/bin/chromium-browser",
		)
		for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"} {
			if p, err := exec.LookPath(name); err == nil && p != "" {
				candidates = append(candidates, p)
			}
		}
		// Fallback to Playwright-installed full Chromium binaries (e.g. /root/.cache/ms-playwright/...).
		homes := []string{"/root"}
		if h, err := os.UserHomeDir(); err == nil && h != "" && h != "/root" {
			homes = append([]string{h}, homes...)
		}
		for _, h := range homes {
			for _, pat := range []string{
				filepath.Join(h, ".cache", "ms-playwright", "chromium-*", "chrome-linux64", "chrome"),
				filepath.Join(h, ".cache", "ms-playwright", "chromium-*", "chrome-linux", "chrome"),
			} {
				if matches, err := filepath.Glob(pat); err == nil {
					sort.Sort(sort.Reverse(sort.StringSlice(matches)))
					candidates = append(candidates, matches...)
				}
			}
		}
	}

	for _, c := range candidates {
		if c == "" {
			continue
		}
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return c, nil
		}
	}
	return "", errors.New("未找到可用的 Chrome/Chromium 浏览器，请安装 google-chrome 或 chromium，或设置 LANSU_CHROME_BIN")
}

func cleanStaleChromeLocks(profileDir string) {
	for _, name := range []string{"SingletonLock", "SingletonSocket", "SingletonCookie", "DevToolsActivePort"} {
		_ = os.Remove(filepath.Join(profileDir, name))
	}
}

func allocateLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port, nil
}

// startXvfbIfAvailable launches a lightweight isolated X11 virtual framebuffer
// on Linux so real Chrome runs in full headed mode (passing Google's anti-headless
// checks cleanly without needing a physical monitor).
func startXvfbIfAvailable() (*exec.Cmd, string, bool) {
	if runtime.GOOS != "linux" {
		return nil, "", false
	}
	xvfbBin, err := exec.LookPath("Xvfb")
	if err != nil || xvfbBin == "" {
		return nil, "", false
	}
	for disp := 91; disp < 190; disp++ {
		lockFile := fmt.Sprintf("/tmp/.X%d-lock", disp)
		sockFile := fmt.Sprintf("/tmp/.X11-unix/X%d", disp)
		if _, err := os.Stat(lockFile); err == nil {
			continue
		}
		if _, err := os.Stat(sockFile); err == nil {
			continue
		}
		displayStr := fmt.Sprintf(":%d", disp)
		cmd := exec.Command(xvfbBin, displayStr, "-screen", "0", fmt.Sprintf("%dx%dx24", keeperViewportWidth, keeperViewportHeight), "-nolisten", "tcp", "-ac")
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		if err := cmd.Start(); err != nil {
			continue
		}
		deadline := time.Now().Add(2500 * time.Millisecond)
		ready := false
		for time.Now().Before(deadline) {
			if _, serr := os.Stat(sockFile); serr == nil {
				ready = true
				break
			}
			time.Sleep(60 * time.Millisecond)
		}
		if ready {
			return cmd, displayStr, true
		}
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}
	return nil, "", false
}

// ---------------------------------------------------------------------------
// Minimal Pure-Go Chrome DevTools Protocol (CDP) Client
// ---------------------------------------------------------------------------

type cdpMsg struct {
	ID     int64           `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

type cdpClient struct {
	ws      *websocket.Conn
	writeMu sync.Mutex
	pendMu  sync.Mutex
	pending map[int64]chan cdpMsg
	nextID  atomic.Int64
	closed  atomic.Bool
	done    chan struct{}
}

func dialCDP(ctx context.Context, wsURL string) (*cdpClient, error) {
	cfg, err := websocket.NewConfig(wsURL, "http://127.0.0.1")
	if err != nil {
		return nil, err
	}
	var dialer net.Dialer
	rawConn, err := dialer.DialContext(ctx, "tcp", cfg.Location.Host)
	if err != nil {
		return nil, err
	}
	ws, err := websocket.NewClient(cfg, rawConn)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	ws.MaxPayloadBytes = 32 << 20 // 32 MiB for high-res screenshots & full cookie jars
	c := &cdpClient{
		ws:      ws,
		pending: map[int64]chan cdpMsg{},
		done:    make(chan struct{}),
	}
	go c.readLoop()
	return c, nil
}

func (c *cdpClient) readLoop() {
	defer func() {
		c.closed.Store(true)
		close(c.done)
		c.pendMu.Lock()
		for id, ch := range c.pending {
			close(ch)
			delete(c.pending, id)
		}
		c.pendMu.Unlock()
	}()
	for {
		var raw string
		if err := websocket.Message.Receive(c.ws, &raw); err != nil {
			return
		}
		var m cdpMsg
		if json.Unmarshal([]byte(raw), &m) != nil || m.ID == 0 {
			continue
		}
		c.pendMu.Lock()
		ch := c.pending[m.ID]
		delete(c.pending, m.ID)
		c.pendMu.Unlock()
		if ch != nil {
			ch <- m
			close(ch)
		}
	}
}

func (c *cdpClient) Call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	if c.closed.Load() {
		return nil, errors.New("CDP 连接已关闭")
	}
	id := c.nextID.Add(1)
	req := map[string]any{"id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	ch := make(chan cdpMsg, 1)
	c.pendMu.Lock()
	if c.closed.Load() {
		c.pendMu.Unlock()
		return nil, errors.New("CDP 连接已关闭")
	}
	c.pending[id] = ch
	c.pendMu.Unlock()

	c.writeMu.Lock()
	err = websocket.Message.Send(c.ws, string(payload))
	c.writeMu.Unlock()
	if err != nil {
		c.pendMu.Lock()
		delete(c.pending, id)
		c.pendMu.Unlock()
		return nil, err
	}

	select {
	case <-ctx.Done():
		c.pendMu.Lock()
		delete(c.pending, id)
		c.pendMu.Unlock()
		return nil, ctx.Err()
	case resp, ok := <-ch:
		if !ok {
			return nil, errors.New("CDP 浏览器连接中断")
		}
		if resp.Error != nil {
			return nil, fmt.Errorf("CDP %s: %s", method, resp.Error.Message)
		}
		return resp.Result, nil
	}
}

func (c *cdpClient) Close() {
	if c.closed.Swap(true) {
		return
	}
	_ = c.ws.Close()
}

type persistentChromeProc struct {
	cmd        *exec.Cmd
	xvfbCmd    *exec.Cmd
	cdp        *cdpClient
	port       int
	chromePath string
	headedXvfb bool
	closeOnce  sync.Once
}

func launchPersistentChrome(ctx context.Context, profileDir, proxyServer string, preferHeaded bool) (*persistentChromeProc, error) {
	chromeBin, err := findPersistentChromeBinary()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(profileDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建持久化浏览器目录失败: %w", err)
	}
	cleanStaleChromeLocks(profileDir)

	port, err := allocateLoopbackPort()
	if err != nil {
		return nil, fmt.Errorf("分配本地调试端口失败: %w", err)
	}

	var xvfbCmd *exec.Cmd
	var displayStr string
	headed := false
	if preferHeaded && runtime.GOOS == "linux" {
		xvfbCmd, displayStr, headed = startXvfbIfAvailable()
	}

	args := []string{
		"--user-data-dir=" + profileDir,
		fmt.Sprintf("--remote-debugging-port=%d", port),
		"--remote-debugging-address=127.0.0.1",
		"--remote-allow-origins=http://127.0.0.1",
		"--no-first-run",
		"--no-default-browser-check",
		"--disable-blink-features=AutomationControlled",
		"--disable-gpu",
		"--disable-dev-shm-usage",
		"--disable-infobars",
		"--disable-background-networking=false",
		fmt.Sprintf("--window-size=%d,%d", keeperViewportWidth, keeperViewportHeight),
		"--window-position=0,0",
		"--lang=zh-CN,zh,en-US,en",
	}
	if !headed {
		args = append(args,
			"--headless=new",
			"--user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
		)
	}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		args = append(args, "--no-sandbox", "--disable-setuid-sandbox")
	}
	if p := strings.TrimSpace(proxyServer); p != "" {
		args = append(args, "--proxy-server="+p)
	}
	args = append(args, "about:blank")

	cmd := exec.Command(chromeBin, args...)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	cmd.Env = os.Environ()
	if headed && displayStr != "" {
		cmd.Env = append(cmd.Env, "DISPLAY="+displayStr)
	}
	if err := cmd.Start(); err != nil {
		if xvfbCmd != nil && xvfbCmd.Process != nil {
			_ = xvfbCmd.Process.Kill()
			_, _ = xvfbCmd.Process.Wait()
		}
		return nil, fmt.Errorf("启动持久化 Chrome 失败: %w", err)
	}

	proc := &persistentChromeProc{
		cmd:        cmd,
		xvfbCmd:    xvfbCmd,
		port:       port,
		chromePath: chromeBin,
		headedXvfb: headed,
	}

	// Wait for DevTools HTTP endpoint and attach to the active page target.
	wsURL, err := waitForCDPPageWS(ctx, port)
	if err != nil {
		proc.Close()
		return nil, err
	}
	client, err := dialCDP(ctx, wsURL)
	if err != nil {
		proc.Close()
		return nil, fmt.Errorf("连接 Chrome DevTools 失败: %w", err)
	}
	proc.cdp = client

	// Apply consistent viewport & hide navigator.webdriver before any navigation.
	setupCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	_, _ = client.Call(setupCtx, "Page.enable", nil)
	_, _ = client.Call(setupCtx, "Network.enable", nil)
	_, _ = client.Call(setupCtx, "Emulation.setDeviceMetricsOverride", map[string]any{
		"width":             keeperViewportWidth,
		"height":            keeperViewportHeight,
		"deviceScaleFactor": 1,
		"mobile":            false,
	})
	_, _ = client.Call(setupCtx, "Page.addScriptToEvaluateOnNewDocument", map[string]any{
		"source": `try{Object.defineProperty(navigator,'webdriver',{get:()=>undefined});}catch(e){}`,
	})

	return proc, nil
}

func waitForCDPPageWS(ctx context.Context, port int) (string, error) {
	httpClient := &http.Client{Timeout: 2 * time.Second}
	listURL := fmt.Sprintf("http://127.0.0.1:%d/json/list", port)
	newURL := fmt.Sprintf("http://127.0.0.1:%d/json/new?about:blank", port)

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		resp, err := httpClient.Get(listURL)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			var targets []struct {
				Type                 string `json:"type"`
				URL                  string `json:"url"`
				WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
			}
			if json.Unmarshal(body, &targets) == nil {
				for _, t := range targets {
					if t.Type == "page" && t.WebSocketDebuggerURL != "" {
						return t.WebSocketDebuggerURL, nil
					}
				}
				// No page target yet — ask Chrome to open one.
				req, _ := http.NewRequestWithContext(ctx, http.MethodPut, newURL, nil)
				if nr, nerr := httpClient.Do(req); nerr == nil {
					nb, _ := io.ReadAll(io.LimitReader(nr.Body, 1<<20))
					_ = nr.Body.Close()
					var created struct {
						WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
					}
					if json.Unmarshal(nb, &created) == nil && created.WebSocketDebuggerURL != "" {
						return created.WebSocketDebuggerURL, nil
					}
				}
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return "", errors.New("等待持久化 Chrome DevTools 就绪超时")
}

func (p *persistentChromeProc) Close() {
	p.closeOnce.Do(func() {
		// Gracefully send Browser.close first so Chrome flushes SQLite cookie/storage
		// state cleanly into --user-data-dir on disk!
		if p.cdp != nil {
			cctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			_, _ = p.cdp.Call(cctx, "Browser.close", nil)
			cancel()
			p.cdp.Close()
		}
		if p.cmd != nil && p.cmd.Process != nil {
			done := make(chan struct{})
			go func() {
				_, _ = p.cmd.Process.Wait()
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(2500 * time.Millisecond):
				_ = p.cmd.Process.Kill()
				<-done
			}
		}
		if p.xvfbCmd != nil && p.xvfbCmd.Process != nil {
			_ = p.xvfbCmd.Process.Kill()
			_, _ = p.xvfbCmd.Process.Wait()
		}
	})
}

func (p *persistentChromeProc) Navigate(ctx context.Context, targetURL string) error {
	_, err := p.cdp.Call(ctx, "Page.navigate", map[string]any{"url": targetURL})
	return err
}

func (p *persistentChromeProc) CurrentURL(ctx context.Context) string {
	res, err := p.cdp.Call(ctx, "Runtime.evaluate", map[string]any{
		"expression":    "location.href",
		"returnByValue": true,
	})
	if err != nil {
		return ""
	}
	var out struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	_ = json.Unmarshal(res, &out)
	return out.Result.Value
}

func (p *persistentChromeProc) PageSnippet(ctx context.Context) string {
	res, err := p.cdp.Call(ctx, "Runtime.evaluate", map[string]any{
		"expression":    "(document.title||'') + ' ' + ((document.body&&document.body.innerText)||'').slice(0,800)",
		"returnByValue": true,
	})
	if err != nil {
		return ""
	}
	var out struct {
		Result struct {
			Value string `json:"value"`
		} `json:"result"`
	}
	_ = json.Unmarshal(res, &out)
	return out.Result.Value
}

func (p *persistentChromeProc) ScreenshotJPEG(ctx context.Context) (string, error) {
	res, err := p.cdp.Call(ctx, "Page.captureScreenshot", map[string]any{
		"format":  "jpeg",
		"quality": 80,
	})
	if err != nil {
		return "", err
	}
	var out struct {
		Data string `json:"data"`
	}
	if json.Unmarshal(res, &out) != nil || out.Data == "" {
		return "", errors.New("截图数据为空")
	}
	return out.Data, nil
}

func (p *persistentChromeProc) Click(ctx context.Context, x, y int) error {
	if x < 0 || x > keeperViewportWidth || y < 0 || y > keeperViewportHeight {
		return errors.New("点击坐标超出视口范围")
	}
	_, _ = p.cdp.Call(ctx, "Input.dispatchMouseEvent", map[string]any{
		"type": "mouseMoved", "x": x, "y": y,
	})
	if _, err := p.cdp.Call(ctx, "Input.dispatchMouseEvent", map[string]any{
		"type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1,
	}); err != nil {
		return err
	}
	_, err := p.cdp.Call(ctx, "Input.dispatchMouseEvent", map[string]any{
		"type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1,
	})
	return err
}

func (p *persistentChromeProc) Scroll(ctx context.Context, x, y, deltaY int) error {
	if x <= 0 {
		x = keeperViewportWidth / 2
	}
	if y <= 0 {
		y = keeperViewportHeight / 2
	}
	if deltaY == 0 {
		deltaY = 320
	}
	_, err := p.cdp.Call(ctx, "Input.dispatchMouseEvent", map[string]any{
		"type": "mouseWheel", "x": x, "y": y, "deltaX": 0, "deltaY": deltaY,
	})
	return err
}

func (p *persistentChromeProc) InsertText(ctx context.Context, text string) error {
	if text == "" {
		return nil
	}
	_, err := p.cdp.Call(ctx, "Input.insertText", map[string]any{"text": text})
	return err
}

func (p *persistentChromeProc) PressKey(ctx context.Context, key string) error {
	type keySpec struct {
		key  string
		code string
		vk   int
		text string
	}
	specs := map[string]keySpec{
		"enter":      {"Enter", "Enter", 13, "\r"},
		"backspace":  {"Backspace", "Backspace", 8, ""},
		"tab":        {"Tab", "Tab", 9, ""},
		"escape":     {"Escape", "Escape", 27, ""},
		"arrowdown":  {"ArrowDown", "ArrowDown", 40, ""},
		"arrowup":    {"ArrowUp", "ArrowUp", 38, ""},
		"arrowleft":  {"ArrowLeft", "ArrowLeft", 37, ""},
		"arrowright": {"ArrowRight", "ArrowRight", 39, ""},
		"space":      {" ", "Space", 32, " "},
	}
	if strings.EqualFold(strings.TrimSpace(key), "select_all") {
		if _, err := p.cdp.Call(ctx, "Input.dispatchKeyEvent", map[string]any{
			"type":                  "rawKeyDown",
			"modifiers":             2, // Ctrl
			"key":                   "a",
			"code":                  "KeyA",
			"windowsVirtualKeyCode": 65,
			"nativeVirtualKeyCode":  65,
		}); err != nil {
			return err
		}
		_, err := p.cdp.Call(ctx, "Input.dispatchKeyEvent", map[string]any{
			"type":                  "keyUp",
			"modifiers":             2,
			"key":                   "a",
			"code":                  "KeyA",
			"windowsVirtualKeyCode": 65,
			"nativeVirtualKeyCode":  65,
		})
		return err
	}
	spec, ok := specs[strings.ToLower(strings.TrimSpace(key))]
	if !ok {
		return fmt.Errorf("不支持的按键: %s", key)
	}
	downParams := map[string]any{
		"type":                  "rawKeyDown",
		"key":                   spec.key,
		"code":                  spec.code,
		"windowsVirtualKeyCode": spec.vk,
		"nativeVirtualKeyCode":  spec.vk,
	}
	if spec.text != "" {
		downParams["text"] = spec.text
		downParams["unmodifiedText"] = spec.text
	}
	if _, err := p.cdp.Call(ctx, "Input.dispatchKeyEvent", downParams); err != nil {
		return err
	}
	_, err := p.cdp.Call(ctx, "Input.dispatchKeyEvent", map[string]any{
		"type":                  "keyUp",
		"key":                   spec.key,
		"code":                  spec.code,
		"windowsVirtualKeyCode": spec.vk,
		"nativeVirtualKeyCode":  spec.vk,
	})
	return err
}

type cdpCookie struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Domain   string  `json:"domain"`
	Path     string  `json:"path"`
	Expires  float64 `json:"expires"`
	HTTPOnly bool    `json:"httpOnly"`
	Secure   bool    `json:"secure"`
	SameSite string  `json:"sameSite"`
}

func (p *persistentChromeProc) GetAllCookies(ctx context.Context) ([]cdpCookie, error) {
	res, err := p.cdp.Call(ctx, "Storage.getCookies", nil)
	if err != nil {
		res, err = p.cdp.Call(ctx, "Network.getAllCookies", nil)
		if err != nil {
			return nil, err
		}
	}
	var out struct {
		Cookies []cdpCookie `json:"cookies"`
	}
	if err := json.Unmarshal(res, &out); err != nil {
		return nil, err
	}
	return out.Cookies, nil
}

func isKeeperHighPriorityCookie(name string) bool {
	u := strings.ToUpper(strings.TrimSpace(name))
	switch u {
	case "SID", "HSID", "SSID", "APISID", "SAPISID", "OSID", "__SECURE-OSID",
		"__SECURE-1PSID", "__SECURE-3PSID", "__SECURE-1PSIDTS", "__SECURE-3PSIDTS",
		"__SECURE-1PAPISID", "__SECURE-3PAPISID", "SIDCC", "__SECURE-1PSIDCC", "__SECURE-3PSIDCC",
		"NID", "JSESSIONID", "PHPSESSID", "CONNECT.SID", "USER_SESSION", "KA_SESSIONID":
		return true
	}
	return strings.Contains(u, "SESSION") || strings.Contains(u, "TOKEN") ||
		strings.Contains(u, "AUTH") || strings.Contains(u, "CSRF") ||
		strings.Contains(u, "XSRF") || strings.Contains(u, "JWT") || strings.Contains(u, "PSID")
}

func keeperCookieMatchesOrigin(cookieDomain, originHost string) bool {
	dom := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(cookieDomain)), ".")
	host := strings.ToLower(strings.TrimSpace(originHost))
	if dom == "" || host == "" {
		return true
	}
	return host == dom || strings.HasSuffix(host, "."+dom)
}

// filterKeeperCookies selects valid cookies belonging to targetOrigin from Chrome's
// full jar, prioritizing high-value auth/HttpOnly cookies and capping at 100 entries.
func filterKeeperCookies(raw []cdpCookie, targetOrigin string) ([]authstate.Cookie, []string) {
	u, err := url.Parse(targetOrigin)
	originHost := ""
	if err == nil && u != nil {
		originHost = strings.ToLower(u.Hostname())
	}
	type ckKey struct {
		name   string
		domain string
		path   string
	}
	dedup := map[ckKey]authstate.Cookie{}
	for _, c := range raw {
		name := strings.TrimSpace(c.Name)
		val := strings.TrimSpace(c.Value)
		if name == "" || strings.ContainsAny(val, "\r\n;") {
			continue
		}
		if !keeperCookieMatchesOrigin(c.Domain, originHost) {
			continue
		}
		path := strings.TrimSpace(c.Path)
		if path == "" {
			path = "/"
		}
		exp := c.Expires
		if exp < 0 {
			exp = 0
		}
		dedup[ckKey{name: name, domain: c.Domain, path: path}] = authstate.Cookie{
			Name:     name,
			Value:    val,
			Domain:   c.Domain,
			Path:     path,
			Expires:  exp,
			HTTPOnly: c.HTTPOnly,
			Secure:   c.Secure,
			SameSite: c.SameSite,
		}
	}
	list := make([]authstate.Cookie, 0, len(dedup))
	for _, ck := range dedup {
		list = append(list, ck)
	}
	sort.Slice(list, func(i, j int) bool {
		pi := isKeeperHighPriorityCookie(list[i].Name)
		pj := isKeeperHighPriorityCookie(list[j].Name)
		if pi != pj {
			return pi
		}
		if list[i].HTTPOnly != list[j].HTTPOnly {
			return list[i].HTTPOnly
		}
		return list[i].Name < list[j].Name
	})
	if len(list) > 100 {
		list = list[:100]
	}
	var keyNames []string
	seenName := map[string]bool{}
	for _, ck := range list {
		if isKeeperHighPriorityCookie(ck.Name) && !seenName[ck.Name] {
			seenName[ck.Name] = true
			keyNames = append(keyNames, ck.Name)
		}
	}
	return list, keyNames
}

func buildCookieHeaderString(cookies []authstate.Cookie) string {
	seen := map[string]bool{}
	parts := make([]string, 0, len(cookies))
	for _, ck := range cookies {
		if ck.Name == "" || ck.Value == "" || seen[ck.Name] {
			continue
		}
		seen[ck.Name] = true
		parts = append(parts, ck.Name+"="+ck.Value)
	}
	return strings.Join(parts, "; ")
}

func (s *Server) syncKeeperLoot(ctx context.Context, taskID int64, p authstate.Profile, cookies []authstate.Cookie) {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 || len(cookies) == 0 {
		return
	}
	cookieHeader := buildCookieHeaderString(cookies)
	if cookieHeader == "" {
		return
	}
	label := "[自动保活] " + p.Label
	if _, err := s.m.pg.RecordLoot(ctx, taskID, 0, "keeper", db.LootInput{
		LootType:   "session_token",
		Label:      label,
		Secret:     map[string]string{"cookie": cookieHeader},
		Evidence:   fmt.Sprintf("云端持久化 Chrome 自动保活刷新（%s，账号 %s，共 %d 条 Cookie，刷新于 %s）", p.Origin, firstNonEmpty(p.Subject, p.Probe.ExpectedSubject), len(cookies), time.Now().UTC().Format(time.RFC3339)),
		Confidence: "observed",
		Status:     "verified",
	}); err != nil {
		log.Printf("[identity-keeper] sync loot failed for task #%d profile %s: %v", taskID, p.ID, err)
	}
}

func (s *Server) syncCookiesAndVerify(ctx context.Context, taskID int64, profileID string, rawCookies []cdpCookie, pageURL, pageSnippet string, kaPatch *authstate.KeepaliveConfig) (authstate.Profile, []string, error) {
	store := s.identityStore(ctx)
	p, _, err := store.Load(ctx, taskID, profileID)
	if err != nil {
		return p, nil, err
	}
	filtered, keyNames := filterKeeperCookies(rawCookies, p.Origin)
	if len(filtered) == 0 {
		return p, nil, fmt.Errorf("未捕获到 %s 域的可用 Cookie，请确认已在浏览器中完成登录并打开目标页面", p.Origin)
	}

	// Detect Google logged-out redirect or ESF 500 directly from the live browser page.
	lowerURL := strings.ToLower(pageURL)
	if strings.Contains(lowerURL, "accounts.google.com/v3/signin") ||
		strings.Contains(lowerURL, "accounts.google.com/servicelogin") ||
		strings.Contains(lowerURL, "accounts.google.com/interactive/login") {
		_, _ = store.UpdateKeepalive(ctx, taskID, profileID, func(ka *authstate.KeepaliveConfig) {
			ka.LastError = "浏览器已跳转回登录页（会话可能被远端注销），请重新在云端浏览器中登录一次"
		})
		return p, keyNames, errors.New("当前页面停留在登录页，请先完成登录后再提取同步")
	}

	now := time.Now().UTC()
	p, _, err = store.RefreshCookiesFromKeeper(ctx, taskID, profileID, filtered, func(ka *authstate.KeepaliveConfig) {
		if kaPatch != nil {
			ka.Enabled = kaPatch.Enabled
			if kaPatch.IntervalMinutes > 0 {
				ka.IntervalMinutes = kaPatch.IntervalMinutes
			}
			ka.URL = kaPatch.URL
			ka.SyncToLoot = kaPatch.SyncToLoot
		}
		ka.ProfileDirReady = true
		ka.LastRefreshedAt = now
		ka.LastError = ""
		ka.RefreshCount++
	})
	if err != nil {
		return p, keyNames, err
	}

	if p.Keepalive.SyncToLoot {
		s.syncKeeperLoot(ctx, taskID, p, filtered)
	}

	// Run standard Verify() (now supports both JSON probes and html:contains Google probes).
	verified, vErr := store.Verify(ctx, taskID, profileID)
	if vErr != nil {
		log.Printf("[identity-keeper] verify after sync returned error for task #%d profile %s: %v", taskID, profileID, vErr)
		return p, keyNames, nil
	}
	if verified.State == "verified" {
		_ = s.completeIdentityWaits(ctx, verified)
	}
	s.fanOutMirroredIdentities(ctx, taskID, profileID, rawCookies, verified)
	return verified, keyNames, nil
}

// ---------------------------------------------------------------------------
// Interactive Remote Browser Login & Keepalive HTTP Handlers
// ---------------------------------------------------------------------------

type keeperSessionReq struct {
	Action          string `json:"action"` // open | screen | navigate | click | scroll | type | key | sync | close | clear
	URL             string `json:"url"`
	X               int    `json:"x"`
	Y               int    `json:"y"`
	DeltaY          int    `json:"delta_y"`
	Text            string `json:"text"`
	PressEnter      bool   `json:"press_enter"`
	Key             string `json:"key"`
	EnableKeepalive *bool  `json:"enable_keepalive"`
	IntervalMinutes int    `json:"interval_minutes"`
	KeepaliveURL    string `json:"keepalive_url"`
	SyncToLoot      *bool  `json:"sync_to_loot"`
}

func (s *Server) identityKeeperSessionAPI(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "任务ID无效")
		return
	}
	profileID := strings.TrimSpace(r.PathValue("profile"))
	if profileID == "" {
		writeErr(w, 400, "身份ID无效")
		return
	}
	if err := s.captureTaskWritable(taskID); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32768)
	var req keeperSessionReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "无效请求参数")
		return
	}

	store := s.identityStore(r.Context())
	prof, creds, err := store.Load(r.Context(), taskID, profileID)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}

	key := identityBrowserKey(taskID, profileID)
	lock := s.keeper.profileLock(key)
	lock.Lock()
	defer lock.Unlock()

	profileDir := s.identityKeeperProfileDir(taskID, profileID)
	action := strings.ToLower(strings.TrimSpace(req.Action))

	switch action {
	case "close":
		if sess := s.keeper.getSession(key); sess != nil {
			s.keeper.setSession(key, nil)
			sess.close()
		}
		writeJSON(w, 200, map[string]any{
			"closed":            true,
			"profile_dir_ready": s.identityKeeperProfileReady(taskID, profileID),
		})
		return

	case "clear":
		if sess := s.keeper.getSession(key); sess != nil {
			s.keeper.setSession(key, nil)
			sess.close()
		}
		_ = os.RemoveAll(profileDir)
		updated, _ := store.UpdateKeepalive(r.Context(), taskID, profileID, func(ka *authstate.KeepaliveConfig) {
			ka.ProfileDirReady = false
			ka.Enabled = false
			ka.LastError = ""
		})
		writeJSON(w, 200, map[string]any{
			"cleared":  true,
			"identity": updated,
		})
		return
	}

	// Ensure persistent Chrome is running for open/screen/navigate/click/scroll/type/key/sync.
	sess := s.keeper.getSession(key)
	if sess == nil || sess.closed || sess.browser == nil {
		if action != "open" {
			writeErr(w, 409, "云端持久化浏览器尚未打开，请先点击「打开云端登录浏览器」")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		proxy := ""
		if s.m != nil {
			proxy = strings.TrimSpace(s.m.GlobalProxy())
		}
		proc, lerr := launchPersistentChrome(ctx, profileDir, proxy, true)
		if lerr != nil {
			writeErr(w, 500, lerr.Error())
			return
		}
		sess = &keeperLiveSession{
			key:        key,
			taskID:     taskID,
			profileID:  profileID,
			profileDir: profileDir,
			chromePath: proc.chromePath,
			headedXvfb: proc.headedXvfb,
			browser:    proc,
		}
		s.keeper.setSession(key, sess)
		target := strings.TrimSpace(req.URL)
		if target == "" {
			target = prof.Keepalive.URL
		}
		if target == "" {
			target = prof.Origin
		}
		if target != "" {
			_ = proc.Navigate(ctx, target)
			time.Sleep(1200 * time.Millisecond)
		}
	} else if action == "open" && strings.TrimSpace(req.URL) != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		_ = sess.browser.Navigate(ctx, strings.TrimSpace(req.URL))
		time.Sleep(1000 * time.Millisecond)
	}

	sess.touch(func() {
		if cur := s.keeper.getSession(key); cur == sess {
			s.keeper.setSession(key, nil)
			sess.close()
		}
	})

	opTimeout := 25 * time.Second
	if action == "sync" {
		opTimeout = 55 * time.Second
	}
	opCtx, cancel := context.WithTimeout(r.Context(), opTimeout)
	defer cancel()

	switch action {
	case "open", "screen":
		// Just capture fresh screenshot + URL below.
	case "navigate":
		target := strings.TrimSpace(req.URL)
		if u, uerr := url.Parse(target); uerr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			writeErr(w, 400, "请输入有效的 http/https 网址")
			return
		}
		if err := sess.browser.Navigate(opCtx, target); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		time.Sleep(1200 * time.Millisecond)
	case "click":
		if err := sess.browser.Click(opCtx, req.X, req.Y); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		time.Sleep(450 * time.Millisecond)
	case "scroll":
		if err := sess.browser.Scroll(opCtx, req.X, req.Y, req.DeltaY); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		time.Sleep(250 * time.Millisecond)
	case "type":
		if err := sess.browser.InsertText(opCtx, req.Text); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if req.PressEnter {
			time.Sleep(120 * time.Millisecond)
			_ = sess.browser.PressKey(opCtx, "Enter")
		}
		time.Sleep(450 * time.Millisecond)
	case "type_saved_username":
		val := strings.TrimSpace(creds.Username)
		if val == "" {
			val = strings.TrimSpace(prof.Probe.ExpectedSubject)
		}
		if val == "" {
			writeErr(w, 400, "该身份未保存账号或预期用户标识")
			return
		}
		if err := sess.browser.InsertText(opCtx, val); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if req.PressEnter {
			time.Sleep(120 * time.Millisecond)
			_ = sess.browser.PressKey(opCtx, "Enter")
		}
		time.Sleep(600 * time.Millisecond)
	case "type_saved_password":
		if creds.Password == "" {
			writeErr(w, 400, "该身份未保存密码，请在下方输入框手工发送密码")
			return
		}
		if err := sess.browser.InsertText(opCtx, creds.Password); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if req.PressEnter {
			time.Sleep(120 * time.Millisecond)
			_ = sess.browser.PressKey(opCtx, "Enter")
		}
		time.Sleep(700 * time.Millisecond)
	case "key":
		if err := sess.browser.PressKey(opCtx, req.Key); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		time.Sleep(400 * time.Millisecond)
	case "sync":
		rawCookies, cerr := sess.browser.GetAllCookies(opCtx)
		if cerr != nil {
			writeErr(w, 500, "读取浏览器 Cookie 失败: "+cerr.Error())
			return
		}
		curURL := sess.browser.CurrentURL(opCtx)
		snippet := sess.browser.PageSnippet(opCtx)
		ka := prof.Keepalive
		if req.EnableKeepalive != nil {
			ka.Enabled = *req.EnableKeepalive
		}
		if req.IntervalMinutes > 0 {
			ka.IntervalMinutes = req.IntervalMinutes
		}
		if strings.TrimSpace(req.KeepaliveURL) != "" {
			ka.URL = strings.TrimSpace(req.KeepaliveURL)
		} else if ka.URL == "" && curURL != "" && strings.HasPrefix(curURL, prof.Origin) {
			ka.URL = curURL
		}
		if req.SyncToLoot != nil {
			ka.SyncToLoot = *req.SyncToLoot
		}
		updated, keyNames, serr := s.syncCookiesAndVerify(opCtx, taskID, profileID, rawCookies, curURL, snippet, &ka)
		if serr != nil {
			writeErr(w, 409, serr.Error())
			return
		}
		shot, _ := sess.browser.ScreenshotJPEG(opCtx)
		writeJSON(w, 200, map[string]any{
			"synced":            true,
			"identity":          updated,
			"key_cookies":       keyNames,
			"url":               curURL,
			"jpeg":              shot,
			"headed_xvfb":       sess.headedXvfb,
			"profile_dir_ready": true,
		})
		return
	default:
		writeErr(w, 400, "未知的云端浏览器操作: "+action)
		return
	}

	shot, serr := sess.browser.ScreenshotJPEG(opCtx)
	if serr != nil {
		// Process may have died; clear session cleanly.
		s.keeper.setSession(key, nil)
		sess.close()
		writeErr(w, 500, "获取远程画面失败: "+serr.Error())
		return
	}
	curURL := sess.browser.CurrentURL(opCtx)
	rawCookies, _ := sess.browser.GetAllCookies(opCtx)
	filtered, keyNames := filterKeeperCookies(rawCookies, prof.Origin)
	writeJSON(w, 200, map[string]any{
		"open":              true,
		"url":               curURL,
		"jpeg":              shot,
		"width":             keeperViewportWidth,
		"height":            keeperViewportHeight,
		"headed_xvfb":       sess.headedXvfb,
		"cookie_count":      len(filtered),
		"key_cookies":       keyNames,
		"profile_dir_ready": true,
	})
}

func (s *Server) identityKeepaliveConfigAPI(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "任务ID无效")
		return
	}
	profileID := strings.TrimSpace(r.PathValue("profile"))
	if profileID == "" {
		writeErr(w, 400, "身份ID无效")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	var req struct {
		Enabled         bool   `json:"enabled"`
		IntervalMinutes int    `json:"interval_minutes"`
		URL             string `json:"url"`
		SyncToLoot      bool   `json:"sync_to_loot"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "无效的保活配置")
		return
	}
	ready := s.identityKeeperProfileReady(taskID, profileID)
	if req.Enabled && !ready {
		writeErr(w, 409, "尚未在云端持久化浏览器中完成首次登录，请先打开云端登录浏览器登录一次并点击「同步 Cookie 并开启自动保活」")
		return
	}
	updated, err := s.identityStore(r.Context()).UpdateKeepalive(r.Context(), taskID, profileID, func(ka *authstate.KeepaliveConfig) {
		ka.Enabled = req.Enabled
		ka.IntervalMinutes = req.IntervalMinutes
		ka.URL = strings.TrimSpace(req.URL)
		ka.SyncToLoot = req.SyncToLoot
		ka.ProfileDirReady = ready
		if !req.Enabled {
			ka.LastError = ""
		}
	})
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, updated)
}

func (s *Server) identityKeepaliveRefreshAPI(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "任务ID无效")
		return
	}
	profileID := strings.TrimSpace(r.PathValue("profile"))
	if profileID == "" {
		writeErr(w, 400, "身份ID无效")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	updated, keyNames, err := s.refreshIdentityViaPersistentChrome(ctx, taskID, profileID)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"refreshed":   true,
		"identity":    updated,
		"key_cookies": keyNames,
	})
}

// refreshIdentityViaPersistentChrome launches the profile's persistent Chrome
// briefly (~6 seconds), loads the keepalive URL so Google natively executes
// accounts.google.com/RotateCookies using its on-disk LSID, extracts the fresh
// cookie set via CDP, persists to vault (+ optional loot), verifies, and closes
// Chrome cleanly so idle RAM drops back to 0 MB.
func (s *Server) refreshIdentityViaPersistentChrome(ctx context.Context, taskID int64, profileID string) (authstate.Profile, []string, error) {
	store := s.identityStore(ctx)
	p, _, err := store.Load(ctx, taskID, profileID)
	if err != nil {
		return p, nil, err
	}
	if !s.identityKeeperProfileReady(taskID, profileID) {
		return p, nil, errors.New("未找到云端持久化浏览器登录档案，请先在「登录身份」页用云端浏览器登录一次")
	}

	key := identityBrowserKey(taskID, profileID)
	lock := s.keeper.profileLock(key)
	lock.Lock()
	defer lock.Unlock()

	// If the user currently has the interactive login browser open, reuse it directly
	// instead of spawning a competing process on the same --user-data-dir.
	if sess := s.keeper.getSession(key); sess != nil && !sess.closed && sess.browser != nil {
		targetURL := firstNonEmpty(p.Keepalive.URL, p.Probe.URL, p.Origin)
		if targetURL != "" {
			_ = sess.browser.Navigate(ctx, targetURL)
			time.Sleep(4 * time.Second)
		}
		rawCookies, cerr := sess.browser.GetAllCookies(ctx)
		if cerr != nil {
			return p, nil, cerr
		}
		return s.syncCookiesAndVerify(ctx, taskID, profileID, rawCookies, sess.browser.CurrentURL(ctx), sess.browser.PageSnippet(ctx), nil)
	}

	proxy := ""
	if s.m != nil {
		proxy = strings.TrimSpace(s.m.GlobalProxy())
	}
	profileDir := s.identityKeeperProfileDir(taskID, profileID)
	proc, err := launchPersistentChrome(ctx, profileDir, proxy, true)
	if err != nil {
		_, _ = store.UpdateKeepalive(ctx, taskID, profileID, func(ka *authstate.KeepaliveConfig) {
			ka.LastError = preview(err.Error(), 200)
		})
		return p, nil, err
	}
	defer proc.Close()

	targetURL := firstNonEmpty(p.Keepalive.URL, p.Probe.URL, p.Origin)
	if targetURL != "" {
		if err := proc.Navigate(ctx, targetURL); err != nil {
			_, _ = store.UpdateKeepalive(ctx, taskID, profileID, func(ka *authstate.KeepaliveConfig) {
				ka.LastError = "打开保活页面失败: " + preview(err.Error(), 160)
			})
			return p, nil, err
		}
		// Give real Chrome ~4.5s to finish DOM bootstrap + Google RotateCookies XHR.
		select {
		case <-ctx.Done():
			return p, nil, ctx.Err()
		case <-time.After(4500 * time.Millisecond):
		}
	}

	rawCookies, cerr := proc.GetAllCookies(ctx)
	if cerr != nil {
		_, _ = store.UpdateKeepalive(ctx, taskID, profileID, func(ka *authstate.KeepaliveConfig) {
			ka.LastError = "读取 Cookie 失败: " + preview(cerr.Error(), 160)
		})
		return p, nil, cerr
	}
	curURL := proc.CurrentURL(ctx)
	snippet := proc.PageSnippet(ctx)
	updated, keyNames, serr := s.syncCookiesAndVerify(ctx, taskID, profileID, rawCookies, curURL, snippet, nil)
	if serr != nil {
		log.Printf("[identity-keeper] task #%d profile %s refresh failed: %v", taskID, profileID, serr)
		s.sendOperatorAlertAsync(OperatorAlert{
			TaskID:    taskID,
			Kind:      "blocked",
			Title:     fmt.Sprintf("云端保活登录态失效（%s）：需要重新扫码/登录一次", p.Label),
			Detail:    fmt.Sprintf("身份 %s（%s）自动保活刷新失败：%s。请前往「登录身份」打开云端登录浏览器重新登录。", p.Label, p.Origin, serr.Error()),
			DedupeKey: fmt.Sprintf("keeper_fail|%d|%s", taskID, profileID),
			Cooldown:  60 * time.Minute,
		})
		return updated, keyNames, serr
	}
	log.Printf("[identity-keeper] task #%d profile %s (%s) refreshed %d cookies (state=%s, count=%d)",
		taskID, profileID, p.Label, updated.CookieCount, updated.State, updated.Keepalive.RefreshCount)
	return updated, keyNames, nil
}

// startIdentityKeepaliveLoop runs in the background for the lifetime of Server,
// checking every 60 seconds for any persistent-Chrome identity profile whose
// keepalive interval has elapsed and refreshing its rolling session cookies.
func (s *Server) startIdentityKeepaliveLoop() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	go func() {
		// Short initial delay so DB/tasks settle first.
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(20 * time.Second):
		}
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			s.runIdentityKeepaliveSweep()
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}

func (s *Server) runIdentityKeepaliveSweep() {
	if s == nil || s.m == nil || s.m.pg == nil || s.ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(s.ctx, 15*time.Second)
	rows, err := s.m.pg.AllAuthProfiles(ctx)
	cancel()
	if err != nil || len(rows) == 0 {
		return
	}
	now := time.Now().UTC()
	for _, row := range rows {
		var p authstate.Profile
		if json.Unmarshal(row.Metadata, &p) != nil {
			continue
		}
		if !p.Keepalive.Enabled {
			continue
		}
		ka := authstate.NormalizeKeepaliveConfig(p.Keepalive)
		interval := time.Duration(ka.IntervalMinutes) * time.Minute
		if p.State != "verified" && interval > 2*time.Minute {
			interval = 2 * time.Minute
		}
		if !ka.LastRefreshedAt.IsZero() && now.Sub(ka.LastRefreshedAt) < interval {
			continue
		}
		if !s.identityKeeperProfileReady(row.TaskID, row.ID) {
			continue
		}
		key := identityBrowserKey(row.TaskID, row.ID)
		if sess := s.keeper.getSession(key); sess != nil && !sess.closed {
			continue // Don't interrupt active interactive login.
		}
		select {
		case s.keeper.bgSem <- struct{}{}:
			go func(tid int64, pid string) {
				defer func() { <-s.keeper.bgSem }()
				rctx, rcancel := context.WithTimeout(s.ctx, 75*time.Second)
				defer rcancel()
				_, _, _ = s.refreshIdentityViaPersistentChrome(rctx, tid, pid)
			}(row.TaskID, row.ID)
		default:
			// Concurrency cap reached; remaining profiles will run on next 60s tick.
			return
		}
	}
}

// ---------------------------------------------------------------------------
// Cross-Task Identity Sync & Live Keepalive Mirror Fan-Out
// ---------------------------------------------------------------------------

// extractRegistrableRoot returns the eTLD+1-like root label (e.g. "google.com",
// "kaggle.com") used to highlight same-type / same-vendor tasks for one-click sync.
func extractRegistrableRoot(hostOrURL string) string {
	raw := strings.TrimSpace(hostOrURL)
	if raw == "" {
		return ""
	}
	host := raw
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			host = u.Hostname()
		}
	}
	host = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(host), "."))
	parts := strings.Split(host, ".")
	if len(parts) < 2 {
		return host
	}
	last2 := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if len(parts) >= 3 {
		switch last2 {
		case "co.uk", "com.cn", "org.cn", "gov.cn", "com.hk", "co.jp", "edu.kg", "loc.cc":
			return parts[len(parts)-3] + "." + last2
		}
	}
	return last2
}

func taskMatchesOriginType(taskText string, origin string) bool {
	root := extractRegistrableRoot(origin)
	if root == "" || strings.TrimSpace(taskText) == "" {
		return false
	}
	lowerText := strings.ToLower(taskText)
	if strings.Contains(lowerText, root) {
		return true
	}
	brand := strings.Split(root, ".")[0]
	if len(brand) >= 4 && strings.Contains(lowerText, brand) {
		return true
	}
	if root == "google.com" && (strings.Contains(lowerText, "gcp") || strings.Contains(lowerText, "google")) {
		return true
	}
	return false
}

type syncableIdentityItem struct {
	TaskID           int64  `json:"task_id"`
	TaskName         string `json:"task_name"`
	ProfileID        string `json:"profile_id"`
	Label            string `json:"label"`
	Origin           string `json:"origin"`
	State            string `json:"state"`
	Subject          string `json:"subject,omitempty"`
	Role             string `json:"role,omitempty"`
	CookieCount      int    `json:"cookie_count"`
	KeepaliveEnabled bool   `json:"keepalive_enabled"`
	IntervalMinutes  int    `json:"interval_minutes"`
	SameType         bool   `json:"same_type"`
	AlreadySynced    bool   `json:"already_synced"`
}

func (s *Server) listSyncableIdentitiesAPI(w http.ResponseWriter, r *http.Request) {
	dstTaskID, ok := pathInt(r, "id")
	if !ok || dstTaskID <= 0 {
		writeErr(w, 400, "任务ID无效")
		return
	}
	ctx := r.Context()
	dstTaskText := ""
	if tk := s.m.ResolveTask(fmt.Sprintf("%d", dstTaskID)); tk != nil {
		dstTaskText = tk.Name + " " + tk.Description + " " + tk.Goal
	} else if dbTask, err := s.m.pg.GetTask(dstTaskID); err == nil && dbTask != nil {
		dstTaskText = dbTask.Name + " " + dbTask.Description + " " + dbTask.Goal
	}

	allRows, err := s.m.pg.AllAuthProfiles(ctx)
	if err != nil {
		writeErr(w, 500, "无法读取可同步身份列表")
		return
	}

	// Track which (srcTaskID, srcProfileID) pairs are already mirrored into dstTaskID.
	alreadyMirrored := map[string]bool{}
	for _, row := range allRows {
		if row.TaskID != dstTaskID {
			continue
		}
		var p authstate.Profile
		if json.Unmarshal(row.Metadata, &p) == nil && p.Keepalive.MirrorFromTaskID > 0 {
			alreadyMirrored[fmt.Sprintf("%d/%s", p.Keepalive.MirrorFromTaskID, p.Keepalive.MirrorFromProfileID)] = true
		}
	}

	taskNames := map[int64]string{}
	items := make([]syncableIdentityItem, 0)
	for _, row := range allRows {
		if row.TaskID == dstTaskID {
			continue
		}
		var p authstate.Profile
		if json.Unmarshal(row.Metadata, &p) != nil {
			continue
		}
		// Skip profiles that are themselves mirrors (always mirror from the primary source Chrome).
		if p.Keepalive.MirrorFromTaskID > 0 {
			continue
		}
		// Skip completely empty identities that have neither cookies nor headers nor password.
		if p.CookieCount == 0 && p.HeaderCount == 0 && !p.HasPassword {
			continue
		}
		tName, ok := taskNames[row.TaskID]
		if !ok {
			if tk := s.m.ResolveTask(fmt.Sprintf("%d", row.TaskID)); tk != nil {
				tName = firstNonEmpty(tk.Name, preview(tk.Description, 48))
			} else if dbTask, err := s.m.pg.GetTask(row.TaskID); err == nil && dbTask != nil {
				tName = firstNonEmpty(dbTask.Name, preview(dbTask.Description, 48))
			}
			taskNames[row.TaskID] = tName
		}
		ka := authstate.NormalizeKeepaliveConfig(p.Keepalive)
		items = append(items, syncableIdentityItem{
			TaskID:           row.TaskID,
			TaskName:         tName,
			ProfileID:        p.ID,
			Label:            p.Label,
			Origin:           p.Origin,
			State:            p.State,
			Subject:          p.Subject,
			Role:             p.Role,
			CookieCount:      p.CookieCount,
			KeepaliveEnabled: ka.Enabled,
			IntervalMinutes:  ka.IntervalMinutes,
			SameType:         taskMatchesOriginType(dstTaskText, p.Origin),
			AlreadySynced:    alreadyMirrored[fmt.Sprintf("%d/%s", row.TaskID, p.ID)],
		})
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].SameType != items[j].SameType {
			return items[i].SameType
		}
		vi := items[i].State == "verified"
		vj := items[j].State == "verified"
		if vi != vj {
			return vi
		}
		if items[i].KeepaliveEnabled != items[j].KeepaliveEnabled {
			return items[i].KeepaliveEnabled
		}
		if items[i].TaskID != items[j].TaskID {
			return items[i].TaskID > items[j].TaskID
		}
		return items[i].Label < items[j].Label
	})

	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) syncIdentitiesFromTaskAPI(w http.ResponseWriter, r *http.Request) {
	dstTaskID, ok := pathInt(r, "id")
	if !ok || dstTaskID <= 0 {
		writeErr(w, 400, "目标任务ID无效")
		return
	}
	if err := s.captureTaskWritable(dstTaskID); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	var req struct {
		SourceTaskID int64    `json:"source_task_id"`
		ProfileIDs   []string `json:"profile_ids"`
		TargetOrigin string   `json:"target_origin"`
		SyncToLoot   *bool    `json:"sync_to_loot"`
	}
	if err := decode(r, &req); err != nil || req.SourceTaskID <= 0 {
		writeErr(w, 400, "请提供有效的源任务 ID")
		return
	}
	if req.SourceTaskID == dstTaskID {
		writeErr(w, 400, "源任务与目标任务不能相同")
		return
	}
	syncLoot := true
	if req.SyncToLoot != nil {
		syncLoot = *req.SyncToLoot
	}

	ctx := r.Context()
	store := s.identityStore(ctx)
	targetIDs := req.ProfileIDs
	if len(targetIDs) == 0 {
		srcList, err := store.List(ctx, req.SourceTaskID)
		if err != nil {
			writeErr(w, 500, "读取源任务身份失败")
			return
		}
		for _, p := range srcList {
			if p.Keepalive.MirrorFromTaskID > 0 {
				continue
			}
			if p.CookieCount > 0 || p.HeaderCount > 0 || p.HasPassword {
				targetIDs = append(targetIDs, p.ID)
			}
		}
	}
	if len(targetIDs) == 0 {
		writeErr(w, 409, fmt.Sprintf("任务 #%d 中没有可同步的有效登录身份", req.SourceTaskID))
		return
	}

	synced := make([]authstate.Profile, 0, len(targetIDs))
	var errs []string
	for _, pid := range targetIDs {
		cloned, creds, err := store.CloneProfile(ctx, req.SourceTaskID, pid, dstTaskID, req.TargetOrigin, syncLoot)
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}
		if syncLoot && len(creds.Cookies) > 0 {
			s.syncKeeperLoot(ctx, dstTaskID, cloned, creds.Cookies)
		}
		if cloned.State == "verified" {
			_ = s.completeIdentityWaits(ctx, cloned)
		}
		synced = append(synced, cloned)
	}
	if len(synced) == 0 {
		writeErr(w, 409, strings.Join(errs, "；"))
		return
	}
	if tk := s.m.ResolveTask(fmt.Sprintf("%d", dstTaskID)); tk != nil {
		tk.Notify()
	}
	writeJSON(w, 200, map[string]any{
		"synced": synced,
		"count":  len(synced),
		"errors": errs,
	})
}

// fanOutMirroredIdentities propagates fresh cookies rotated by a source
// profile's persistent Chrome to every mirrored profile in sibling tasks,
// keeping all same-type tasks continuously authenticated from one Chrome profile.
func (s *Server) fanOutMirroredIdentities(ctx context.Context, srcTaskID int64, srcProfileID string, rawCookies []cdpCookie, srcProfile authstate.Profile) {
	if s == nil || s.m == nil || s.m.pg == nil || len(rawCookies) == 0 {
		return
	}
	rows, err := s.m.pg.AllAuthProfiles(ctx)
	if err != nil {
		return
	}
	store := s.identityStore(ctx)
	for _, row := range rows {
		if row.TaskID == srcTaskID && row.ID == srcProfileID {
			continue
		}
		var p authstate.Profile
		if json.Unmarshal(row.Metadata, &p) != nil {
			continue
		}
		if p.Keepalive.MirrorFromTaskID != srcTaskID || p.Keepalive.MirrorFromProfileID != srcProfileID {
			continue
		}
		filtered, _ := filterKeeperCookies(rawCookies, p.Origin)
		if len(filtered) == 0 {
			continue
		}
		updated, creds, aerr := store.ApplyMirrorRefresh(ctx, row.TaskID, row.ID, filtered, srcProfile.State, srcProfile.Subject, srcProfile.ValidUntil)
		if aerr != nil {
			log.Printf("[identity-keeper] fan-out mirror task #%d profile %s failed: %v", row.TaskID, row.ID, aerr)
			continue
		}
		if updated.Keepalive.SyncToLoot && len(creds.Cookies) > 0 {
			s.syncKeeperLoot(ctx, row.TaskID, updated, creds.Cookies)
		}
		if updated.State == "verified" {
			_ = s.completeIdentityWaits(ctx, updated)
		}
		log.Printf("[identity-keeper] fan-out mirrored task #%d profile %s (%s) <- source #%d (%d cookies, state=%s)",
			row.TaskID, row.ID, updated.Label, srcTaskID, updated.CookieCount, updated.State)
	}
}
