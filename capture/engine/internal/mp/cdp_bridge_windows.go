//go:build windows

package mp

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/websocket"
)

// NormalizeTargetURL turns user input into a valid http(s) URL. Full URLs and
// bare host/paths are kept; plain Official Account names or keywords (such as
// "小米安全中心") are routed to Sogou WeChat article search so Chromium never
// receives an invalid --app= target and falls back to a blank new-tab page.
func NormalizeTargetURL(raw string) (resolved string, searchQuery string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return HomeURL, ""
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "about:") {
		return s, ""
	}
	// Bare domain/path like "mp.weixin.qq.com/s/abc" (ASCII, contains a dot, no spaces).
	if !strings.ContainsAny(s, " \t\r\n") && strings.Contains(s, ".") && isASCIIHostPrefix(s) {
		return "https://" + s, ""
	}
	// weixin.sogou.com returns HTTP 200 Content-Length: 0 to mobile/standalone
	// browsers; m.sogou.com site:mp.weixin.qq.com renders real clickable articles.
	return "https://m.sogou.com/web/searchList.jsp?keyword=" + url.QueryEscape("site:mp.weixin.qq.com "+s), s
}

func isASCIIHostPrefix(s string) bool {
	host := s
	if idx := strings.IndexAny(host, "/?#"); idx >= 0 {
		host = host[:idx]
	}
	if host == "" || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == ':') {
			return false
		}
	}
	return true
}

func pickLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || addr.Port <= 0 {
		return 0, fmt.Errorf("failed to allocate loopback port")
	}
	return addr.Port, nil
}

// wxBridgeInitScript is injected via CDP Page.addScriptToEvaluateOnNewDocument
// before page scripts execute. It provides a consistent mobile WeChat WebView
// environment (WeixinJSBridge + WeixinJSBridgeReady + iOS WKWebView markers),
// suppresses the external-browser "即将前往微信打开此内容" prompt, and surfaces
// any mini-program launch attempts so they can be opened in Capx's WMPF host.
const wxBridgeInitScript = `(() => {
  'use strict';
  if (window.__capxWxBridgeInstalled) return;
  window.__capxWxBridgeInstalled = true;

  try { Object.defineProperty(navigator, 'platform', { get: () => 'iPhone', configurable: true }); } catch (_) {}
  try { Object.defineProperty(navigator, 'maxTouchPoints', { get: () => 5, configurable: true }); } catch (_) {}
  try { Object.defineProperty(window, '__wxjs_is_wkwebview', { value: true, configurable: true }); } catch (_) {}
  try { Object.defineProperty(window, '__wxjs_environment', { value: 'browser', configurable: true }); } catch (_) {}

  function showToast(text) {
    try {
      const id = '__capx_wxbridge_toast';
      let el = document.getElementById(id);
      if (!el) {
        el = document.createElement('div');
        el.id = id;
        el.style.cssText = 'position:fixed;left:8px;right:8px;bottom:8px;z-index:2147483647;background:#0f172a;color:#e2e8f0;padding:8px 10px;border-radius:8px;font:12px/1.4 monospace;box-shadow:0 4px 16px rgba(0,0,0,.35);display:flex;align-items:center;justify-content:space-between;gap:8px';
        (document.body || document.documentElement).appendChild(el);
      }
      el.textContent = text;
      clearTimeout(el.__t);
      el.__t = setTimeout(() => { try { el.remove(); } catch (_) {} }, 10000);
    } catch (_) {}
  }

  const listeners = Object.create(null);
  function respond(cb, payload) {
    if (typeof cb === 'function') setTimeout(() => { try { cb(payload); } catch (_) {} }, 0);
  }
  const bridge = {
    invoke(api, args, cb) {
      if (typeof args === 'function') { cb = args; args = {}; }
      args = args || {};
      switch (api) {
        case 'getNetworkType':
          respond(cb, { err_msg: 'network_type:wifi' });
          return;
        case 'getInstallState':
          respond(cb, { err_msg: 'get_install_state:yes_8.0.50' });
          return;
        case 'checkJsApi': {
          const out = {};
          const list = Array.isArray(args.jsApiList) ? args.jsApiList : [];
          list.forEach(k => { out[k] = true; });
          respond(cb, { err_msg: 'checkJsApi:ok', checkResult: JSON.stringify(out) });
          return;
        }
        case 'openUrlByExtBrowser':
        case 'openWithSafari':
          if (args.url && /^https?:\/\//i.test(args.url)) location.href = args.url;
          respond(cb, { err_msg: api + ':ok' });
          return;
        case 'launchMiniProgram': {
          const appId = args.appId || args.appid || args.userName || '';
          const path = args.path || '';
          console.info('[capx-wxbridge] launchMiniProgram', appId, path, args);
          showToast('[Capx] 页面尝试拉起小程序: ' + appId + (path ? (' · ' + path) : '') + '（可复制到自研小程序宿主打开）');
          respond(cb, { err_msg: 'launchMiniProgram:ok' });
          return;
        }
        case 'profile':
        case 'addContact':
          console.info('[capx-wxbridge]', api, args);
          respond(cb, { err_msg: api + ':ok' });
          return;
        default:
          respond(cb, { err_msg: api + ':ok' });
      }
    },
    call(api, args, cb) { return bridge.invoke(api, args, cb); },
    on(event, cb) {
      if (!listeners[event]) listeners[event] = [];
      if (typeof cb === 'function') listeners[event].push(cb);
    },
    log(msg) { try { console.debug('[WeixinJSBridge]', msg); } catch (_) {} },
  };
  if (!window.WeixinJSBridge) {
    try { Object.defineProperty(window, 'WeixinJSBridge', { value: bridge, configurable: true, writable: true }); }
    catch (_) { window.WeixinJSBridge = bridge; }
  }
  function fireReady() {
    try { document.dispatchEvent(new Event('WeixinJSBridgeReady')); } catch (_) {}
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', fireReady, { once: true });
  else setTimeout(fireReady, 0);

  // Prevent dead weixin:// protocol prompts in external Chromium.
  const origOpen = window.open;
  window.open = function(u) {
    if (typeof u === 'string' && /^weixin:\/\//i.test(u)) {
      console.info('[capx-wxbridge] blocked weixin scheme:', u);
      showToast('[Capx] 已拦截外部微信唤起: ' + u.slice(0, 80));
      return null;
    }
    return origOpen.apply(this, arguments);
  };

  // Auto-dismiss mp.weixin.qq.com external-browser "即将前往微信打开此内容" modals.
  function dismissOpenInWeChatModal() {
    try {
      const dialogs = document.querySelectorAll('.weui-dialog, [role="dialog"], .wx_open_dialog, .js_dialog');
      dialogs.forEach(dlg => {
        const txt = (dlg.textContent || '').replace(/\s+/g, '');
        if (!txt.includes('即将前往微信打开') && !txt.includes('前往微信打开此内容') && !txt.includes('请在微信客户端打开')) return;
        const btns = dlg.querySelectorAll('a, button, .weui-dialog__btn');
        for (const b of btns) {
          if ((b.textContent || '').trim() === '取消') {
            b.click();
            return;
          }
        }
        const wrap = dlg.closest('.js_dialog, .weui-dialog__wrp') || dlg;
        wrap.style.display = 'none';
        const mask = wrap.parentElement && wrap.parentElement.querySelector('.weui-mask');
        if (mask) mask.style.display = 'none';
      });
    } catch (_) {}
  }
  const startObserver = () => {
    dismissOpenInWeChatModal();
    try {
      const obs = new MutationObserver(dismissOpenInWeChatModal);
      obs.observe(document.documentElement || document.body, { childList: true, subtree: true });
    } catch (_) {}
  };
  if (document.documentElement) startObserver();
  else document.addEventListener('DOMContentLoaded', startObserver, { once: true });
})();`

type cdpTarget struct {
	ID                   string `json:"id"`
	Type                 string `json:"type"`
	Title                string `json:"title"`
	URL                  string `json:"url"`
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
}

func (s *Session) attachCDPLoop(port int, ua string) {
	if port <= 0 {
		return
	}
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	attached := map[string]bool{}
	endpoint := fmt.Sprintf("http://127.0.0.1:%d/json/list", port)
	started := time.Now()

	for {
		interval := 120 * time.Millisecond
		if time.Since(started) > 10*time.Second {
			interval = 1200 * time.Millisecond
		} else if time.Since(started) > 3*time.Second {
			interval = 400 * time.Millisecond
		}
		select {
		case <-s.waitDone:
			return
		case <-time.After(interval):
		}

		resp, err := client.Get(endpoint)
		if err != nil {
			continue
		}
		var targets []cdpTarget
		_ = json.NewDecoder(resp.Body).Decode(&targets)
		_ = resp.Body.Close()

		for _, t := range targets {
			if t.Type != "page" || t.WebSocketDebuggerURL == "" {
				continue
			}
			if t.URL != "" && !strings.HasPrefix(t.URL, "devtools://") && !strings.HasPrefix(t.URL, "edge://") && !strings.HasPrefix(t.URL, "chrome://") {
				s.mu.Lock()
				s.currentURL = t.URL
				s.mu.Unlock()
			}
			if attached[t.ID] {
				continue
			}
			if err := instrumentPageTarget(t.WebSocketDebuggerURL, ua); err == nil {
				attached[t.ID] = true
				s.mu.Lock()
				s.bridgeInjected = len(attached)
				s.mu.Unlock()
			}
		}
	}
}

func instrumentPageTarget(wsURL, ua string) error {
	cfg, err := websocket.NewConfig(wsURL, "http://127.0.0.1/")
	if err != nil {
		return err
	}
	ws, err := websocket.DialConfig(cfg)
	if err != nil {
		return err
	}
	defer ws.Close()
	_ = ws.SetDeadline(time.Now().Add(4 * time.Second))

	cmds := []struct {
		method string
		params any
	}{
		{"Page.enable", nil},
		{"Security.setIgnoreCertificateErrors", map[string]any{"ignore": true}},
		{"Emulation.setUserAgentOverride", map[string]any{
			"userAgent":      ua,
			"acceptLanguage": "zh-CN,zh;q=0.9",
			"platform":       "iPhone",
		}},
		{"Emulation.setTouchEmulationEnabled", map[string]any{
			"enabled":        true,
			"maxTouchPoints": 5,
		}},
		{"Page.addScriptToEvaluateOnNewDocument", map[string]any{
			"source": wxBridgeInitScript,
		}},
		{"Runtime.evaluate", map[string]any{
			"expression": wxBridgeInitScript,
		}},
	}
	for i, c := range cmds {
		msg := map[string]any{"id": i + 1, "method": c.method}
		if c.params != nil {
			msg["params"] = c.params
		}
		if err := websocket.JSON.Send(ws, msg); err != nil {
			return err
		}
	}
	// Drain acknowledgements briefly so Chromium processes commands before close.
	for i := 0; i < len(cmds); i++ {
		var reply map[string]any
		if err := websocket.JSON.Receive(ws, &reply); err != nil {
			break
		}
	}
	return nil
}
