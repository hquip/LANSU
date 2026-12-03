//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"lansu/captureengine/internal/wxauth"
)

func defaultAuthFile() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", errors.New("cannot determine user home directory; specify --auth-file explicitly")
	}
	return filepath.Join(home, ".capx", "wxauth.json"), nil
}

func generateQRToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate QR server token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func authorizeQRRequest(r *http.Request, expectedToken string) bool {
	got := r.Header.Get("X-Capx-QR-Token")
	if got == "" {
		got = r.URL.Query().Get("token")
	}
	return len(got) == len(expectedToken) && subtle.ConstantTimeCompare([]byte(got), []byte(expectedToken)) == 1
}

type qrServerState struct {
	mu           sync.Mutex
	mgr          *wxauth.Manager
	sessionID    string
	imageDataURI string
	status       string
	message      string
	loggedIn     bool
	nickname     string
	updatedAt    time.Time
}

func (s *qrServerState) ensureQR(ctx context.Context) error {
	res, err := s.mgr.StartQR(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.sessionID = res.SessionID
	s.imageDataURI = res.ImageDataURI
	s.status = "waiting"
	s.message = "请使用微信扫描二维码登录"
	s.updatedAt = time.Now()
	s.mu.Unlock()
	return nil
}

func (s *qrServerState) pollLoop(ctx context.Context, done chan<- struct{}) {
	defer close(done)
	tick := time.NewTicker(1500 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.mu.Lock()
			sid := s.sessionID
			age := time.Since(s.updatedAt)
			s.mu.Unlock()

			if sid == "" || age > 3*time.Minute {
				if err := s.ensureQR(ctx); err != nil {
					s.mu.Lock()
					s.status = "error"
					s.message = "刷新二维码失败: " + err.Error()
					s.mu.Unlock()
				}
				continue
			}

			pollCtx, cancel := context.WithTimeout(ctx, 40*time.Second)
			pr, err := s.mgr.PollQR(pollCtx, sid)
			cancel()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if errors.Is(err, context.DeadlineExceeded) {
					continue
				}
				s.mu.Lock()
				s.status = "waiting"
				s.message = "等待扫码..."
				s.mu.Unlock()
				continue
			}
			switch pr.Status {
			case "confirmed":
				s.mu.Lock()
				s.status = "confirmed"
				s.loggedIn = true
				s.nickname = pr.Nickname
				s.message = "登录成功，正在拉起小程序..."
				s.mu.Unlock()
				return
			case "scanned":
				s.mu.Lock()
				s.status = "scanned"
				s.message = "已扫码，请在手机微信上点击确认登录"
				s.mu.Unlock()
			case "expired", "cancelled", "canceled", "error":
				_ = s.ensureQR(ctx)
			default:
				s.mu.Lock()
				s.status = pr.Status
				if pr.Message != "" {
					s.message = pr.Message
				}
				s.mu.Unlock()
			}
		}
	}
}

const qrPageHTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>capx Linux 微信扫码登录</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
  .card { background: #1e293b; border-radius: 16px; padding: 28px 32px; text-align: center; box-shadow: 0 20px 40px rgba(0,0,0,.4); max-width: 360px; width: 90%; }
  h1 { font-size: 18px; margin: 0 0 8px; }
  .sub { font-size: 13px; color: #94a3b8; margin: 0 0 18px; }
  .qr-wrap { background: #fff; padding: 14px; border-radius: 12px; display: inline-block; min-width: 240px; min-height: 240px; }
  .qr-wrap img { width: 240px; height: 240px; display: block; }
  .status { margin-top: 16px; font-size: 14px; padding: 10px 12px; border-radius: 8px; background: #0f172a; color: #e2e8f0; }
  .ok { color: #4ade80; }
  .scanned { color: #facc15; }
  .meta { margin-top: 10px; font-size: 12px; color: #64748b; }
</style>
</head>
<body>
<div class="card">
  <h1>capx Linux 小程序登录</h1>
  <p class="sub">自动刷新二维码 · 扫码后自动持久化并启动小程序</p>
  <div class="qr-wrap"><img id="qr" alt="WeChat QR" /></div>
  <div id="status" class="status">正在获取二维码...</div>
  <div id="meta" class="meta"></div>
</div>
<script>
let lastSession = "";
const qrToken = new URLSearchParams(window.location.search).get("token") || "";
async function tick() {
  try {
    const r = await fetch("/api/state", {
      cache: "no-store",
      headers: { "X-Capx-QR-Token": qrToken },
    });
    if (!r.ok) {
      document.getElementById("status").textContent = "鉴权失败 (" + r.status + ")";
      return;
    }
    const d = await r.json();
    if (d.image_data_uri && d.session_id !== lastSession) {
      document.getElementById("qr").src = d.image_data_uri;
      lastSession = d.session_id;
    }
    const st = document.getElementById("status");
    st.textContent = d.message || d.status || "等待扫码";
    st.className = "status " + (d.logged_in ? "ok" : (d.status === "scanned" ? "scanned" : ""));
    document.getElementById("meta").textContent = d.logged_in
      ? ("已登录: " + (d.nickname || "OK"))
      : ("状态: " + (d.status || "waiting") + " · 自动刷新中");
  } catch (e) {
    document.getElementById("status").textContent = "连接中: " + e;
  }
}
tick();
setInterval(tick, 1500);
</script>
</body>
</html>`

func newQRHandler(state *qrServerState, token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeQRRequest(r, token) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte(qrPageHTML))
	})
	mux.HandleFunc("/api/state", func(w http.ResponseWriter, r *http.Request) {
		if !authorizeQRRequest(r, token) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		state.mu.Lock()
		payload := map[string]any{
			"session_id":     state.sessionID,
			"image_data_uri": state.imageDataURI,
			"status":         state.status,
			"message":        state.message,
			"logged_in":      state.loggedIn,
			"nickname":       state.nickname,
			"updated_at":     state.updatedAt.Format(time.RFC3339),
		}
		state.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(payload)
	})
	return mux
}

func runQRLoginServer(ctx context.Context, mgr *wxauth.Manager, authFile, qrListen string) error {
	if qrListen == "" {
		qrListen = "127.0.0.1:18920"
	}
	host, port, err := net.SplitHostPort(qrListen)
	if err != nil {
		return fmt.Errorf("invalid QR listen address: %w", err)
	}
	if host == "localhost" {
		qrListen = net.JoinHostPort("127.0.0.1", port)
	} else if !net.ParseIP(host).IsLoopback() {
		return errors.New("QR login requires a loopback listen address")
	}
	token, err := generateQRToken()
	if err != nil {
		return err
	}
	state := &qrServerState{mgr: mgr, status: "starting", message: "正在初始化二维码..."}
	if err := state.ensureQR(ctx); err != nil {
		return fmt.Errorf("start QR session: %w", err)
	}

	ln, err := net.Listen("tcp", qrListen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", qrListen, err)
	}
	srv := &http.Server{Handler: newQRHandler(state, token)}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	fmt.Fprintf(os.Stderr, "[wxauth] QR login page listening on http://%s/?token=%s (auth file: %s)\n", ln.Addr().String(), token, authFile)
	done := make(chan struct{})
	go state.pollLoop(ctx, done)
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	if !mgr.Status().LoggedIn {
		return fmt.Errorf("QR login did not complete")
	}
	fmt.Fprintf(os.Stderr, "[wxauth] QR login succeeded (nickname=%q, saved=%s)\n", mgr.Status().Nickname, authFile)
	return nil
}

func ensureLoginBufferWithReauth(
	saved bool,
	ensure func() (string, error),
	authorize func() error,
) (string, error) {
	if saved {
		lb, err := ensure()
		if err == nil {
			return lb, nil
		}
		if !wxauth.RequiresReauthorization(err) {
			return "", fmt.Errorf("EnsureLoginBuffer: %w", err)
		}
		fmt.Fprintf(os.Stderr, "[wxauth] saved login expired/revoked (%v); starting QR re-login...\n", err)
	}
	if err := authorize(); err != nil {
		return "", err
	}
	lb, err := ensure()
	if err != nil {
		return "", fmt.Errorf("EnsureLoginBuffer: %w", err)
	}
	return lb, nil
}

// ensureWxAuthLogin returns a fresh login_buffer and minted field-27 LaunchConfig
// for (appID, entryPath), running an auto-refreshing QR login server when needed.
func ensureWxAuthLogin(ctx context.Context, authFile, qrListen, appID, entryPath string) (loginBuf string, cfgBytes []byte, err error) {
	if authFile == "" {
		authFile, err = defaultAuthFile()
		if err != nil {
			return "", nil, err
		}
	}
	mgr := wxauth.NewManager(authFile)
	st := mgr.Status()
	if st.LoggedIn {
		fmt.Fprintf(os.Stderr, "[wxauth] reusing persisted login (nickname=%q, file=%s)\n", st.Nickname, authFile)
	}

	lb, err := ensureLoginBufferWithReauth(
		st.LoggedIn,
		func() (string, error) {
			buf, _, err := mgr.EnsureLoginBuffer(ctx, false)
			return buf, err
		},
		func() error {
			return runQRLoginServer(ctx, mgr, authFile, qrListen)
		},
	)
	if err != nil {
		return "", nil, err
	}

	env, err := mgr.MintLaunchConfig(ctx, appID, entryPath)
	if err != nil && wxauth.RequiresReauthorization(err) {
		fmt.Fprintf(os.Stderr, "[wxauth] launch config mint requires re-login (%v); starting QR login...\n", err)
		if rerr := runQRLoginServer(ctx, mgr, authFile, qrListen); rerr != nil {
			return "", nil, rerr
		}
		lb, _, err = mgr.EnsureLoginBuffer(ctx, false)
		if err != nil {
			return "", nil, fmt.Errorf("EnsureLoginBuffer: %w", err)
		}
		env, err = mgr.MintLaunchConfig(ctx, appID, entryPath)
	}
	if err != nil {
		return "", nil, fmt.Errorf("MintLaunchConfig(%s): %w", appID, err)
	}
	fmt.Fprintf(os.Stderr, "[wxauth] minted LaunchConfig for %s (cfg=%d bytes, f27=%d bytes)\n", appID, env.CfgBytes, env.F27Bytes)
	return lb, env.Config, nil
}
