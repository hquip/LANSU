//go:build darwin

package wxapp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/websocket"
)

func captureCDP(port int, owned func() bool) ([]byte, error) {
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if !owned() {
		return nil, errors.New("未找到此实例拥有的本地 CDP 连接")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	transport := &http.Transport{DisableKeepAlives: true}
	client := http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	req, err := http.NewRequestWithContext(ctx, "GET", "http://"+address+"/json/list", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("CDP 返回 HTTP %d", resp.StatusCode)
	}
	var targets []struct {
		Type, WebSocketDebuggerURL string
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&targets); err != nil {
		return nil, err
	}
	var endpoint *url.URL
	for _, target := range targets {
		if target.Type != "page" || target.WebSocketDebuggerURL == "" {
			continue
		}
		u, err := url.Parse(target.WebSocketDebuggerURL)
		if endpoint != nil || err != nil || u.Scheme != "ws" || u.Host != address || u.User != nil ||
			!strings.HasPrefix(u.Path, "/devtools/page/") || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("无法唯一验证该实例的 CDP 页面")
		}
		endpoint = u
	}
	if endpoint == nil || !owned() {
		return nil, errors.New("此实例尚无 CDP 页面")
	}
	config, err := websocket.NewConfig(endpoint.String(), "http://"+address)
	if err != nil {
		return nil, err
	}
	conn, err := config.DialContext(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	conn.MaxPayloadBytes = 16 << 20
	if err := websocket.JSON.Send(conn, map[string]any{
		"id": 1, "method": "Page.captureScreenshot", "params": map[string]any{"format": "png"},
	}); err != nil {
		return nil, err
	}
	for {
		var result struct {
			ID     int
			Result struct{ Data string }
			Error  json.RawMessage
		}
		if err := websocket.JSON.Receive(conn, &result); err != nil {
			return nil, err
		}
		if result.ID != 1 {
			continue
		}
		if len(result.Error) != 0 || result.Result.Data == "" {
			return nil, errors.New("CDP 截图失败")
		}
		return base64.StdEncoding.DecodeString(result.Result.Data)
	}
}
