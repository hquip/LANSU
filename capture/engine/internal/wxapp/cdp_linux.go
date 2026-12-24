package wxapp

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/websocket"
)

func ownsCDP(pid uint32, port int) bool {
	if pid == 0 || port == 0 {
		return false
	}
	listeners, err := os.Open("/proc/net/tcp")
	if err != nil {
		return false
	}
	defer listeners.Close()
	local := fmt.Sprintf("0100007F:%04X", port)
	var socket string
	for sc := bufio.NewScanner(listeners); sc.Scan(); {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 || fields[1] != local || fields[3] != "0A" {
			continue
		}
		if socket != "" {
			return false
		}
		socket = "socket:[" + fields[9] + "]"
	}
	if socket == "" {
		return false
	}
	procs, err := os.ReadDir("/proc")
	if err != nil {
		return false
	}
	group := strconv.FormatUint(uint64(pid), 10)
	for _, proc := range procs {
		if _, err := strconv.Atoi(proc.Name()); err != nil {
			continue
		}
		dir := filepath.Join("/proc", proc.Name())
		stat, err := os.ReadFile(filepath.Join(dir, "stat"))
		if err != nil {
			continue
		}
		fields := strings.Fields(string(stat)[strings.LastIndexByte(string(stat), ')')+1:])
		if len(fields) < 3 || fields[2] != group {
			continue
		}
		fds, _ := os.ReadDir(filepath.Join(dir, "fd"))
		for _, fd := range fds {
			if link, _ := os.Readlink(filepath.Join(dir, "fd", fd.Name())); link == socket {
				return true
			}
		}
	}
	return false
}

func linuxScreenshot(pid uint32, port int) ([]byte, error) {
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if !ownsCDP(pid, port) {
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
		Type                 string `json:"type"`
		URL                  string `json:"url"`
		WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&targets); err != nil {
		return nil, err
	}
	var allPages []*url.URL
	var nonBlankPages []*url.URL
	for _, target := range targets {
		if target.Type != "page" || target.WebSocketDebuggerURL == "" {
			continue
		}
		u, err := url.Parse(target.WebSocketDebuggerURL)
		if err != nil || u.Scheme != "ws" || u.Host != address || u.User != nil ||
			!strings.HasPrefix(u.Path, "/devtools/page/") || u.RawQuery != "" || u.Fragment != "" {
			return nil, errors.New("无法唯一验证该实例的 CDP 页面")
		}
		allPages = append(allPages, u)
		pageURL := strings.TrimSpace(target.URL)
		if pageURL != "" && pageURL != "about:blank" {
			nonBlankPages = append(nonBlankPages, u)
		}
	}
	var endpoint *url.URL
	switch {
	case len(allPages) == 1:
		endpoint = allPages[0]
	case len(nonBlankPages) == 1:
		// Disambiguate a live applet page from about:blank preload pages.
		endpoint = nonBlankPages[0]
	case len(allPages) > 1:
		return nil, errors.New("无法唯一验证该实例的 CDP 页面")
	}
	if endpoint == nil || !ownsCDP(pid, port) {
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
