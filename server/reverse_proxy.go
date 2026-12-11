package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	actool "xbai/tool"
)

const (
	maxReverseProxiesPerTask = 6
	reverseProxyBodyLimit    = 8 << 20 // 8 MiB
	reverseAdapterTimeout    = 15 * time.Second
)

// ReverseProxyInfo describes one live host-managed crypto/signing adapter proxy.
type ReverseProxyInfo struct {
	ID           string `json:"id"`
	TaskID       int64  `json:"task_id"`
	ListenURL    string `json:"listen_url"`
	TargetOrigin string `json:"target_origin"`
	ScriptPath   string `json:"script_path"`
	Runtime      string `json:"runtime"`
	Usage        string `json:"usage,omitempty"`
	ProxyRouted  bool   `json:"proxy_routed"`
	RequestCount int64  `json:"request_count"`
	LastError    string `json:"last_error,omitempty"`
	CreatedAt    string `json:"created_at"`
}

type reverseAdapterRequest struct {
	Phase   string            `json:"phase"`
	Method  string            `json:"method,omitempty"`
	URL     string            `json:"url,omitempty"`
	Status  int               `json:"status,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	BodyB64 string            `json:"body_b64,omitempty"`
}

type reverseAdapterResponse struct {
	Method  string            `json:"method,omitempty"`
	URL     string            `json:"url,omitempty"`
	Status  int               `json:"status,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	BodyB64 *string           `json:"body_b64,omitempty"`
	Body    *string           `json:"body,omitempty"`
	Error   string            `json:"error,omitempty"`
}

type reverseProxyInstance struct {
	id           string
	taskID       int64
	listenURL    string
	targetOrigin *url.URL
	scriptPath   string
	runtimeBin   string
	runtimeKind  string
	usage        string
	proxyRouted  bool
	createdAt    time.Time
	srv          *http.Server
	client       *http.Client

	reqCount atomic.Int64
	errMu    sync.Mutex
	lastErr  string
}

func (p *reverseProxyInstance) info() ReverseProxyInfo {
	p.errMu.Lock()
	le := p.lastErr
	p.errMu.Unlock()
	return ReverseProxyInfo{
		ID:           p.id,
		TaskID:       p.taskID,
		ListenURL:    p.listenURL,
		TargetOrigin: p.targetOrigin.String(),
		ScriptPath:   p.scriptPath,
		Runtime:      p.runtimeKind,
		Usage:        p.usage,
		ProxyRouted:  p.proxyRouted,
		RequestCount: p.reqCount.Load(),
		LastError:    le,
		CreatedAt:    p.createdAt.UTC().Format(time.RFC3339),
	}
}

func (p *reverseProxyInstance) setError(err error) {
	p.errMu.Lock()
	if err != nil {
		p.lastErr = err.Error()
	} else {
		p.lastErr = ""
	}
	p.errMu.Unlock()
}

// ReverseProxyManager owns host-managed loopback HTTP proxies that transparently
// encrypt/sign outgoing plaintext requests and decrypt responses via per-task
// adapter scripts (.py / .mjs / .js), while routing wire traffic through the
// task's recording MITM proxy.
type ReverseProxyManager struct {
	mu      sync.Mutex
	proxies map[string]*reverseProxyInstance
}

func newReverseProxyManager() *ReverseProxyManager {
	return &ReverseProxyManager{proxies: make(map[string]*reverseProxyInstance)}
}

// Start launches a new loopback reverse proxy bound to taskID and returns its
// connection metadata. If an active proxy with the same task, script, and target
// origin already exists, it is reused instead of spawning a duplicate.
func (m *ReverseProxyManager) Start(taskID int64, taskDir, scriptPath, targetURL, usage, mitmProxy, mitmCA string) (*ReverseProxyInfo, error) {
	if m == nil {
		return nil, errors.New("反向加解密代理管理器未初始化")
	}
	if taskID <= 0 {
		return nil, errors.New("需要有效任务上下文")
	}
	origin, err := parseReverseTargetOrigin(targetURL)
	if err != nil {
		return nil, err
	}
	absScript, err := resolveTaskAdapterScript(taskDir, scriptPath)
	if err != nil {
		return nil, err
	}
	rtBin, rtKind, err := resolveAdapterRuntime(absScript)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	taskCount := 0
	for _, existing := range m.proxies {
		if existing.taskID != taskID {
			continue
		}
		if existing.scriptPath == absScript && existing.targetOrigin.String() == origin.String() {
			info := existing.info()
			m.mu.Unlock()
			return &info, nil
		}
		taskCount++
	}
	if taskCount >= maxReverseProxiesPerTask {
		m.mu.Unlock()
		return nil, fmt.Errorf("当前任务运行中的加解密代理已达上限(%d)，请先复用或 stop_reverse_proxy 释放旧代理", maxReverseProxiesPerTask)
	}
	m.mu.Unlock()

	client, routed, err := buildReverseOutboundClient(mitmProxy, mitmCA)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("监听本地代理端口失败: %w", err)
	}
	id := newReverseProxyID()
	inst := &reverseProxyInstance{
		id:           id,
		taskID:       taskID,
		listenURL:    "http://" + ln.Addr().String(),
		targetOrigin: origin,
		scriptPath:   absScript,
		runtimeBin:   rtBin,
		runtimeKind:  rtKind,
		usage:        strings.TrimSpace(usage),
		proxyRouted:  routed,
		createdAt:    time.Now(),
		client:       client,
	}
	inst.srv = &http.Server{
		Handler:           inst,
		ReadHeaderTimeout: 10 * time.Second,
	}

	m.mu.Lock()
	// Re-check cap under lock to avoid race on concurrent Start.
	curCount := 0
	for _, existing := range m.proxies {
		if existing.taskID == taskID {
			curCount++
		}
	}
	if curCount >= maxReverseProxiesPerTask {
		m.mu.Unlock()
		_ = ln.Close()
		return nil, fmt.Errorf("当前任务运行中的加解密代理已达上限(%d)", maxReverseProxiesPerTask)
	}
	m.proxies[id] = inst
	m.mu.Unlock()

	go func() {
		_ = inst.srv.Serve(ln)
	}()

	info := inst.info()
	return &info, nil
}

// List returns active reverse proxies owned by taskID.
func (m *ReverseProxyManager) List(taskID int64) []ReverseProxyInfo {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	out := make([]ReverseProxyInfo, 0)
	for _, p := range m.proxies {
		if taskID <= 0 || p.taskID == taskID {
			out = append(out, p.info())
		}
	}
	m.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

// Stop shuts down a single reverse proxy belonging to taskID.
func (m *ReverseProxyManager) Stop(taskID int64, id string) bool {
	if m == nil || strings.TrimSpace(id) == "" {
		return false
	}
	m.mu.Lock()
	inst := m.proxies[strings.TrimSpace(id)]
	if inst == nil || (taskID > 0 && inst.taskID != taskID) {
		m.mu.Unlock()
		return false
	}
	delete(m.proxies, inst.id)
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = inst.srv.Shutdown(ctx)
	return true
}

// StopTask shuts down all reverse proxies belonging to a task (called on stop/pause/delete).
func (m *ReverseProxyManager) StopTask(taskID int64) int {
	if m == nil || taskID <= 0 {
		return 0
	}
	m.mu.Lock()
	var victims []*reverseProxyInstance
	for id, inst := range m.proxies {
		if inst.taskID == taskID {
			victims = append(victims, inst)
			delete(m.proxies, id)
		}
	}
	m.mu.Unlock()
	for _, inst := range victims {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = inst.srv.Shutdown(ctx)
		cancel()
	}
	return len(victims)
}

// Close shuts down every live reverse proxy across all tasks.
func (m *ReverseProxyManager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	victims := make([]*reverseProxyInstance, 0, len(m.proxies))
	for id, inst := range m.proxies {
		victims = append(victims, inst)
		delete(m.proxies, id)
	}
	m.mu.Unlock()
	for _, inst := range victims {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = inst.srv.Shutdown(ctx)
		cancel()
	}
}

func (p *reverseProxyInstance) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		http.Error(w, "reverse crypto proxy requires plaintext HTTP input; send requests directly to "+p.listenURL+"/<path>", http.StatusMethodNotAllowed)
		return
	}
	p.reqCount.Add(1)

	targetURL, err := p.resolveRequestURL(r.URL)
	if err != nil {
		p.setError(err)
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	reqBody, err := io.ReadAll(io.LimitReader(r.Body, reverseProxyBodyLimit+1))
	if err != nil {
		p.setError(err)
		http.Error(w, "read request body failed", http.StatusBadRequest)
		return
	}
	if len(reqBody) > reverseProxyBodyLimit {
		http.Error(w, "request body exceeds 8 MiB limit", http.StatusRequestEntityTooLarge)
		return
	}

	inHeaders := flattenHeaders(r.Header)
	delete(inHeaders, "Host")
	delete(inHeaders, "Content-Length")
	delete(inHeaders, "Proxy-Connection")

	transformedReq, err := p.invokeAdapter(r.Context(), reverseAdapterRequest{
		Phase:   "request",
		Method:  r.Method,
		URL:     targetURL,
		Headers: inHeaders,
		BodyB64: base64.StdEncoding.EncodeToString(reqBody),
	})
	if err != nil {
		p.setError(err)
		http.Error(w, "adapter request transform failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	outMethod := r.Method
	if strings.TrimSpace(transformedReq.Method) != "" {
		outMethod = strings.ToUpper(strings.TrimSpace(transformedReq.Method))
	}
	outURL := targetURL
	if strings.TrimSpace(transformedReq.URL) != "" {
		u, parseErr := url.Parse(strings.TrimSpace(transformedReq.URL))
		if parseErr != nil || !sameOriginHost(u, p.targetOrigin) {
			err := errors.New("adapter attempted to redirect request outside registered target origin")
			p.setError(err)
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		outURL = u.String()
	}
	outBody, err := decodeAdapterBody(transformedReq, reqBody)
	if err != nil {
		p.setError(err)
		http.Error(w, "adapter returned invalid request body: "+err.Error(), http.StatusBadGateway)
		return
	}

	upReq, err := http.NewRequestWithContext(r.Context(), outMethod, outURL, bytes.NewReader(outBody))
	if err != nil {
		p.setError(err)
		http.Error(w, "build upstream request failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	outHeaders := inHeaders
	if transformedReq.Headers != nil {
		outHeaders = transformedReq.Headers
	}
	for k, v := range outHeaders {
		if strings.EqualFold(k, "Host") || strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Accept-Encoding") {
			continue
		}
		upReq.Header.Set(k, v)
	}
	// Let Go's http.Transport negotiate and transparently decompress gzip so the
	// adapter script always receives uncompressed response bytes.
	upReq.Header.Del("Accept-Encoding")

	upResp, err := p.client.Do(upReq)
	if err != nil {
		p.setError(err)
		http.Error(w, "upstream request failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()

	respReader := io.Reader(upResp.Body)
	if strings.EqualFold(strings.TrimSpace(upResp.Header.Get("Content-Encoding")), "gzip") {
		gzr, gzErr := gzip.NewReader(upResp.Body)
		if gzErr != nil {
			p.setError(gzErr)
			http.Error(w, "decompress upstream gzip response failed", http.StatusBadGateway)
			return
		}
		defer gzr.Close()
		respReader = gzr
	}
	respBody, err := io.ReadAll(io.LimitReader(respReader, reverseProxyBodyLimit+1))
	if err != nil {
		p.setError(err)
		http.Error(w, "read upstream response failed", http.StatusBadGateway)
		return
	}
	if len(respBody) > reverseProxyBodyLimit {
		http.Error(w, "upstream response exceeds 8 MiB limit", http.StatusBadGateway)
		return
	}

	origSetCookies := append([]string(nil), upResp.Header.Values("Set-Cookie")...)
	respHeaders := flattenHeaders(upResp.Header)
	origFlatSetCookie := respHeaders["Set-Cookie"]
	delete(respHeaders, "Content-Length")
	delete(respHeaders, "Transfer-Encoding")
	if strings.EqualFold(strings.TrimSpace(upResp.Header.Get("Content-Encoding")), "gzip") {
		delete(respHeaders, "Content-Encoding")
	}

	transformedResp, err := p.invokeAdapter(r.Context(), reverseAdapterRequest{
		Phase:   "response",
		Method:  outMethod,
		URL:     outURL,
		Status:  upResp.StatusCode,
		Headers: respHeaders,
		BodyB64: base64.StdEncoding.EncodeToString(respBody),
	})
	if err != nil {
		p.setError(err)
		http.Error(w, "adapter response transform failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	finalStatus := upResp.StatusCode
	if transformedResp.Status >= 100 && transformedResp.Status <= 599 {
		finalStatus = transformedResp.Status
	}
	finalBody, err := decodeAdapterBody(transformedResp, respBody)
	if err != nil {
		p.setError(err)
		http.Error(w, "adapter returned invalid response body: "+err.Error(), http.StatusBadGateway)
		return
	}
	finalHeaders := respHeaders
	if transformedResp.Headers != nil {
		finalHeaders = transformedResp.Headers
	}
	for k, v := range finalHeaders {
		if strings.EqualFold(k, "Content-Length") || strings.EqualFold(k, "Transfer-Encoding") {
			continue
		}
		if strings.EqualFold(k, "Set-Cookie") && len(origSetCookies) > 1 && v == origFlatSetCookie {
			for _, sc := range origSetCookies {
				w.Header().Add("Set-Cookie", sc)
			}
			continue
		}
		w.Header().Set(k, v)
	}
	w.Header().Set("X-Lansu-Reverse-Proxy", p.id)
	w.Header().Set("Content-Length", strconv.Itoa(len(finalBody)))
	p.setError(nil)
	w.WriteHeader(finalStatus)
	_, _ = w.Write(finalBody)
}

func (p *reverseProxyInstance) resolveRequestURL(reqURL *url.URL) (string, error) {
	if reqURL.IsAbs() {
		if !sameOriginHost(reqURL, p.targetOrigin) {
			return "", fmt.Errorf("request host %q does not match registered origin %q", reqURL.Host, p.targetOrigin.Host)
		}
		return reqURL.String(), nil
	}
	resolved := *p.targetOrigin
	resolved.Path = reqURL.Path
	resolved.RawPath = reqURL.RawPath
	resolved.RawQuery = reqURL.RawQuery
	return resolved.String(), nil
}

func (p *reverseProxyInstance) invokeAdapter(ctx context.Context, payload reverseAdapterRequest) (*reverseAdapterResponse, error) {
	callCtx, cancel := context.WithTimeout(ctx, reverseAdapterTimeout)
	defer cancel()

	rawIn, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(callCtx, p.runtimeBin, p.scriptPath)
	cmd.Dir = filepath.Dir(p.scriptPath)
	cmd.Stdin = bytes.NewReader(rawIn)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		if len(msg) > 400 {
			msg = msg[:400]
		}
		return nil, fmt.Errorf("%s", msg)
	}
	var out reverseAdapterResponse
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &out); err != nil {
		return nil, fmt.Errorf("invalid adapter JSON output: %w", err)
	}
	if strings.TrimSpace(out.Error) != "" {
		return nil, errors.New(strings.TrimSpace(out.Error))
	}
	return &out, nil
}

func parseReverseTargetOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("target_url 必须为合法的 http:// 或 https:// 地址")
	}
	if u.User != nil {
		return nil, errors.New("target_url 不得包含内嵌用户名/密码")
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host}, nil
}

func sameOriginHost(u, origin *url.URL) bool {
	if u == nil || origin == nil {
		return false
	}
	return strings.EqualFold(u.Scheme, origin.Scheme) && strings.EqualFold(u.Host, origin.Host)
}

func resolveTaskAdapterScript(taskDir, rawPath string) (string, error) {
	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" {
		return "", errors.New("script_path 不能为空")
	}
	absRoot, err := filepath.Abs(taskDir)
	if err != nil {
		return "", fmt.Errorf("解析任务目录失败: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = resolved
	}
	candidate := rawPath
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(absRoot, candidate)
	}
	absCandidate, err := filepath.Abs(candidate)
	if err != nil {
		return "", fmt.Errorf("解析脚本路径失败: %w", err)
	}
	info, err := os.Stat(absCandidate)
	if err != nil {
		return "", fmt.Errorf("适配器脚本不存在: %w", err)
	}
	if info.IsDir() {
		return "", errors.New("script_path 必须指向脚本文件而非目录")
	}
	realScript, err := filepath.EvalSymlinks(absCandidate)
	if err != nil {
		return "", fmt.Errorf("解析脚本符号链接失败: %w", err)
	}
	rel, err := filepath.Rel(absRoot, realScript)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", errors.New("script_path 必须位于当前任务工作目录内，禁止越目录引用")
	}
	return realScript, nil
}

func resolveAdapterRuntime(scriptPath string) (bin, kind string, err error) {
	ext := strings.ToLower(filepath.Ext(scriptPath))
	probe := func(name string) (string, bool) {
		p, err := exec.LookPath(name)
		if err != nil {
			return "", false
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := exec.CommandContext(ctx, p, "--version").Run(); err != nil {
			return "", false
		}
		return p, true
	}
	switch ext {
	case ".py":
		for _, candidate := range []string{"python3", "python"} {
			if p, ok := probe(candidate); ok {
				return p, "python", nil
			}
		}
		return "", "", errors.New("宿主机未找到可用的 python3/python 运行时")
	case ".mjs", ".js", ".cjs":
		if p, ok := probe("node"); ok {
			return p, "node", nil
		}
		return "", "", errors.New("宿主机未找到可用的 node 运行时")
	default:
		return "", "", errors.New("仅支持 .py / .mjs / .js / .cjs 适配器脚本")
	}
}

func buildReverseOutboundClient(mitmProxy, mitmCA string) (*http.Client, bool, error) {
	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	routed := false
	if strings.TrimSpace(mitmProxy) != "" {
		raw := strings.TrimSpace(mitmProxy)
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		pu, err := url.Parse(raw)
		if err != nil {
			return nil, false, fmt.Errorf("无效的记录代理地址: %w", err)
		}
		tr.Proxy = http.ProxyURL(pu)
		routed = true
	}
	if strings.TrimSpace(mitmCA) != "" {
		if pemBytes, err := os.ReadFile(strings.TrimSpace(mitmCA)); err == nil {
			pool, _ := x509.SystemCertPool()
			if pool == nil {
				pool = x509.NewCertPool()
			}
			pool.AppendCertsFromPEM(pemBytes)
			tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   45 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, routed, nil
}

func flattenHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vals := range h {
		if len(vals) > 0 {
			sep := ", "
			if strings.EqualFold(k, "Cookie") {
				sep = "; "
			}
			out[k] = strings.Join(vals, sep)
		}
	}
	return out
}

func decodeAdapterBody(resp *reverseAdapterResponse, fallback []byte) ([]byte, error) {
	if resp.BodyB64 != nil {
		return base64.StdEncoding.DecodeString(*resp.BodyB64)
	}
	if resp.Body != nil {
		return []byte(*resp.Body), nil
	}
	return fallback, nil
}

func newReverseProxyID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "rev-" + hex.EncodeToString(b[:])
}

// reverseProxyTools exposes host-managed transparent crypto/signing proxies so
// any worker in a task can send plaintext HTTP requests while the host encrypts,
// signs, captures via MITM, and decrypts responses.
func (s *Server) reverseProxyTools() []actool.Tool {
	return []actool.Tool{
		wrTool("start_reverse_proxy",
			"为当前任务启动宿主托管的 Web 加解密/签名透明代理。传入任务工作区内的 .py/.mjs/.js 适配器脚本与目标 URL，返回本地 http://127.0.0.1:<port> 入口；之后本任务所有 Worker 直接向该入口发明文 HTTP 请求，宿主自动调脚本加密加签、经 MITM 留痕发往目标并解密响应返回。任务暂停/停止时自动回收。",
			objSchema(map[string]any{
				"script_path": strParam("任务目录内的适配器脚本路径（如 i12/adapter.py 或 adapter.mjs）"),
				"target_url":  strParam("目标服务 URL（如 https://api.example.com/v1/order，自动按 origin 路由）"),
				"usage":       strParam("可选用途说明（如：登录与订单接口 AES-CBC + HMAC-SHA256 签名）"),
			}, "script_path", "target_url"),
			func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
				if s == nil || s.m == nil || s.reverseProxies == nil {
					return actool.Errorf("反向加解密代理服务未就绪"), nil
				}
				taskID, err := s.researchTask(ctx)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				var args struct {
					ScriptPath string `json:"script_path"`
					TargetURL  string `json:"target_url"`
					Usage      string `json:"usage"`
				}
				if json.Unmarshal(raw, &args) != nil {
					return actool.Errorf("参数格式无效"), nil
				}
				if err := s.captureTaskWritable(taskID); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if blockRules, allowRules, gErr := s.taskAssetGateRules(taskID); gErr == nil {
					if err := checkURLAssetGate(args.TargetURL, blockRules, allowRules); err != nil {
						return actool.Errorf(err.Error()), nil
					}
				}
				taskDir := filepath.Join(s.m.dir, "tasks", fmt.Sprint(taskID))
				mitmAddr, mitmCA := s.taskProxy(fmt.Sprint(taskID))
				info, err := s.reverseProxies.Start(taskID, taskDir, args.ScriptPath, args.TargetURL, args.Usage, mitmAddr, mitmCA)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{
					"proxy": info,
					"hint":  "直接向 listen_url + 目标路径发明文请求（如 curl " + info.ListenURL + "/api/order），宿主自动加解密并经 MITM 留痕；其他并发 Worker 可用 list_reverse_proxies 复用。",
				})
			}),
		roTool("list_reverse_proxies",
			"列出当前任务正在运行的宿主托管 Web 加解密/签名代理，供同任务其他 Worker 直接复用，避免重复逆向。",
			objSchema(map[string]any{}),
			func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
				if s == nil || s.reverseProxies == nil {
					return jsonResult(map[string]any{"proxies": []ReverseProxyInfo{}})
				}
				taskID, err := s.researchTask(ctx)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return jsonResult(map[string]any{"proxies": s.reverseProxies.List(taskID)})
			}),
		wrTool("stop_reverse_proxy",
			"停止当前任务指定的宿主托管加解密代理并释放端口。",
			objSchema(map[string]any{"id": strParam("start_reverse_proxy 或 list_reverse_proxies 返回的代理 id")}, "id"),
			func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
				if s == nil || s.reverseProxies == nil {
					return actool.Errorf("反向加解密代理服务未就绪"), nil
				}
				taskID, err := s.researchTask(ctx)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				var args struct {
					ID string `json:"id"`
				}
				if json.Unmarshal(raw, &args) != nil || strings.TrimSpace(args.ID) == "" {
					return actool.Errorf("id 必填"), nil
				}
				stopped := s.reverseProxies.Stop(taskID, args.ID)
				return jsonResult(map[string]any{"id": args.ID, "stopped": stopped})
			}),
	}
}
