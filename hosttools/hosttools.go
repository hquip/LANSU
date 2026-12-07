// Package hosttools provides host runtime/diagnostic tool inspection and
// whitelisted package installation recipes for LANSU.
package hosttools

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"lansu/proxyprobe"
)

func init() {
	augmentPATH()
}

func augmentPATH() {
	if runtime.GOOS == "windows" {
		return
	}
	extra := []string{"/usr/local/bin", "/usr/local/sbin", "/opt/homebrew/bin", "/snap/bin", "/root/go/bin"}
	present := map[string]bool{}
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		present[d] = true
	}
	var added []string
	for _, d := range extra {
		if present[d] {
			continue
		}
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			added = append(added, d)
			present[d] = true
		}
	}
	if len(added) > 0 {
		_ = os.Setenv("PATH", strings.Join(added, ":")+":"+os.Getenv("PATH"))
	}
}

type Kind string

const (
	KindApt    Kind = "apt"
	KindPip    Kind = "pip"
	KindManual Kind = "manual"
)

type Category string

const (
	CatRuntime  Category = "runtime"
	CatNetwork  Category = "network"
	CatDNS      Category = "dns"
	CatWeb      Category = "web"
	CatCode     Category = "code"
	CatSystem   Category = "system"
)

var CategoryOrder = []Category{
	CatRuntime, CatNetwork, CatDNS, CatWeb, CatCode, CatSystem,
}

func CategoryLabel(c Category) string {
	switch c {
	case CatRuntime:
		return "运行环境"
	case CatNetwork:
		return "网络与连通性诊断"
	case CatDNS:
		return "DNS 与域名诊断"
	case CatWeb:
		return "Web 与浏览器环境"
	case CatCode:
		return "源码审计、LSP 与动态调试"
	case CatSystem:
		return "系统基础工具"
	default:
		return string(c)
	}
}

type Tool struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Category    Category `json:"category"`
	Binary      string   `json:"binary"`
	AltBinaries []string `json:"alt_binaries,omitempty"`
	VersionArgs []string `json:"version_args,omitempty"`
	Description string   `json:"description"`
	Kind        Kind     `json:"kind"`
	Apt         string   `json:"apt,omitempty"`
	Dnf         string   `json:"dnf,omitempty"`
	Pip         string   `json:"pip,omitempty"`
	ManualHint  string   `json:"manual_hint,omitempty"`
}

type ToolStatus struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Category      Category `json:"category"`
	CategoryLabel string   `json:"category_label"`
	Binary        string   `json:"binary"`
	Description   string   `json:"description"`
	Kind          Kind     `json:"kind"`
	Installed     bool     `json:"installed"`
	Path          string   `json:"path,omitempty"`
	Version       string   `json:"version,omitempty"`
	CanInstall    bool     `json:"can_install"`
	ManualHint    string   `json:"manual_hint,omitempty"`
}

// Catalog defines the strictly whitelisted runtime, system diagnostic, and
// defensive audit tools checked and optionally installed via fixed recipes.
var Catalog = []Tool{
	// 运行环境
	{ID: "python3", Name: "Python 3", Category: CatRuntime, Binary: "python3", AltBinaries: []string{"python"}, VersionArgs: []string{"--version"}, Description: "AssetX MCP 与脚本运行环境", Kind: KindApt, Apt: "python3 python3-venv python3-pip", Dnf: "python3 python3-pip"},
	{ID: "node", Name: "Node.js", Category: CatRuntime, Binary: "node", VersionArgs: []string{"-v"}, Description: "APITest 与 Playwright MCP 运行时", Kind: KindManual, ManualHint: "建议通过 NodeSource 安装 Node.js 20+ LTS"},
	{ID: "npm", Name: "npm", Category: CatRuntime, Binary: "npm", VersionArgs: []string{"-v"}, Description: "Node 依赖管理与 npx 工具执行", Kind: KindManual, ManualHint: "随 Node.js 一起安装"},
	{ID: "go", Name: "Go", Category: CatRuntime, Binary: "go", VersionArgs: []string{"version"}, Description: "Go 编译与工具链", Kind: KindApt, Apt: "golang-go", Dnf: "golang"},
	{ID: "uv", Name: "uv", Category: CatRuntime, Binary: "uv", VersionArgs: []string{"--version"}, Description: "高速 Python 虚拟环境与包管理", Kind: KindPip, Pip: "uv"},
	{ID: "docker", Name: "Docker", Category: CatRuntime, Binary: "docker", VersionArgs: []string{"--version"}, Description: "容器运行与隔离环境", Kind: KindManual, ManualHint: "参考 Docker 官方仓库安装 docker-ce"},

	// 网络与连通性诊断
	{ID: "curl", Name: "curl", Category: CatNetwork, Binary: "curl", VersionArgs: []string{"--version"}, Description: "HTTP/HTTPS/SOCKS 请求与连通性测试", Kind: KindApt, Apt: "curl", Dnf: "curl"},
	{ID: "wget", Name: "wget", Category: CatNetwork, Binary: "wget", VersionArgs: []string{"--version"}, Description: "文件与包下载工具", Kind: KindApt, Apt: "wget", Dnf: "wget"},
	{ID: "openssl", Name: "OpenSSL", Category: CatNetwork, Binary: "openssl", VersionArgs: []string{"version"}, Description: "TLS 证书检查与加解密诊断", Kind: KindApt, Apt: "openssl", Dnf: "openssl"},
	{ID: "nc", Name: "netcat", Category: CatNetwork, Binary: "nc", AltBinaries: []string{"ncat"}, VersionArgs: []string{"-h"}, Description: "TCP/UDP 端口连通性探测", Kind: KindApt, Apt: "netcat-openbsd", Dnf: "nmap-ncat"},
	{ID: "mtr", Name: "mtr", Category: CatNetwork, Binary: "mtr", VersionArgs: []string{"--version"}, Description: "网络路由与丢包诊断", Kind: KindApt, Apt: "mtr-tiny", Dnf: "mtr"},
	{ID: "tcpdump", Name: "tcpdump", Category: CatNetwork, Binary: "tcpdump", VersionArgs: []string{"--version"}, Description: "底层网络抓包诊断", Kind: KindApt, Apt: "tcpdump", Dnf: "tcpdump"},

	// DNS 与域名诊断
	{ID: "dig", Name: "dig (dnsutils)", Category: CatDNS, Binary: "dig", VersionArgs: []string{"-v"}, Description: "DNS 记录解析与链路排查", Kind: KindApt, Apt: "dnsutils", Dnf: "bind-utils"},
	{ID: "whois", Name: "whois", Category: CatDNS, Binary: "whois", VersionArgs: []string{"--version"}, Description: "域名与 IP 归属注册信息查询", Kind: KindApt, Apt: "whois", Dnf: "whois"},

	// Web 与浏览器环境
	{ID: "chrome", Name: "Google Chrome / Chromium", Category: CatWeb, Binary: "google-chrome", AltBinaries: []string{"chromium", "chromium-browser", "chrome"}, VersionArgs: []string{"--version"}, Description: "Playwright MCP 无头浏览器内核", Kind: KindManual, ManualHint: "通过 apt 安装 google-chrome-stable 或 chromium"},
	{ID: "npx", Name: "npx", Category: CatWeb, Binary: "npx", VersionArgs: []string{"-v"}, Description: "启动 @playwright/mcp 等 Node CLI", Kind: KindManual, ManualHint: "随 Node.js / npm 一起安装"},

	// 源码审计、LSP 与动态调试
	{ID: "git", Name: "Git", Category: CatCode, Binary: "git", VersionArgs: []string{"--version"}, Description: "源码仓拉取与 Commit 情报分析", Kind: KindApt, Apt: "git", Dnf: "git"},
	{ID: "rg", Name: "ripgrep (rg)", Category: CatCode, Binary: "rg", VersionArgs: []string{"--version"}, Description: "高速源码与日志全文检索", Kind: KindApt, Apt: "ripgrep", Dnf: "ripgrep"},
	{ID: "jq", Name: "jq", Category: CatCode, Binary: "jq", VersionArgs: []string{"--version"}, Description: "JSON 结构化解析与过滤", Kind: KindApt, Apt: "jq", Dnf: "jq"},
	{ID: "semgrep", Name: "Semgrep", Category: CatCode, Binary: "semgrep", VersionArgs: []string{"--version"}, Description: "多语言静态代码安全规则扫描", Kind: KindPip, Pip: "semgrep"},
	{ID: "gopls", Name: "gopls (Go LSP)", Category: CatCode, Binary: "gopls", VersionArgs: []string{"version"}, Description: "Go 语言 LSP 代码智能服务（定义/引用/诊断）", Kind: KindManual, ManualHint: "执行 go install golang.org/x/tools/gopls@latest"},
	{ID: "dlv", Name: "Delve (dlv DAP)", Category: CatCode, Binary: "dlv", VersionArgs: []string{"version"}, Description: "Go 原生 DAP 调试器（dlv dap）", Kind: KindManual, ManualHint: "执行 go install github.com/go-delve/delve/cmd/dlv@latest"},
	{ID: "debugpy", Name: "debugpy (Python DAP)", Category: CatCode, Binary: "debugpy", VersionArgs: []string{"--version"}, Description: "Python 原生 DAP 调试适配器", Kind: KindPip, Pip: "debugpy"},
	{ID: "gdb", Name: "GDB (DAP)", Category: CatCode, Binary: "gdb", VersionArgs: []string{"--version"}, Description: "C/C++/二进制原生 DAP 调试器（gdb --interpreter=dap）", Kind: KindApt, Apt: "gdb", Dnf: "gdb"},
	{ID: "lldb-dap", Name: "LLDB DAP", Category: CatCode, Binary: "lldb-dap", AltBinaries: []string{"lldb-vscode"}, VersionArgs: []string{"--version"}, Description: "LLVM/C++/Rust/二进制原生 DAP 调试器", Kind: KindApt, Apt: "lldb", Dnf: "lldb"},

	// 系统基础工具
	{ID: "sqlite3", Name: "sqlite3", Category: CatSystem, Binary: "sqlite3", VersionArgs: []string{"--version"}, Description: "本地 SQLite 数据库检查", Kind: KindApt, Apt: "sqlite3", Dnf: "sqlite"},
	{ID: "psql", Name: "psql", Category: CatSystem, Binary: "psql", VersionArgs: []string{"--version"}, Description: "PostgreSQL 客户端", Kind: KindApt, Apt: "postgresql-client", Dnf: "postgresql"},
	{ID: "unzip", Name: "unzip", Category: CatSystem, Binary: "unzip", VersionArgs: []string{"-v"}, Description: "归档解压与产物检查", Kind: KindApt, Apt: "unzip", Dnf: "unzip"},
	{ID: "tar", Name: "tar", Category: CatSystem, Binary: "tar", VersionArgs: []string{"--version"}, Description: "归档打包与解压", Kind: KindApt, Apt: "tar", Dnf: "tar"},
}

func Lookup(id string) (Tool, bool) {
	id = strings.TrimSpace(id)
	for _, t := range Catalog {
		if t.ID == id {
			return t, true
		}
	}
	return Tool{}, false
}

func DetectPkgMgr() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	for _, p := range []struct{ mgr, path string }{
		{"apt", "/usr/bin/apt-get"},
		{"dnf", "/usr/bin/dnf"},
	} {
		if st, err := os.Stat(p.path); err == nil && !st.IsDir() {
			return p.mgr
		}
	}
	return ""
}

func CanSelfInstall() (bool, string) {
	if runtime.GOOS != "linux" {
		return false, fmt.Sprintf("当前系统为 %s，宿主一键安装仅支持 Linux（apt/dnf/pip）", runtime.GOOS)
	}
	if os.Geteuid() != 0 {
		return false, "当前进程非 root，仅提供环境体检（无法执行系统级包安装）"
	}
	if DetectPkgMgr() == "" {
		return false, "未检测到 apt-get 或 dnf，仅支持 pip 与手工安装"
	}
	return true, ""
}

func lookBinary(t Tool) (string, bool) {
	if p, err := exec.LookPath(t.Binary); err == nil {
		return p, true
	}
	for _, alt := range t.AltBinaries {
		if p, err := exec.LookPath(alt); err == nil {
			return p, true
		}
	}
	return "", false
}

func probeVersion(ctx context.Context, bin string, args []string) string {
	if len(args) == 0 {
		return ""
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...)
	out, err := cmd.CombinedOutput()
	if err != nil && len(out) == 0 {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			if len(line) > 100 {
				line = line[:100]
			}
			return line
		}
	}
	return ""
}

// Inspect scans PATH for all whitelisted tools and probes versions concurrently.
func Inspect(ctx context.Context) []ToolStatus {
	canHost, _ := CanSelfInstall()
	mgr := DetectPkgMgr()
	res := make([]ToolStatus, len(Catalog))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, tool := range Catalog {
		wg.Add(1)
		go func(idx int, t Tool) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			st := ToolStatus{
				ID:            t.ID,
				Name:          t.Name,
				Category:      t.Category,
				CategoryLabel: CategoryLabel(t.Category),
				Binary:        t.Binary,
				Description:   t.Description,
				Kind:          t.Kind,
				ManualHint:    t.ManualHint,
			}
			if p, ok := lookBinary(t); ok {
				st.Installed = true
				st.Path = p
				st.Version = probeVersion(ctx, p, t.VersionArgs)
			}
			if canHost {
				switch t.Kind {
				case KindApt:
					st.CanInstall = (mgr == "apt" && t.Apt != "") || (mgr == "dnf" && t.Dnf != "")
				case KindPip:
					_, hasPip := exec.LookPath("pip3")
					st.CanInstall = t.Pip != "" && hasPip == nil
				}
			}
			res[idx] = st
		}(i, tool)
	}
	wg.Wait()
	return res
}

// Job tracks an asynchronous whitelisted tool installation run.
type Job struct {
	ID         string    `json:"id"`
	Tools      []string  `json:"tools"`
	Status     string    `json:"status"` // running | done | failed | cancelled
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at,omitempty"`
	Log        string    `json:"log"`
	Error      string    `json:"error,omitempty"`
}

type Runner struct {
	mu      sync.Mutex
	jobs    map[string]*jobEntry
	ordered []string
}

type jobEntry struct {
	job    Job
	cancel context.CancelFunc
}

func NewRunner() *Runner {
	return &Runner{jobs: map[string]*jobEntry{}}
}

func (r *Runner) Get(id string) (Job, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.jobs[id]
	if !ok {
		return Job{}, false
	}
	return e.job, true
}

func (r *Runner) Cancel(id string) bool {
	r.mu.Lock()
	e, ok := r.jobs[id]
	if !ok || e.job.Status != "running" {
		r.mu.Unlock()
		return false
	}
	cancel := e.cancel
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return true
}

func (r *Runner) appendLog(id, text string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.jobs[id]
	if !ok {
		return
	}
	e.job.Log += text
	if len(e.job.Log) > 256*1024 {
		e.job.Log = e.job.Log[len(e.job.Log)-256*1024:]
	}
}

func (r *Runner) finish(id, status, errMsg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.jobs[id]
	if !ok {
		return
	}
	e.job.Status = status
	e.job.Error = errMsg
	e.job.FinishedAt = time.Now().UTC()
}

// Start installs one or more whitelisted catalog tools asynchronously.
func (r *Runner) Start(parent context.Context, toolIDs []string, installProxy string) (Job, error) {
	ok, reason := CanSelfInstall()
	if !ok {
		return Job{}, errors.New(reason)
	}
	proxy, err := proxyprobe.Validate(proxyprobe.Normalize(installProxy))
	if err != nil {
		return Job{}, err
	}
	var tools []Tool
	seen := map[string]bool{}
	for _, id := range toolIDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		t, exists := Lookup(id)
		if !exists {
			return Job{}, fmt.Errorf("未知工具 ID: %s（仅允许内置白名单）", id)
		}
		if t.Kind == KindManual {
			return Job{}, fmt.Errorf("%s 仅支持手工安装: %s", t.Name, t.ManualHint)
		}
		seen[id] = true
		tools = append(tools, t)
	}
	if len(tools) == 0 {
		return Job{}, errors.New("未选择可安装的工具")
	}

	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), 15*time.Minute)
	id := fmt.Sprintf("hostenv-%d", time.Now().UnixNano())
	names := make([]string, len(tools))
	for i, t := range tools {
		names[i] = t.ID
	}
	job := Job{ID: id, Tools: names, Status: "running", StartedAt: time.Now().UTC()}

	r.mu.Lock()
	r.jobs[id] = &jobEntry{job: job, cancel: cancel}
	r.ordered = append(r.ordered, id)
	for len(r.ordered) > 30 {
		old := r.ordered[0]
		r.ordered = r.ordered[1:]
		if e, ex := r.jobs[old]; ex && e.job.Status != "running" {
			delete(r.jobs, old)
		}
	}
	r.mu.Unlock()

	go r.run(ctx, cancel, id, tools, proxy)
	return job, nil
}

func (r *Runner) run(ctx context.Context, cancel context.CancelFunc, id string, tools []Tool, proxy string) {
	defer cancel()
	mgr := DetectPkgMgr()
	aptUpdated := false

	runCmd := func(argv []string, envExtra []string) error {
		r.appendLog(id, "$ "+strings.Join(argv, " ")+"\n")
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
		cmd.Env = append(cmd.Env, envExtra...)
		var buf bytes.Buffer
		w := io.MultiWriter(&buf)
		cmd.Stdout = w
		cmd.Stderr = w
		err := cmd.Run()
		if buf.Len() > 0 {
			r.appendLog(id, buf.String()+"\n")
		}
		return err
	}

	var envProxy []string
	if proxy != "" {
		envProxy = []string{
			"HTTP_PROXY=" + proxy, "HTTPS_PROXY=" + proxy,
			"http_proxy=" + proxy, "https_proxy=" + proxy,
		}
	}

	for _, t := range tools {
		if ctx.Err() != nil {
			r.finish(id, "cancelled", "任务已取消")
			return
		}
		switch t.Kind {
		case KindApt:
			var pkgs []string
			if mgr == "apt" {
				pkgs = strings.Fields(t.Apt)
			} else if mgr == "dnf" {
				pkgs = strings.Fields(t.Dnf)
			}
			if len(pkgs) == 0 {
				r.finish(id, "failed", fmt.Sprintf("%s 不支持当前包管理器 (%s)", t.Name, mgr))
				return
			}
			if mgr == "apt" && !aptUpdated {
				args := []string{"apt-get"}
				if proxy != "" {
					args = append(args, "-o", "Acquire::http::Proxy="+proxy, "-o", "Acquire::https::Proxy="+proxy)
				}
				args = append(args, "update")
				if err := runCmd(args, envProxy); err != nil {
					r.finish(id, "failed", "apt-get update 失败: "+err.Error())
					return
				}
				aptUpdated = true
			}
			var argv []string
			if mgr == "apt" {
				argv = []string{"apt-get"}
				if proxy != "" {
					argv = append(argv, "-o", "Acquire::http::Proxy="+proxy, "-o", "Acquire::https::Proxy="+proxy)
				}
				argv = append(argv, "install", "-y")
				argv = append(argv, pkgs...)
			} else {
				argv = []string{"dnf"}
				if proxy != "" {
					argv = append(argv, "--setopt=proxy="+proxy)
				}
				argv = append(argv, "install", "-y")
				argv = append(argv, pkgs...)
			}
			if err := runCmd(argv, envProxy); err != nil {
				r.finish(id, "failed", fmt.Sprintf("安装 %s 失败: %v", t.Name, err))
				return
			}
		case KindPip:
			pipBin, err := exec.LookPath("pip3")
			if err != nil {
				r.finish(id, "failed", "未找到 pip3，请先安装 Python 3")
				return
			}
			argv := []string{pipBin, "install", "--break-system-packages", "--upgrade", t.Pip}
			if err := runCmd(argv, envProxy); err != nil {
				r.finish(id, "failed", fmt.Sprintf("pip 安装 %s 失败: %v", t.Name, err))
				return
			}
		}
	}
	if ctx.Err() != nil {
		r.finish(id, "cancelled", "任务已取消")
		return
	}
	r.appendLog(id, "全部安装完成。\n")
	r.finish(id, "done", "")
}

// CheckInstallProxy tests connectivity through an optional install proxy.
func CheckInstallProxy(ctx context.Context, rawProxy string) proxyprobe.Result {
	norm := proxyprobe.Normalize(rawProxy)
	validated, err := proxyprobe.Validate(norm)
	if err != nil {
		return proxyprobe.Result{Proxy: rawProxy, OK: false, Error: err.Error()}
	}
	if validated == "" {
		// Direct check against GitHub API
		c := &http.Client{Timeout: 10 * time.Second}
		start := time.Now()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/zen", nil)
		resp, err := c.Do(req)
		res := proxyprobe.Result{Proxy: "", Scheme: "direct", LatencyMS: time.Since(start).Milliseconds()}
		if err != nil {
			res.Error = err.Error()
			res.Hint = "直连 GitHub 失败，可填写装机代理（如 http://127.0.0.1:7897）"
			return res
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		res.Status = resp.StatusCode
		res.OK = resp.StatusCode >= 200 && resp.StatusCode < 500
		res.Hint = "直连正常"
		return res
	}
	return proxyprobe.Probe(ctx, validated, "https://api.github.com/zen", "")
}
