package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	actool "xbai/tool"
)

const (
	jsSummaryMaxFiles      = 24
	jsSummaryMaxFileBytes  = 4 << 20 // 4 MiB per file cap
	jsSummaryMaxTotalBytes = 12 << 20
	jsSummaryMaxItems      = 60
)

var (
	reJSAPIPath = regexp.MustCompile(`["'\x60](/(?:api|v[0-9]+|graphql|wp-json|admin|internal|auth|oauth|sso|rpc|ws|wss|rest|portal|console|gateway|service|services|backend|manage|upload|download|export|import|webhook|callback|actuator|swagger|openapi)[a-zA-Z0-9_./:{}-]{0,140})(?:\?[^"'\x60\s]{0,160})?["'\x60]`)
	reJSFullURL = regexp.MustCompile(`https?://[a-zA-Z0-9.-]+(?::\d{1,5})?(?:/[a-zA-Z0-9_./:?=&%{}-]{0,140})?`)
	reJSWSURL   = regexp.MustCompile(`wss?://[a-zA-Z0-9.-]+(?::\d{1,5})?(?:/[a-zA-Z0-9_./:?=&%{}-]{0,120})?`)
	reJSHeader  = regexp.MustCompile(`["'\x60]((?:X-[A-Za-z0-9-]{2,40}|Authorization|Api-Key|X-Api-Key|X-Auth-Token|X-Signature|X-Sign|X-Tenant-Id|X-Csrf-Token))["'\x60]`)
	reJSMethod  = regexp.MustCompile(`(?i)\b(?:axios|fetch|http|client|api|request)\s*\.\s*(get|post|put|patch|delete)\s*\(\s*["'\x60]([^"'\x60\s]{2,140})["'\x60]`)
	reJSParam   = regexp.MustCompile(`(?i)[?&]([a-zA-Z_][a-zA-Z0-9_.-]{1,36})=`)
	reJSSigFunc = regexp.MustCompile(`(?i)\b((?:sign|verify|hmac|digest|encrypt|decrypt|auth|token|session|nonce|timestamp)[a-zA-Z0-9_]{0,32})\s*(?:=|\()`)
)

// JSSummaryReport is the compact deterministic extraction output produced by
// extract_js_api_summary so models do not waste context reading huge minified
// frontend bundles or API snapshots line by line.
type JSSummaryReport struct {
	FilesScanned int      `json:"files_scanned"`
	BytesScanned int64    `json:"bytes_scanned"`
	APIRoutes    []string `json:"api_routes"`
	MethodCalls  []string `json:"method_calls,omitempty"`
	BackendURLs  []string `json:"backend_urls,omitempty"`
	WebSockets   []string `json:"websockets,omitempty"`
	AuthHeaders  []string `json:"auth_headers,omitempty"`
	QueryParams  []string `json:"query_params,omitempty"`
	AuthSymbols  []string `json:"auth_symbols,omitempty"`
	Truncated    bool     `json:"truncated,omitempty"`
}

// NewJSAPISummaryTool creates a fast, read-only deterministic extractor scoped
// strictly to runDir so workers can distill downloaded JS bundles, HTML pages,
// or OpenAPI JSON files into compact structured API summaries.
func NewJSAPISummaryTool(runDir string) actool.Tool {
	return actool.Define(actool.Definition{
		Name:        "extract_js_api_summary",
		Description: "离线确定性解析工作目录内的 JS/HTML/JSON/Map 文件，瞬间提取 API 路由、HTTP 方法调用、后端/WS 地址、自定义鉴权/签名头、查询参数与签名相关函数名，输出紧凑 JSON 摘要，避免浪费上下文逐行读取压缩前端包。",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{
					"type":        "string",
					"description": "工作目录下的相对文件或子目录路径（例如 bundle.js 或 ./downloads；省略则扫描当前工作目录）",
				},
				"max_items": map[string]any{
					"type":        "integer",
					"description": "每类提取结果的最大条数（默认 40，上限 60）",
				},
			},
		},
		ReadOnly: func(json.RawMessage) bool { return true },
		Execute: func(_ context.Context, raw json.RawMessage, _ *actool.ExecutionContext) (actool.Result, error) {
			var args struct {
				Path     string `json:"path"`
				MaxItems int    `json:"max_items"`
			}
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &args); err != nil {
					return actool.Errorf(fmt.Sprintf("invalid extract_js_api_summary arguments: %v", err)), nil
				}
			}
			limit := args.MaxItems
			if limit <= 0 {
				limit = 40
			}
			if limit > jsSummaryMaxItems {
				limit = jsSummaryMaxItems
			}
			rep, err := ExtractJSAPISummaryFromDir(runDir, args.Path, limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out, err := json.Marshal(rep)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(string(out)), nil
		},
	})
}

func ExtractJSAPISummaryFromDir(runDir, relPath string, limit int) (*JSSummaryReport, error) {
	rootAbs, err := filepath.Abs(strings.TrimSpace(runDir))
	if err != nil || rootAbs == "" {
		return nil, fmt.Errorf("invalid working directory")
	}
	target := rootAbs
	if p := strings.TrimSpace(relPath); p != "" && p != "." {
		// Normalize /workspace/foo to relative foo when worker runs in sandbox.
		if strings.HasPrefix(p, "/workspace/") {
			p = strings.TrimPrefix(p, "/workspace/")
		} else if p == "/workspace" {
			p = "."
		}
		if filepath.IsAbs(p) {
			target = filepath.Clean(p)
		} else {
			target = filepath.Clean(filepath.Join(rootAbs, p))
		}
	}
	rel, err := filepath.Rel(rootAbs, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return nil, fmt.Errorf("path escapes working directory: %q", relPath)
	}
	info, err := os.Stat(target)
	if err != nil {
		return nil, fmt.Errorf("cannot read %q: %w", relPath, err)
	}

	var files []string
	if !info.IsDir() {
		files = []string{target}
	} else {
		_ = filepath.WalkDir(target, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return nil
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == ".local" || name == "cmd-output" {
					return filepath.SkipDir
				}
				return nil
			}
			if !isJSExtractableFile(d.Name()) {
				return nil
			}
			files = append(files, p)
			if len(files) >= jsSummaryMaxFiles {
				return fs.SkipAll
			}
			return nil
		})
	}

	routes := map[string]bool{}
	methods := map[string]bool{}
	urls := map[string]bool{}
	ws := map[string]bool{}
	headers := map[string]bool{}
	params := map[string]bool{}
	symbols := map[string]bool{}

	rep := &JSSummaryReport{}
	for _, fpath := range files {
		if rep.BytesScanned >= jsSummaryMaxTotalBytes {
			rep.Truncated = true
			break
		}
		fi, serr := os.Stat(fpath)
		if serr != nil || fi.IsDir() || fi.Size() == 0 {
			continue
		}
		readCap := fi.Size()
		if readCap > jsSummaryMaxFileBytes {
			readCap = jsSummaryMaxFileBytes
			rep.Truncated = true
		}
		f, oerr := os.Open(fpath)
		if oerr != nil {
			continue
		}
		buf := make([]byte, readCap)
		n, _ := f.Read(buf)
		_ = f.Close()
		if n <= 0 {
			continue
		}
		rep.FilesScanned++
		rep.BytesScanned += int64(n)
		text := string(buf[:n])

		for _, m := range reJSAPIPath.FindAllStringSubmatch(text, 300) {
			if len(m) == 2 && !isStaticAssetSuffix(m[1]) {
				routes[m[1]] = true
			}
		}
		for _, m := range reJSMethod.FindAllStringSubmatch(text, 200) {
			if len(m) == 3 {
				methods[strings.ToUpper(m[1])+" "+m[2]] = true
			}
		}
		for _, u := range reJSFullURL.FindAllString(text, 200) {
			low := strings.ToLower(u)
			if strings.Contains(low, "w3.org") || strings.Contains(low, "reactjs.org") || strings.Contains(low, "mozilla.org") || strings.Contains(low, "github.com") || strings.Contains(low, "npmjs.org") || strings.Contains(low, "googleapis.com/css") || strings.Contains(low, "fonts.") || isStaticAssetSuffix(low) {
				continue
			}
			urls[u] = true
		}
		for _, u := range reJSWSURL.FindAllString(text, 60) {
			ws[u] = true
		}
		for _, m := range reJSHeader.FindAllStringSubmatch(text, 120) {
			if len(m) == 2 {
				headers[m[1]] = true
			}
		}
		for _, m := range reJSParam.FindAllStringSubmatch(text, 200) {
			if len(m) == 2 {
				params[m[1]] = true
			}
		}
		for _, m := range reJSSigFunc.FindAllStringSubmatch(text, 120) {
			if len(m) == 2 {
				symbols[m[1]] = true
			}
		}
	}

	rep.APIRoutes = sortedCappedKeys(routes, limit)
	rep.MethodCalls = sortedCappedKeys(methods, limit)
	rep.BackendURLs = sortedCappedKeys(urls, limit)
	rep.WebSockets = sortedCappedKeys(ws, limit)
	rep.AuthHeaders = sortedCappedKeys(headers, limit)
	rep.QueryParams = sortedCappedKeys(params, limit)
	rep.AuthSymbols = sortedCappedKeys(symbols, limit)
	return rep, nil
}

func isJSExtractableFile(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	switch ext {
	case ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".json", ".map", ".html", ".htm", ".txt", ".yaml", ".yml":
		return true
	}
	return false
}

func isStaticAssetSuffix(s string) bool {
	low := strings.ToLower(s)
	for _, suf := range []string{".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".css", ".mp3", ".mp4", ".wav", ".ogg"} {
		if strings.HasSuffix(low, suf) {
			return true
		}
	}
	return false
}

func sortedCappedKeys(m map[string]bool, limit int) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
