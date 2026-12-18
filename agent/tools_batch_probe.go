package agent

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/bits"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"lansu/db"
	actool "xbai/tool"
)

const (
	batchProbeMaxRequests         = 40
	batchProbeOPSECMaxRequests    = 10
	batchProbeMaxConcurrency      = 8
	batchProbeDefaultConcurrency  = 4
	batchProbeMaxBodyReadBytes    = 256 << 10
	batchProbeProxyDrainMaxBytes  = 2 << 20
	batchProbeExcerptRunes        = 500
	batchProbeDefaultTimeoutSec   = 6
	batchProbeMaxTimeoutSec       = 15
	batchProbeSimHashThreshold    = 4
	batchProbeMinTimingDelayMs    = 1000
	batchProbeMaxTimingDelayMs    = 10000
	batchProbeDefaultTimingRounds = 3
)

var (
	reDynamicNoise = regexp.MustCompile(`(?i)(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b|\b1[67]\d{8,11}\b|(?:nonce|csrf|request[_-]?id|trace[_-]?id|timestamp)["'=:\s]+[a-zA-Z0-9._-]{6,64})`)
	reTokenSplit   = regexp.MustCompile(`[a-zA-Z0-9_\p{Han}]{2,}`)
	reProbeErrSig  = regexp.MustCompile(`(?i)(?:SQL syntax|mysql_fetch|ORA-\d{4,5}|PostgreSQL.*ERROR|SQLiteException|Unclosed quotation mark|Traceback \(most recent call last\)|NullPointerException|Fatal error:|Warning:.*on line \d+|root:x:0:0:|TemplateSyntaxError|freemarker\.core|org\.springframework|javax\.el\.ELException)`)
)

// HostBackoffDelay is wired by the server's passive DefenseGuard so batch
// probes politely honor active 429/block host cooldowns and drop concurrency.
var HostBackoffDelay func(host string) time.Duration

// batchProbeGuide is a short code-owned worker note introducing the ReWOO
// declarative batch probe primitive without bloating the system prompt.
const batchProbeGuide = `

【ReWOO 批量并发基线探针（batch_probe）】
- 当需要对同一目标做多参数/多路径/多 Payload 初筛（如 5–40 个点位）时，优先用 batch_probe(mode="matrix") 一次提交，Go 引擎会先自动采样 Soft-404/正常响应指纹基线（状态码 + 长度容差 + SimHash 结构指纹 + 时延均值），并发执行后**只返回偏离基线的离群异常项**，避免 20 轮串行单发请求浪费步数与上下文。
- 怀疑时间盲注/侧信道时，用 batch_probe(mode="timing_test") 做严格交替多轮对照（control ↔ delay），仅 statistically_consistent=true 才具备可复现统计基础，严禁凭单次延迟报漏洞。`

// sandboxScriptProbeGuide is a code-owned worker note injected ONLY when the OS
// command-execution sandbox is enabled (so Bash runs isolated). It steers the
// worker to collapse many blind batch_probe rounds into a single isolated
// bash/python3 script without relaxing any authorization gate. proxyInjected
// mirrors proxyEnv: only when an egress/recording proxy address exists does
// the sandbox get HTTP_PROXY/HTTPS_PROXY, so only then may the note tell the
// script to route through it; otherwise it must not point at a missing proxy.
func sandboxScriptProbeGuide(proxyInjected bool) string {
	route := "- 网络路由：本次未向隔离环境注入出口/记录代理（无 HTTP_PROXY/HTTPS_PROXY），脚本可能没有可达的网络出口（沙箱网络可能为 none）。先用一条最小请求确认目标可达；不可达或需要留痕时用 capture_status 检查，仍不可用就改用 batch_probe 或交接阻塞，不要为此改动沙箱网络或绕开门禁。"
	if proxyInjected {
		route = "- 网络路由：脚本内的 HTTP 走隔离环境注入的 HTTP_PROXY/HTTPS_PROXY（及随附的 CA 环境变量，如有）；启用流量记录时这就是任务记录代理，留痕与审批（intercept）照常生效。不要用 -k 关闭校验、不要绕开代理直连。"
	}
	return `

【隔离脚本一次成型（沙箱已启用时优先于多轮盲打）】
- 当前已启用隔离命令执行沙箱（Bash 在隔离环境中运行）。对需要多步链式、解包或本地解析判定的探测，优先编写**一个** bash/python3 隔离脚本，用一次 Bash 调用完成「批量探测 → 解包/解析 → 本地判定验证」，取代几十轮 batch_probe 或逐条请求盲打——省步数、省上下文、逻辑一次成型、结果可直接判定。
` + route + `
- 门禁照常、不得绕过：严格限定在本任务【已授权资产】内，遵守 URLInScope 与资产闸门，绝不对范围外主机发包、不放大授权范围。
- 何时仍用 batch_probe：需要引擎自动基线离群筛选（Soft-404/长度/SimHash/时延）或 timing_test 统计计时对照的标准化初筛时，仍用 batch_probe；隔离脚本适合 batch_probe 矩阵表达不了的组合逻辑、解包与多步依赖验证。`
}

type batchProbeRequestItem struct {
	ID      string            `json:"id,omitempty"`
	Method  string            `json:"method,omitempty"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	Payload string            `json:"payload,omitempty"`
}

type batchProbeBaseline struct {
	Samples       int     `json:"samples"`
	Statuses      []int   `json:"statuses"`
	MeanLength    int     `json:"mean_length"`
	ToleranceByte int     `json:"tolerance_bytes"`
	MeanLatencyMs float64 `json:"mean_latency_ms"`
	StdLatencyMs  float64 `json:"std_latency_ms"`
	SimHashes     []uint64 `json:"-"`
}

type batchProbeSample struct {
	ID           string            `json:"id"`
	Method       string            `json:"method"`
	URL          string            `json:"url"`
	Payload      string            `json:"payload,omitempty"`
	Status       int               `json:"status"`
	Length       int               `json:"length"`
	LatencyMs    int64             `json:"latency_ms"`
	ContentType  string            `json:"content_type,omitempty"`
	Location     string            `json:"location,omitempty"`
	SimHashDist  int               `json:"simhash_dist"`
	Outlier      bool              `json:"outlier"`
	Reasons      []string          `json:"reasons,omitempty"`
	MatchedRegex string            `json:"matched_regex,omitempty"`
	ErrorSig     string            `json:"error_signature,omitempty"`
	Excerpt      string            `json:"excerpt,omitempty"`
	BodySHA256   string            `json:"body_sha256,omitempty"`
	Error        string            `json:"error,omitempty"`
	rawBody      string
	simHash      uint64
}

func (t *ToolSet) batchProbe() actool.Tool {
	return concurrentWriteTool(
		"batch_probe",
		"ReWOO 声明式批量并发 HTTP 探针（走任务记录代理并受资产拦截规则约束）：\n"+
			"1) mode=matrix：对 base_url+payloads（支持 {{payload}} 占位符）或 requests 列表并发探测，先自动建立 Soft-404/正常响应指纹基线（状态码+长度+SimHash 结构+时延），默认只返回偏离基线的离群异常项，大幅提速并压低噪音；\n"+
			"2) mode=timing_test：严格交替执行 control ↔ delay 多轮计时（2..5 轮），输出中位数差值与统计一致性判定（statistically_consistent），防止网络抖动误报时间盲注。",
		obj(map[string]any{
			"mode": map[string]any{
				"type":        "string",
				"enum":        []string{"matrix", "timing_test"},
				"description": "探测模式：matrix（批量矩阵+基线离群筛选，默认）或 timing_test（盲注/侧信道交替统计计时）",
			},
			// matrix fields
			"base_url":        str("[matrix] 带 {{payload}} 占位符的 URL 模板（如 https://target/api/item?id={{payload}}）"),
			"method":          str("[matrix/timing] HTTP 方法，默认 GET"),
			"headers":         map[string]any{"type": "object", "additionalProperties": str("请求头值，支持 {{payload}}"), "description": "公共请求头"},
			"body_template":   str("[matrix] 请求体模板，支持 {{payload}}"),
			"payloads":        map[string]any{"type": "array", "maxItems": batchProbeMaxRequests, "items": str("单个测试值"), "description": "[matrix] 待并发替换的 payload 列表（最多 40 项；OPSEC 开启时最多 10 项）"},
			"url_encode":      map[string]any{"type": "boolean", "description": "[matrix] 替换 URL 中的 {{payload}} 时是否 URL 编码，默认 false"},
			"requests":        map[string]any{"type": "array", "maxItems": batchProbeMaxRequests, "description": "[matrix] 或直接提供显式请求列表 [{id?,method?,url,headers?,body?}]", "items": obj(map[string]any{"id": str("标签"), "method": str("HTTP 方法"), "url": str("目标 URL"), "headers": map[string]any{"type": "object"}, "body": str("请求体")}, "url")},
			"baseline_probes": intp("[matrix] 自动基线采样数（0..3，默认 2，用随机不存在 token 建 Soft-404/正常指纹基线）"),
			"match_regex":     str("[matrix] 可选正则：命中响应正文则强制标记为 outlier"),
			"concurrency":     intp("[matrix] 并发数（1..8，默认 4；OPSEC 开启时固定为 1）"),
			"include_all":     map[string]any{"type": "boolean", "description": "[matrix] 是否返回全部结果（默认 false，仅返回离群异常项以省 Token）"},
			// timing_test fields
			"control_url":       str("[timing_test] 正常对照（0s 延迟）请求 URL"),
			"control_body":      str("[timing_test] 正常对照请求体（可选）"),
			"delay_url":         str("[timing_test] 触发延迟（如 SLEEP(3)）请求 URL"),
			"delay_body":        str("[timing_test] 延迟请求体（可选）"),
			"expected_delay_ms": intp("[timing_test] 预期延迟毫秒数（1000..10000，默认 3000）"),
			"rounds":            intp("[timing_test] 交替对照轮数（2..5，默认 3）"),
			// shared transport fields
			"timeout_seconds":  intp("单请求超时秒数（1..15，默认 6；timing_test 会自动抬升到覆盖 expected_delay_ms）"),
			"follow_redirects": map[string]any{"type": "boolean", "description": "是否跟随 3xx 重定向，默认 false"},
		}),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Mode            string                  `json:"mode"`
				BaseURL         string                  `json:"base_url"`
				Method          string                  `json:"method"`
				Headers         map[string]string       `json:"headers"`
				BodyTemplate    string                  `json:"body_template"`
				Payloads        []string                `json:"payloads"`
				URLEncode       bool                    `json:"url_encode"`
				Requests        []batchProbeRequestItem `json:"requests"`
				BaselineProbes  *int                    `json:"baseline_probes"`
				MatchRegex      string                  `json:"match_regex"`
				Concurrency     int                     `json:"concurrency"`
				IncludeAll      bool                    `json:"include_all"`
				ControlURL      string                  `json:"control_url"`
				ControlBody     string                  `json:"control_body"`
				DelayURL        string                  `json:"delay_url"`
				DelayBody       string                  `json:"delay_body"`
				ExpectedDelayMs int                     `json:"expected_delay_ms"`
				Rounds          int                     `json:"rounds"`
				TimeoutSeconds  int                     `json:"timeout_seconds"`
				FollowRedirects bool                    `json:"follow_redirects"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf("无效 batch_probe 参数：" + err.Error()), nil
			}
			mode := strings.ToLower(strings.TrimSpace(args.Mode))
			if mode == "" {
				if strings.TrimSpace(args.ControlURL) != "" && strings.TrimSpace(args.DelayURL) != "" {
					mode = "timing_test"
				} else {
					mode = "matrix"
				}
			}
			method := strings.ToUpper(strings.TrimSpace(args.Method))
			if method == "" {
				method = http.MethodGet
			}

			timeoutSec := args.TimeoutSeconds
			if timeoutSec <= 0 {
				timeoutSec = batchProbeDefaultTimeoutSec
			}
			if timeoutSec > batchProbeMaxTimeoutSec {
				timeoutSec = batchProbeMaxTimeoutSec
			}

			// Load asset intercept rules once for the whole batch.
			blockRules, allowRules, gateErr := t.loadBatchProbeGateRules()
			if gateErr != nil {
				return actool.Errorf("读取资产拦截规则失败，拒绝执行探测：" + gateErr.Error()), nil
			}

			opsec := OpsecEnabled != nil && OpsecEnabled()

			switch mode {
			case "timing_test":
				expectedMs := args.ExpectedDelayMs
				if expectedMs <= 0 {
					expectedMs = 3000
				}
				if expectedMs < batchProbeMinTimingDelayMs {
					expectedMs = batchProbeMinTimingDelayMs
				}
				if expectedMs > batchProbeMaxTimingDelayMs {
					expectedMs = batchProbeMaxTimingDelayMs
				}
				rounds := args.Rounds
				if rounds <= 0 {
					rounds = batchProbeDefaultTimingRounds
				}
				if rounds < 2 {
					rounds = 2
				}
				if rounds > 5 {
					rounds = 5
				}
				if strings.TrimSpace(args.ControlURL) == "" || strings.TrimSpace(args.DelayURL) == "" {
					return actool.Errorf("timing_test 模式必须提供 control_url 和 delay_url"), nil
				}
				if err := checkBatchProbeURL(args.ControlURL, blockRules, allowRules); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				if err := checkBatchProbeURL(args.DelayURL, blockRules, allowRules); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				minTimeout := (expectedMs/1000 + 5)
				if timeoutSec < minTimeout {
					timeoutSec = minTimeout
				}
				client, err := buildBatchProbeHTTPClient(t.proxyAddr, t.proxyCACert, time.Duration(timeoutSec)*time.Second, args.FollowRedirects)
				if err != nil {
					return actool.Errorf("初始化探测 HTTP 客户端失败：" + err.Error()), nil
				}
				defer client.CloseIdleConnections()
				return runTimingTest(ctx, client, method, args.Headers, args.ControlURL, args.ControlBody, args.DelayURL, args.DelayBody, expectedMs, rounds)

			case "matrix":
				var matchRe *regexp.Regexp
				if strings.TrimSpace(args.MatchRegex) != "" {
					var err error
					matchRe, err = regexp.Compile(args.MatchRegex)
					if err != nil {
						return actool.Errorf("无效 match_regex：" + err.Error()), nil
					}
				}
				maxItems := batchProbeMaxRequests
				conc := args.Concurrency
				if conc <= 0 {
					conc = batchProbeDefaultConcurrency
				}
				if conc > batchProbeMaxConcurrency {
					conc = batchProbeMaxConcurrency
				}
				if opsec {
					maxItems = batchProbeOPSECMaxRequests
					conc = 1
				}

				items, err := buildMatrixRequests(method, args.BaseURL, args.Headers, args.BodyTemplate, args.Payloads, args.URLEncode, args.Requests, maxItems)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				for _, item := range items {
					if err := checkBatchProbeURL(item.URL, blockRules, allowRules); err != nil {
						return actool.Errorf(err.Error()), nil
					}
				}

				backoffApplied := false
				var backoffWaitedMs int64
				if HostBackoffDelay != nil && len(items) > 0 {
					if u, uerr := url.Parse(items[0].URL); uerr == nil && u.Hostname() != "" {
						if delay := HostBackoffDelay(u.Hostname()); delay > 0 {
							backoffApplied = true
							conc = 1
							waitDur := delay
							if waitDur > 10*time.Second {
								waitDur = 10 * time.Second
							}
							backoffWaitedMs = waitDur.Milliseconds()
							select {
							case <-ctx.Done():
								return actool.Errorf("主机风控退避等待期间任务已取消"), nil
							case <-time.After(waitDur):
							}
						}
					}
				}

				baseCount := 2
				if args.BaselineProbes != nil {
					baseCount = *args.BaselineProbes
				}
				if baseCount < 0 {
					baseCount = 0
				}
				if baseCount > 3 {
					baseCount = 3
				}

				client, err := buildBatchProbeHTTPClient(t.proxyAddr, t.proxyCACert, time.Duration(timeoutSec)*time.Second, args.FollowRedirects)
				if err != nil {
					return actool.Errorf("初始化探测 HTTP 客户端失败：" + err.Error()), nil
				}
				defer client.CloseIdleConnections()

				// 1. Collect Soft-404 / normal baseline samples before launching matrix.
				baseline := collectMatrixBaseline(ctx, client, method, args.BaseURL, args.Headers, args.BodyTemplate, args.URLEncode, items, baseCount, blockRules, allowRules)

				// 2. Execute all probes concurrently with bounded workers.
				results := make([]batchProbeSample, len(items))
				sem := make(chan struct{}, conc)
				var wg sync.WaitGroup
				for i, item := range items {
					wg.Add(1)
					go func(idx int, reqItem batchProbeRequestItem) {
						defer wg.Done()
						select {
						case sem <- struct{}{}:
							defer func() { <-sem }()
						case <-ctx.Done():
							results[idx] = batchProbeSample{ID: reqItem.ID, Method: reqItem.Method, URL: reqItem.URL, Payload: reqItem.Payload, Error: ctx.Err().Error(), Outlier: true, Reasons: []string{"context_cancelled"}}
							return
						}
						if opsec && idx > 0 {
							select {
							case <-ctx.Done():
							case <-time.After(200 * time.Millisecond):
							}
						}
						results[idx] = execSingleProbe(ctx, client, reqItem)
					}(i, item)
				}
				wg.Wait()

				// 3. Classify outliers against the statistical baseline.
				outliers := make([]batchProbeSample, 0)
				suppressed := 0
				errorsCount := 0
				for i := range results {
					classifyProbeOutlier(&results[i], baseline, matchRe)
					if results[i].Error != "" {
						errorsCount++
					}
					if results[i].Outlier {
						outliers = append(outliers, results[i])
					} else {
						suppressed++
					}
				}

				resp := map[string]any{
					"mode":                    "matrix",
					"total":                   len(results),
					"outliers_count":          len(outliers),
					"suppressed_normal_count": suppressed,
					"errors_count":            errorsCount,
					"opsec_clamped":           opsec,
					"backoff_applied":         backoffApplied,
					"backoff_waited_ms":       backoffWaitedMs,
					"proxy_active":            strings.TrimSpace(t.proxyAddr) != "",
					"baseline":                baseline,
					"outliers":                outliers,
				}
				if args.IncludeAll {
					resp["all_results"] = results
				}
				return jsonResult(resp)

			default:
				return actool.Errorf("未知 mode：" + mode + "（仅支持 matrix 或 timing_test）"), nil
			}
		},
	)
}

func (t *ToolSet) loadBatchProbeGateRules() (blockRules, allowRules []db.AssetInterceptRule, err error) {
	if t.as == nil {
		return nil, nil, nil
	}
	blockRules, err = t.as.ListAssetInterceptRules()
	if err != nil {
		return nil, nil, err
	}
	if t.taskID > 0 {
		tb, ta, terr := t.as.TaskInterceptRulesSplit(t.taskID)
		if terr != nil {
			return nil, nil, terr
		}
		blockRules = append(blockRules, tb...)
		allowRules = ta
	}
	return blockRules, allowRules, nil
}

func checkBatchProbeURL(rawURL string, blockRules, allowRules []db.AssetInterceptRule) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u == nil || u.Host == "" {
		return fmt.Errorf("无效目标 URL：%s", rawURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("仅允许 http/https 目标：%s", rawURL)
	}
	host := u.Hostname()
	var domains, ips []string
	if ip := net.ParseIP(host); ip != nil {
		ips = []string{ip.String()}
	} else if host != "" {
		domains = []string{strings.ToLower(host)}
	}
	if len(blockRules) > 0 || len(allowRules) > 0 {
		dec := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, []string{rawURL})
		if !dec.Allowed {
			return fmt.Errorf("目标 %s 未通过资产拦截/范围校验：%s", rawURL, dec.Reason)
		}
	}
	return nil
}

func buildBatchProbeHTTPClient(proxyAddr, caCertPath string, timeout time.Duration, followRedirects bool) (*http.Client, error) {
	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   6 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if p := strings.TrimSpace(proxyAddr); p != "" {
		if !strings.Contains(p, "://") {
			p = "http://" + p
		}
		pu, err := url.Parse(p)
		if err != nil {
			return nil, fmt.Errorf("invalid proxy addr %q: %w", proxyAddr, err)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	if ca := strings.TrimSpace(caCertPath); ca != "" {
		pemBytes, err := os.ReadFile(ca)
		if err != nil {
			return nil, fmt.Errorf("read proxy CA %q: %w", ca, err)
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if pool.AppendCertsFromPEM(pemBytes) {
			tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		}
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
	if !followRedirects {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return client, nil
}

func substitutePayload(tpl, payload string, encode bool) string {
	val := payload
	if encode {
		val = url.QueryEscape(payload)
	}
	return strings.ReplaceAll(tpl, "{{payload}}", val)
}

func buildMatrixRequests(method, baseURL string, headers map[string]string, bodyTpl string, payloads []string, encode bool, explicit []batchProbeRequestItem, maxItems int) ([]batchProbeRequestItem, error) {
	var out []batchProbeRequestItem
	if len(explicit) > 0 {
		for i, req := range explicit {
			if len(out) >= maxItems {
				break
			}
			m := strings.ToUpper(strings.TrimSpace(req.Method))
			if m == "" {
				m = method
			}
			id := strings.TrimSpace(req.ID)
			if id == "" {
				id = fmt.Sprintf("req-%d", i+1)
			}
			merged := map[string]string{}
			for k, v := range headers {
				merged[k] = v
			}
			for k, v := range req.Headers {
				merged[k] = v
			}
			out = append(out, batchProbeRequestItem{
				ID:      id,
				Method:  m,
				URL:     strings.TrimSpace(req.URL),
				Headers: merged,
				Body:    req.Body,
				Payload: req.Payload,
			})
		}
	} else if strings.TrimSpace(baseURL) != "" && len(payloads) > 0 {
		for i, p := range payloads {
			if len(out) >= maxItems {
				break
			}
			u := substitutePayload(baseURL, p, encode)
			b := substitutePayload(bodyTpl, p, false)
			hdrs := make(map[string]string, len(headers))
			for k, v := range headers {
				hdrs[k] = substitutePayload(v, p, false)
			}
			out = append(out, batchProbeRequestItem{
				ID:      fmt.Sprintf("p-%d", i+1),
				Method:  method,
				URL:     u,
				Headers: hdrs,
				Body:    b,
				Payload: p,
			})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("matrix 模式需要提供 (base_url + payloads) 或非空 requests 列表")
	}
	return out, nil
}

func randomBaselineToken() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "lansuBase" + hex.EncodeToString(b[:])
}

func collectMatrixBaseline(ctx context.Context, client *http.Client, method, baseURL string, headers map[string]string, bodyTpl string, encode bool, items []batchProbeRequestItem, count int, blockRules, allowRules []db.AssetInterceptRule) batchProbeBaseline {
	var bl batchProbeBaseline
	if count <= 0 || len(items) == 0 {
		return bl
	}
	statusSet := map[int]bool{}
	var lengths []int
	var latencies []float64

	for i := 0; i < count; i++ {
		tok := randomBaselineToken()
		var item batchProbeRequestItem
		if strings.Contains(baseURL, "{{payload}}") || strings.Contains(bodyTpl, "{{payload}}") {
			hdrs := make(map[string]string, len(headers))
			for k, v := range headers {
				hdrs[k] = substitutePayload(v, tok, false)
			}
			item = batchProbeRequestItem{
				ID:      fmt.Sprintf("baseline-%d", i+1),
				Method:  method,
				URL:     substitutePayload(baseURL, tok, encode),
				Headers: hdrs,
				Body:    substitutePayload(bodyTpl, tok, false),
				Payload: tok,
			}
		} else {
			// Explicit requests mode: probe a random sibling path on the first item's origin.
			u, err := url.Parse(items[0].URL)
			if err != nil {
				break
			}
			u.Path = "/" + tok
			u.RawQuery = ""
			item = batchProbeRequestItem{
				ID:      fmt.Sprintf("baseline-%d", i+1),
				Method:  http.MethodGet,
				URL:     u.String(),
				Headers: headers,
				Payload: tok,
			}
		}
		if checkBatchProbeURL(item.URL, blockRules, allowRules) != nil {
			continue
		}
		sample := execSingleProbe(ctx, client, item)
		if sample.Error != "" {
			continue
		}
		bl.Samples++
		statusSet[sample.Status] = true
		lengths = append(lengths, sample.Length)
		latencies = append(latencies, float64(sample.LatencyMs))
		bl.SimHashes = append(bl.SimHashes, sample.simHash)
	}
	if bl.Samples == 0 {
		return bl
	}
	for st := range statusSet {
		bl.Statuses = append(bl.Statuses, st)
	}
	sort.Ints(bl.Statuses)
	sumLen := 0
	for _, l := range lengths {
		sumLen += l
	}
	bl.MeanLength = sumLen / len(lengths)
	tol := int(float64(bl.MeanLength) * 0.05)
	if tol < 64 {
		tol = 64
	}
	bl.ToleranceByte = tol
	meanLat, stdLat := meanStd(latencies)
	bl.MeanLatencyMs = math.Round(meanLat*10) / 10
	bl.StdLatencyMs = math.Round(stdLat*10) / 10
	return bl
}

func execSingleProbe(ctx context.Context, client *http.Client, item batchProbeRequestItem) batchProbeSample {
	res := batchProbeSample{
		ID:      item.ID,
		Method:  item.Method,
		URL:     item.URL,
		Payload: item.Payload,
	}
	var bodyReader io.Reader
	if item.Body != "" {
		bodyReader = strings.NewReader(item.Body)
	}
	req, err := http.NewRequestWithContext(ctx, item.Method, item.URL, bodyReader)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	hasUA := false
	for k, v := range item.Headers {
		req.Header.Set(k, v)
		if strings.EqualFold(k, "User-Agent") {
			hasUA = true
		}
	}
	if !hasUA {
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	}
	start := time.Now()
	resp, err := client.Do(req)
	res.LatencyMs = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, batchProbeMaxBodyReadBytes))
	var drained int64
	if len(bodyBytes) == batchProbeMaxBodyReadBytes && resp.StatusCode >= 200 && resp.StatusCode < 400 && isTextLikeContentType(resp.Header.Get("Content-Type"), item.URL) {
		// Drain remaining text/JS/JSON/sourcemap bytes up to a safe cap so the
		// MITM recording proxy captures complete files instead of closing mid-stream
		// with capture_truncated=true.
		drained, _ = io.CopyN(io.Discard, resp.Body, batchProbeProxyDrainMaxBytes)
	}
	res.Status = resp.StatusCode
	res.Length = len(bodyBytes) + int(drained)
	res.ContentType = resp.Header.Get("Content-Type")
	res.Location = resp.Header.Get("Location")
	sum := sha256.Sum256(bodyBytes)
	res.BodySHA256 = hex.EncodeToString(sum[:8])
	res.rawBody = string(bodyBytes)
	res.simHash = bodySimHash(res.rawBody, item.Payload)
	return res
}

func isTextLikeContentType(ct, rawURL string) bool {
	low := strings.ToLower(strings.TrimSpace(ct))
	if low == "" || strings.HasPrefix(low, "text/") ||
		strings.Contains(low, "json") || strings.Contains(low, "javascript") ||
		strings.Contains(low, "ecmascript") || strings.Contains(low, "xml") ||
		strings.Contains(low, "graphql") || strings.Contains(low, "sourcemap") {
		return true
	}
	u := strings.ToLower(rawURL)
	if idx := strings.IndexByte(u, '?'); idx >= 0 {
		u = u[:idx]
	}
	return strings.HasSuffix(u, ".js") || strings.HasSuffix(u, ".mjs") ||
		strings.HasSuffix(u, ".js.map") || strings.HasSuffix(u, ".map") ||
		strings.HasSuffix(u, ".json")
}

func classifyProbeOutlier(s *batchProbeSample, bl batchProbeBaseline, matchRe *regexp.Regexp) {
	if s.Error != "" {
		s.Outlier = true
		s.Reasons = append(s.Reasons, "request_error")
		return
	}
	if matchRe != nil {
		if m := matchRe.FindString(s.rawBody); m != "" {
			s.Outlier = true
			s.MatchedRegex = clipProbeText(m, 120)
			s.Reasons = append(s.Reasons, "match_regex")
		}
	}
	if m := reProbeErrSig.FindString(s.rawBody); m != "" {
		s.Outlier = true
		s.ErrorSig = clipProbeText(m, 120)
		s.Reasons = append(s.Reasons, "error_signature")
	}
	if bl.Samples > 0 {
		statusMatched := false
		for _, st := range bl.Statuses {
			if st == s.Status {
				statusMatched = true
				break
			}
		}
		if !statusMatched {
			s.Outlier = true
			s.Reasons = append(s.Reasons, "status_diff")
		}
		minDist := 64
		for _, bh := range bl.SimHashes {
			if d := bits.OnesCount64(s.simHash ^ bh); d < minDist {
				minDist = d
			}
		}
		s.SimHashDist = minDist
		if minDist > batchProbeSimHashThreshold {
			s.Outlier = true
			s.Reasons = append(s.Reasons, "body_struct_diff")
		}
		lenDiff := s.Length - bl.MeanLength
		if lenDiff < 0 {
			lenDiff = -lenDiff
		}
		if lenDiff > bl.ToleranceByte && minDist > 1 {
			s.Outlier = true
			s.Reasons = append(s.Reasons, "length_diff")
		}
		latThreshold := math.Max(bl.MeanLatencyMs+3*bl.StdLatencyMs+1000, bl.MeanLatencyMs*3+500)
		if float64(s.LatencyMs) > latThreshold {
			s.Outlier = true
			s.Reasons = append(s.Reasons, "latency_spike")
		}
	} else {
		// No baseline requested: surface every response.
		s.Outlier = true
	}
	if s.Outlier {
		s.Excerpt = clipProbeText(s.rawBody, batchProbeExcerptRunes)
	}
}

func runTimingTest(ctx context.Context, client *http.Client, method string, headers map[string]string, controlURL, controlBody, delayURL, delayBody string, expectedMs, rounds int) (actool.Result, error) {
	type pairRow struct {
		Round         int    `json:"round"`
		ControlMs     int64  `json:"control_ms"`
		ControlStatus int    `json:"control_status"`
		ControlErr    string `json:"control_error,omitempty"`
		DelayMs       int64  `json:"delay_ms"`
		DelayStatus   int    `json:"delay_status"`
		DelayErr      string `json:"delay_error,omitempty"`
		DeltaMs       int64  `json:"delta_ms"`
	}
	rows := make([]pairRow, 0, rounds)
	var ctrlVals, delayVals []float64
	var ctrlMax, delayMin int64
	delayMin = math.MaxInt64
	allValid := true

	for i := 1; i <= rounds; i++ {
		cRes := execSingleProbe(ctx, client, batchProbeRequestItem{
			ID: fmt.Sprintf("ctrl-%d", i), Method: method, URL: controlURL, Headers: headers, Body: controlBody,
		})
		dRes := execSingleProbe(ctx, client, batchProbeRequestItem{
			ID: fmt.Sprintf("delay-%d", i), Method: method, URL: delayURL, Headers: headers, Body: delayBody,
		})
		rows = append(rows, pairRow{
			Round:         i,
			ControlMs:     cRes.LatencyMs,
			ControlStatus: cRes.Status,
			ControlErr:    cRes.Error,
			DelayMs:       dRes.LatencyMs,
			DelayStatus:   dRes.Status,
			DelayErr:      dRes.Error,
			DeltaMs:       dRes.LatencyMs - cRes.LatencyMs,
		})
		if cRes.Error != "" || dRes.Error != "" {
			allValid = false
			continue
		}
		ctrlVals = append(ctrlVals, float64(cRes.LatencyMs))
		delayVals = append(delayVals, float64(dRes.LatencyMs))
		if cRes.LatencyMs > ctrlMax {
			ctrlMax = cRes.LatencyMs
		}
		if dRes.LatencyMs < delayMin {
			delayMin = dRes.LatencyMs
		}
	}

	ctrlMed := median(ctrlVals)
	delayMed := median(delayVals)
	deltaMed := delayMed - ctrlMed
	allDelayExceeded := allValid && len(delayVals) == rounds && float64(delayMin) >= float64(ctrlMax)+0.65*float64(expectedMs)
	consistent := allValid &&
		len(delayVals) == rounds &&
		deltaMed >= 0.70*float64(expectedMs) &&
		float64(delayMin) >= float64(ctrlMax)+500

	note := "未满足多轮交替统计一致性（可能为网络抖动、缓存或未触发真实延迟），不可据此判定时间盲注。"
	if consistent {
		note = "多轮交替采样满足统计显著时间差；请结合不同延迟值（如 2s/5s 线性比例对照）与正常上下文进一步复核。"
	}
	return jsonResult(map[string]any{
		"mode":                    "timing_test",
		"rounds":                  rounds,
		"expected_delay_ms":       expectedMs,
		"control_median_ms":       math.Round(ctrlMed*10) / 10,
		"delay_median_ms":         math.Round(delayMed*10) / 10,
		"median_delta_ms":         math.Round(deltaMed*10) / 10,
		"all_delay_exceeded":      allDelayExceeded,
		"statistically_consistent": consistent,
		"samples":                 rows,
		"note":                    note,
	})
}

func bodySimHash(body, probeToken string) uint64 {
	norm := body
	if len(probeToken) >= 3 {
		norm = strings.ReplaceAll(norm, probeToken, " ")
		if esc := url.QueryEscape(probeToken); esc != probeToken {
			norm = strings.ReplaceAll(norm, esc, " ")
		}
	}
	norm = reDynamicNoise.ReplaceAllString(norm, " ")
	tokens := reTokenSplit.FindAllString(strings.ToLower(norm), 512)
	if len(tokens) == 0 {
		return 0
	}
	var acc [64]int
	for _, tok := range tokens {
		h := fnv64a(tok)
		for bit := 0; bit < 64; bit++ {
			if (h>>uint(bit))&1 == 1 {
				acc[bit]++
			} else {
				acc[bit]--
			}
		}
	}
	var out uint64
	for bit := 0; bit < 64; bit++ {
		if acc[bit] > 0 {
			out |= 1 << uint(bit)
		}
	}
	return out
}

func fnv64a(s string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}

func meanStd(vals []float64) (float64, float64) {
	if len(vals) == 0 {
		return 0, 0
	}
	sum := 0.0
	for _, v := range vals {
		sum += v
	}
	mean := sum / float64(len(vals))
	if len(vals) == 1 {
		return mean, 0
	}
	varSq := 0.0
	for _, v := range vals {
		d := v - mean
		varSq += d * d
	}
	return mean, math.Sqrt(varSq / float64(len(vals)))
}

func median(vals []float64) float64 {
	if len(vals) == 0 {
		return 0
	}
	cp := append([]float64(nil), vals...)
	sort.Float64s(cp)
	mid := len(cp) / 2
	if len(cp)%2 == 1 {
		return cp[mid]
	}
	return (cp[mid-1] + cp[mid]) / 2
}

func clipProbeText(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}
