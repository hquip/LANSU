package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"lansu/db"
	"lansu/recon/discovery"
	actool "xbai/tool"
)

const (
	activeDiscoveryMaxRequests      = 200
	activeDiscoveryOPSECMaxRequests = 30
	activeDiscoveryDefaultRequests  = 60
	activeDiscoveryConcurrency      = 4
	activeDiscoveryTimeoutSec       = 6
	activeDiscoveryBaselineProbes   = 2
)

// guardDiscoveryRedirects re-applies the asset gate (and a same-host rule) to
// every redirect hop, so a followed 3xx can never carry discovery off-scope.
func guardDiscoveryRedirects(client *http.Client, follow bool, blockRules, allowRules []db.AssetInterceptRule) {
	if !follow {
		return
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		if len(via) > 0 && !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
			return http.ErrUseLastResponse
		}
		if checkBatchProbeURL(req.URL.String(), blockRules, allowRules) != nil {
			return http.ErrUseLastResponse
		}
		return nil
	}
}

// interestingStatus reports whether a probed path's status code is worth
// surfacing as discovered content (anything that is not a plain hard 404 / 0).
func interestingDiscoveryStatus(code int) bool {
	return code != 0 && code != 404
}

// activeDiscovery is a deterministic (non-LLM) active content & parameter
// discovery front-end. It reuses the same scope/asset gate (db.EvaluateAssetGate),
// WAF/rate-limit backoff (HostBackoffDelay), OPSEC clamps (OpsecEnabled) and
// read-only probe client as batch_probe, and feeds results straight into the
// task's endpoint assets via the same UpsertEndpoint path as import_api_contract —
// so the LLM does not burn tokens driving bash dir-busters or transcribing JS by
// hand. It only issues read-only GET requests and never delivers attack payloads.
func (t *ToolSet) activeDiscovery() actool.Tool {
	return writeTool(
		"active_discovery",
		"【确定性·非 LLM】主动内容与参数发现，省去逐条调 bash 爆破/抄录。只读探测（GET），绝不投递攻击载荷；每个 URL 都走资产闸门(EvaluateAssetGate)、复用 WAF/限流退避与 OPSEC 降速，发现结果直接登记进本任务 endpoint 资产（等价 import_api_contract）。\n"+
			"mode=content：用内置低噪词表对 base_url 做目录/文件爆破，并对 seed_paths 生成 .bak/.old/~ 等备份变体；先采样 Soft-404 基线，只回报偏离基线的命中路径并登记为待测 GET 端点。\n"+
			"mode=params：对 target_url 发一次只读 GET（或直接传 response_body 纯离线解析），从 HTML 表单/链接查询串、JS fetch/路由、JSON 键名提取参数名与隐藏端点，叠加常见参数字典，产出带位置(query/body)与类型的参数清单；表单/链接参数挂到其提交目标端点，字典参数仅作候选返回、不入库。",
		obj(map[string]any{
			"mode":     str("content（目录/文件/备份爆破）或 params（参数名与隐藏端点发现）"),
			"base_url": str("[content] 爆破根地址，如 https://127.0.0.1:8080/ 或带路径前缀 https://host/app/"),
			"seed_paths": map[string]any{
				"type":        "array",
				"items":       str("已知文件相对路径，用于生成备份变体，如 config.php"),
				"description": "[content] 为其生成 .bak/.old/~ 等备份变体的已知路径列表",
			},
			"include_dirs":     map[string]any{"type": "boolean", "description": "[content] 探测内置目录词表（默认 true）"},
			"include_files":    map[string]any{"type": "boolean", "description": "[content] 探测内置文件词表（默认 true）"},
			"include_backups":  map[string]any{"type": "boolean", "description": "[content] 探测 seed_paths 的备份变体（给了 seed_paths 时默认 true）"},
			"max_requests":     intp("[content] 请求预算上限（含 2 次 Soft-404 基线；3..200，默认 60；OPSEC 开启时≤30）"),
			"follow_redirects": map[string]any{"type": "boolean", "description": "是否跟随 3xx（默认 false；每一跳都重过资产闸门且仅限同主机）"},
			"target_url":       str("[params] 要抓取并解析的目标 URL（发一次只读 GET）"),
			"response_body":    str("[params] 已抓取的响应正文：给了就纯离线解析，不发请求"),
			"content_type":     str("[params] response_body 的 Content-Type（如 text/html、application/javascript、application/json）"),
			"use_dictionary":   map[string]any{"type": "boolean", "description": "[params] 是否叠加内置常见参数字典（默认 true）"},
			"register":         map[string]any{"type": "boolean", "description": "是否把发现登记进本任务 endpoint 资产（默认 true）"},
		}, "mode"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Mode            string   `json:"mode"`
				BaseURL         string   `json:"base_url"`
				SeedPaths       []string `json:"seed_paths"`
				IncludeDirs     *bool    `json:"include_dirs"`
				IncludeFiles    *bool    `json:"include_files"`
				IncludeBackups  *bool    `json:"include_backups"`
				MaxRequests     int      `json:"max_requests"`
				FollowRedirects bool     `json:"follow_redirects"`
				TargetURL       string   `json:"target_url"`
				ResponseBody    string   `json:"response_body"`
				ContentType     string   `json:"content_type"`
				UseDictionary   *bool    `json:"use_dictionary"`
				Register        *bool    `json:"register"`
			}
			if err := json.Unmarshal(raw, &args); err != nil {
				return actool.Errorf("无效 active_discovery 参数：" + err.Error()), nil
			}
			register := args.Register == nil || *args.Register
			if t.as == nil {
				register = false
			}

			blockRules, allowRules, gateErr := t.loadBatchProbeGateRules()
			if gateErr != nil {
				return actool.Errorf("读取资产拦截规则失败，拒绝执行发现：" + gateErr.Error()), nil
			}

			switch strings.ToLower(strings.TrimSpace(args.Mode)) {
			case "content":
				return t.discoverContent(ctx, args, blockRules, allowRules, register)
			case "params":
				return t.discoverParams(ctx, args, blockRules, allowRules, register)
			default:
				return actool.Errorf("未知 mode：" + args.Mode + "（仅支持 content 或 params）"), nil
			}
		},
	)
}

func (t *ToolSet) discoverContent(ctx context.Context, args struct {
	Mode            string   `json:"mode"`
	BaseURL         string   `json:"base_url"`
	SeedPaths       []string `json:"seed_paths"`
	IncludeDirs     *bool    `json:"include_dirs"`
	IncludeFiles    *bool    `json:"include_files"`
	IncludeBackups  *bool    `json:"include_backups"`
	MaxRequests     int      `json:"max_requests"`
	FollowRedirects bool     `json:"follow_redirects"`
	TargetURL       string   `json:"target_url"`
	ResponseBody    string   `json:"response_body"`
	ContentType     string   `json:"content_type"`
	UseDictionary   *bool    `json:"use_dictionary"`
	Register        *bool    `json:"register"`
}, blockRules, allowRules []db.AssetInterceptRule, register bool) (actool.Result, error) {
	root := strings.TrimSpace(args.BaseURL)
	if root == "" {
		return actool.Errorf("content 模式必须提供 base_url"), nil
	}
	pu, err := url.Parse(root)
	if err != nil || pu.Host == "" || (pu.Scheme != "http" && pu.Scheme != "https") {
		return actool.Errorf("无效 base_url（需 http/https 且含主机名）：" + root), nil
	}
	pu.RawQuery = ""
	pu.Fragment = ""
	root = pu.String()
	if !strings.HasSuffix(root, "/") {
		root += "/"
	}

	includeDirs := args.IncludeDirs == nil || *args.IncludeDirs
	includeFiles := args.IncludeFiles == nil || *args.IncludeFiles
	includeBackups := len(args.SeedPaths) > 0
	if args.IncludeBackups != nil {
		includeBackups = *args.IncludeBackups
	}

	maxReq := args.MaxRequests
	if maxReq <= 0 {
		maxReq = activeDiscoveryDefaultRequests
	}
	if maxReq > activeDiscoveryMaxRequests {
		maxReq = activeDiscoveryMaxRequests
	}
	conc := activeDiscoveryConcurrency
	opsec := OpsecEnabled != nil && OpsecEnabled()
	if opsec {
		if maxReq > activeDiscoveryOPSECMaxRequests {
			maxReq = activeDiscoveryOPSECMaxRequests
		}
		conc = 1
	}

	// Baseline probes count against the same request budget and are never
	// skipped: without them every response would be reported as an outlier.
	baselineN := activeDiscoveryBaselineProbes
	if maxReq < baselineN+1 {
		return actool.Errorf(fmt.Sprintf("content 模式 max_requests 至少为 %d（含 %d 次 Soft-404 基线）", baselineN+1, baselineN)), nil
	}
	cands := discovery.CandidatePaths(args.SeedPaths, includeDirs, includeFiles, includeBackups, maxReq-baselineN)
	if len(cands) == 0 {
		return actool.Errorf("没有候选路径（检查 include_dirs/include_files/include_backups 与 seed_paths）"), nil
	}

	kindByURL := map[string]string{}
	var items []batchProbeRequestItem
	var blocked []string
	for _, c := range cands {
		candURL := root + strings.TrimLeft(c.Path, "/")
		if err := checkBatchProbeURL(candURL, blockRules, allowRules); err != nil {
			if len(blocked) < 10 {
				blocked = append(blocked, err.Error())
			}
			continue
		}
		kindByURL[candURL] = c.Kind
		items = append(items, batchProbeRequestItem{ID: c.Path, Method: http.MethodGet, URL: candURL})
	}
	if len(items) == 0 {
		return actool.Errorf("所有候选路径均未通过资产闸门/范围校验（content 发现在授权资产内进行）"), nil
	}

	backoffApplied := false
	var backoffWaitedMs int64
	if HostBackoffDelay != nil {
		if delay := HostBackoffDelay(pu.Hostname()); delay > 0 {
			backoffApplied = true
			conc = 1
			wait := delay
			if wait > 10*time.Second {
				wait = 10 * time.Second
			}
			backoffWaitedMs = wait.Milliseconds()
			select {
			case <-ctx.Done():
				return actool.Errorf("主机风控退避等待期间任务已取消"), nil
			case <-time.After(wait):
			}
		}
	}

	client, err := buildBatchProbeHTTPClient(t.proxyAddr, t.proxyCACert, time.Duration(activeDiscoveryTimeoutSec)*time.Second, args.FollowRedirects)
	if err != nil {
		return actool.Errorf("初始化探测 HTTP 客户端失败：" + err.Error()), nil
	}
	guardDiscoveryRedirects(client, args.FollowRedirects, blockRules, allowRules)

	// Soft-404 / normal baseline over random non-existent sibling paths.
	baseline := collectMatrixBaseline(ctx, client, http.MethodGet, "", nil, "", false, items, baselineN, blockRules, allowRules)

	results := runDiscoveryProbes(ctx, client, items, conc, opsec)

	type foundOut struct {
		Method   string   `json:"method"`
		URL      string   `json:"url"`
		Kind     string   `json:"kind"`
		Status   int      `json:"status"`
		Length   int      `json:"length"`
		Reasons  []string `json:"reasons,omitempty"`
		Location string   `json:"location,omitempty"`
	}
	var found []foundOut
	registered := 0
	var regErrs []string
	for i := range results {
		classifyProbeOutlier(&results[i], baseline, nil)
		s := results[i]
		if s.Error != "" || !s.Outlier || !interestingDiscoveryStatus(s.Status) {
			continue
		}
		found = append(found, foundOut{
			Method: s.Method, URL: s.URL, Kind: kindByURL[s.URL],
			Status: s.Status, Length: s.Length, Reasons: s.Reasons, Location: s.Location,
		})
		if register {
			if _, rerr := t.registerDiscoveredEndpoint(s.URL, http.MethodGet, nil, blockRules, allowRules, "active_discovery 目录/文件发现"); rerr != nil {
				if len(regErrs) < 10 {
					regErrs = append(regErrs, fmt.Sprintf("%s: %s", s.URL, rerr.Error()))
				}
			} else {
				registered++
			}
		}
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].URL < found[j].URL })

	out := map[string]any{
		"mode":              "content",
		"probed":            len(items),
		"candidates":        len(cands),
		"gate_blocked":      len(cands) - len(items),
		"found_count":       len(found),
		"registered":        registered,
		"opsec_clamped":     opsec,
		"backoff_applied":   backoffApplied,
		"backoff_waited_ms": backoffWaitedMs,
		"proxy_active":      strings.TrimSpace(t.proxyAddr) != "",
		"baseline":          baseline,
		"found":             found,
	}
	if len(regErrs) > 0 {
		out["register_errors"] = regErrs
	}
	if len(blocked) > 0 {
		out["gate_block_examples"] = blocked
	}
	return jsonResult(out)
}

func (t *ToolSet) discoverParams(ctx context.Context, args struct {
	Mode            string   `json:"mode"`
	BaseURL         string   `json:"base_url"`
	SeedPaths       []string `json:"seed_paths"`
	IncludeDirs     *bool    `json:"include_dirs"`
	IncludeFiles    *bool    `json:"include_files"`
	IncludeBackups  *bool    `json:"include_backups"`
	MaxRequests     int      `json:"max_requests"`
	FollowRedirects bool     `json:"follow_redirects"`
	TargetURL       string   `json:"target_url"`
	ResponseBody    string   `json:"response_body"`
	ContentType     string   `json:"content_type"`
	UseDictionary   *bool    `json:"use_dictionary"`
	Register        *bool    `json:"register"`
}, blockRules, allowRules []db.AssetInterceptRule, register bool) (actool.Result, error) {
	useDict := args.UseDictionary == nil || *args.UseDictionary
	body := args.ResponseBody
	contentType := args.ContentType
	base := strings.TrimSpace(args.BaseURL)
	target := strings.TrimSpace(args.TargetURL)
	fetched := false
	status := 0

	if body == "" {
		if target == "" {
			return actool.Errorf("params 模式需提供 target_url（抓取解析）或 response_body（离线解析）"), nil
		}
		if err := checkBatchProbeURL(target, blockRules, allowRules); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if HostBackoffDelay != nil {
			if u, uerr := url.Parse(target); uerr == nil {
				if delay := HostBackoffDelay(u.Hostname()); delay > 0 {
					wait := delay
					if wait > 10*time.Second {
						wait = 10 * time.Second
					}
					select {
					case <-ctx.Done():
						return actool.Errorf("主机风控退避等待期间任务已取消"), nil
					case <-time.After(wait):
					}
				}
			}
		}
		client, err := buildBatchProbeHTTPClient(t.proxyAddr, t.proxyCACert, time.Duration(activeDiscoveryTimeoutSec)*time.Second, args.FollowRedirects)
		if err != nil {
			return actool.Errorf("初始化探测 HTTP 客户端失败：" + err.Error()), nil
		}
		guardDiscoveryRedirects(client, args.FollowRedirects, blockRules, allowRules)
		sample := execSingleProbe(ctx, client, batchProbeRequestItem{ID: "fetch", Method: http.MethodGet, URL: target})
		if sample.Error != "" {
			return actool.Errorf("抓取 target_url 失败：" + sample.Error), nil
		}
		fetched = true
		status = sample.Status
		body = sample.rawBody
		contentType = sample.ContentType
		if base == "" {
			base = target
		}
	}
	if base == "" {
		base = target
	}

	params := discovery.ExtractParams(body, contentType)
	if useDict {
		seen := map[string]bool{}
		for _, p := range params {
			seen[p.Location+"\x00"+p.Name] = true
		}
		for _, p := range discovery.DictionaryParams() {
			if !seen[p.Location+"\x00"+p.Name] {
				params = append(params, p)
			}
		}
	}

	var endpoints []discovery.Endpoint
	if base != "" {
		endpoints = discovery.ExtractEndpoints(body, contentType, base)
	}

	registeredEndpoints := 0
	registeredParams := 0
	var regErrs []string
	if register {
		// Attach discovered params to the fetched/target endpoint itself.
		// Only params observed on the target URL itself are stored on its record;
		// form/link params are stored on the endpoints they submit to, and
		// dictionary names stay unstored suggestions so they never shadow real types.
		if target != "" {
			own := discovery.QueryParams(target)
			if _, rerr := t.registerDiscoveredEndpoint(target, http.MethodGet, discoveryParamMaps(own), blockRules, allowRules, "active_discovery 参数发现"); rerr == nil {
				registeredParams = len(own)
			} else if len(regErrs) < 10 {
				regErrs = append(regErrs, fmt.Sprintf("%s: %s", target, rerr.Error()))
			}
		}
		for _, ep := range endpoints {
			if _, rerr := t.registerDiscoveredEndpoint(ep.URL, ep.Method, discoveryParamMaps(ep.Params), blockRules, allowRules, "active_discovery 隐藏端点发现"); rerr != nil {
				if len(regErrs) < 10 {
					regErrs = append(regErrs, fmt.Sprintf("%s %s: %s", ep.Method, ep.URL, rerr.Error()))
				}
				continue
			}
			registeredEndpoints++
		}
	}

	epPreview := make([]map[string]any, 0, len(endpoints))
	for i, ep := range endpoints {
		if i >= 50 {
			break
		}
		epPreview = append(epPreview, map[string]any{"method": ep.Method, "url": ep.URL, "params": len(ep.Params)})
	}

	out := map[string]any{
		"mode":                 "params",
		"fetched":              fetched,
		"status":               status,
		"params_count":         len(params),
		"endpoints_count":      len(endpoints),
		"registered_params":    registeredParams,
		"registered_endpoints": registeredEndpoints,
		"params":               params,
		"endpoints":            epPreview,
	}
	if len(regErrs) > 0 {
		out["register_errors"] = regErrs
	}
	return jsonResult(out)
}

// runDiscoveryProbes executes GET probes concurrently with bounded workers,
// honoring OPSEC pacing and context cancellation. It mirrors batch_probe's
// matrix execution loop but issues only the caller-built read-only items.
func runDiscoveryProbes(ctx context.Context, client *http.Client, items []batchProbeRequestItem, conc int, opsec bool) []batchProbeSample {
	results := make([]batchProbeSample, len(items))
	if conc <= 0 {
		conc = 1
	}
	sem := make(chan struct{}, conc)
	done := make(chan int, len(items))
	for i, item := range items {
		go func(idx int, reqItem batchProbeRequestItem) {
			defer func() { done <- idx }()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[idx] = batchProbeSample{ID: reqItem.ID, Method: reqItem.Method, URL: reqItem.URL, Error: ctx.Err().Error()}
				return
			}
			if opsec {
				select {
				case <-ctx.Done():
				case <-time.After(200 * time.Millisecond):
				}
			}
			results[idx] = execSingleProbe(ctx, client, reqItem)
		}(i, item)
	}
	for range items {
		<-done
	}
	return results
}

// registerDiscoveredEndpoint upserts a discovered endpoint into the task's
// endpoint assets, applying the asset gate and recording agent provenance and
// auto-scope exactly like import_api_contract.
func (t *ToolSet) registerDiscoveredEndpoint(rawURL, method string, params []map[string]any, blockRules, allowRules []db.AssetInterceptRule, summary string) (int64, error) {
	domains, ips, urls := assetInterceptCandidates(assetInputItem{URL: rawURL})
	if d := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
		return 0, fmt.Errorf("资产闸门拒绝：%s", d.Reason)
	}
	id, err := t.as.UpsertEndpoint(db.UpsertEndpointReq{
		URL:    rawURL,
		Method: method,
		Params: params,
		TaskID: t.taskID,
	})
	if err != nil {
		return 0, err
	}
	t.writes.Assets++
	t.anchorOwner(id)
	if t.taskID > 0 {
		var sourceNodeID *int64
		if t.ownerNode > 0 {
			nodeID := t.ownerNode
			sourceNodeID = &nodeID
		}
		if t.ownerNode > 0 {
			summary = fmt.Sprintf("Worker 意图 #%d %s", t.ownerNode, summary)
		}
		_ = t.as.SetTaskAssetSource(t.taskID, id, "agent", summary, sourceNodeID)
		_ = t.as.AddAutoScope(t.taskID, "endpoint", "", rawURL, "")
	}
	return id, nil
}

// discoveryParamMaps flattens discovery.Param values into the location/name/
// type maps UpsertEndpoint stores and merges.
func discoveryParamMaps(params []discovery.Param) []map[string]any {
	if len(params) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(params))
	for _, p := range params {
		m := map[string]any{"location": p.Location, "name": p.Name, "type": p.Type}
		if p.Source != "" {
			m["discovery_source"] = p.Source
		}
		out = append(out, m)
	}
	return out
}
