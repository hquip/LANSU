package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"lansu/agent"
	"lansu/db"
	authstate "lansu/identity"
	"lansu/traffic"
	actool "xbai/tool"
)

const (
	authDiffDefaultMaxEndpoints = 20
	authDiffHardMaxEndpoints    = 25
	authDiffOPSECMaxEndpoints   = 8
	authDiffMaxBodyBytes        = 256 << 10
)

var (
	reStaticAssetExt = regexp.MustCompile(`(?i)\.(?:js|mjs|cjs|css|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|otf|mp4|webm|mp3|pdf|zip|gz)$`)
	reUnsafeReadPath = regexp.MustCompile(`(?i)/(?:logout|signout|sign-out|log-out|revoke|delete|remove|destroy|drop|cancel|pay|payment|checkout|transfer|withdraw|submit|approve|reject|reset|disable|enable|close|archive)(?:/|$|\?)`)
	reSignatureParam = regexp.MustCompile(`(?i)(?:^|[_-])(sign|signature|sig|hmac|x-sign|x-signature|x-hmac|x-auth-sign|x-nonce|nonce|x-timestamp|x-req-sign)$`)
	reObjectIDHint   = regexp.MustCompile(`(?i)(?:/\d{2,}(?:/|$)|/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:/|$)|[?&](?:id|uid|user_?id|order_?id|account_?id|doc_?id|file_?id|item_?id|tenant_?id|org_?id|record_?id)=)`)
	reDiffNoiseText  = regexp.MustCompile(`(?i)(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b|\b1[67]\d{8,11}\b)`)
	reDiffTokens     = regexp.MustCompile(`[a-zA-Z0-9_\p{Han}]{2,}`)
	reErrorEnvelope  = regexp.MustCompile(`(?i)(?:unauthorized|forbidden|access denied|permission denied|not authorized|invalid token|token expired|please login|login required|未登录|无权限|权限不足|禁止访问|认证失败|身份失效)`)
	rePrivateKeyHint = regexp.MustCompile(`(?i)(?:email|phone|mobile|tel|id_?card|ssn|address|order|amount|balance|salary|price|total|user_?id|owner|account|username|real_?name|member|customer|invoice|contract|secret|api_?key|private|profile|records|items|users|orders)`)
	reVolatileKey    = regexp.MustCompile(`(?i)^(?:timestamp|ts|time|server_?time|now|request_?id|req_?id|trace_?id|span_?id|nonce|csrf|csrf_?token|expires?_?at|expires?_?in|etag)$`)
)

// AuthDiffCandidate describes one read-only GET endpoint discovered from Capx
// traffic or provided explicitly by the caller.
type AuthDiffCandidate struct {
	URL               string `json:"url"`
	URLTemplate       string `json:"url_template,omitempty"`
	TrafficID         string `json:"traffic_id,omitempty"`
	HasObjectID       bool   `json:"has_object_id"`
	SignatureRequired bool   `json:"signature_required,omitempty"`
	SignatureReason   string `json:"signature_reason,omitempty"`
	SkipReason        string `json:"skip_reason,omitempty"`
}

// AuthDiffRequest configures one read-only multi-identity differential run.
type AuthDiffRequest struct {
	BaselineProfileID string   `json:"baseline_profile_id"`
	CompareProfileIDs []string `json:"compare_profile_ids"`
	IncludeAnonymous  *bool    `json:"include_anonymous,omitempty"`
	URLs              []string `json:"urls,omitempty"`
	PathPrefix        string   `json:"path_prefix,omitempty"`
	MaxEndpoints      int      `json:"max_endpoints,omitempty"`
	WriteFacts        *bool    `json:"write_facts,omitempty"`
}

// AuthDiffCell records one identity's response summary on a candidate endpoint.
type AuthDiffCell struct {
	IdentityID  string   `json:"identity_id"` // profile_id or "anonymous"
	Label       string   `json:"label"`
	Subject     string   `json:"subject,omitempty"`
	Role        string   `json:"role,omitempty"`
	Status      int      `json:"status"`
	Length      int      `json:"length"`
	IsErrorBody bool     `json:"is_error_body,omitempty"`
	Similarity  float64  `json:"similarity"`
	BodyHash    string   `json:"body_hash,omitempty"`
	Excerpt     string   `json:"excerpt,omitempty"`
	Error       string   `json:"error,omitempty"`
	SharedKeys  []string `json:"shared_keys,omitempty"`
}

// AuthDiffEndpointResult holds the complete multi-identity comparison on one URL.
type AuthDiffEndpointResult struct {
	URL               string         `json:"url"`
	TrafficID         string         `json:"traffic_id,omitempty"`
	HasObjectID       bool           `json:"has_object_id"`
	Verdict           string         `json:"verdict"` // idor_suspected | unauth_access | privilege_leak_suspected | partial_leak_suspected | public_or_identical | properly_blocked | signature_required | baseline_failed | skipped
	Severity          string         `json:"severity"` // high | medium | info | safe
	Reason            string         `json:"reason"`
	SuspectIdentities []string       `json:"suspect_identities,omitempty"`
	Baseline          *AuthDiffCell  `json:"baseline,omitempty"`
	Anonymous         *AuthDiffCell  `json:"anonymous,omitempty"`
	Compares          []AuthDiffCell `json:"compares,omitempty"`
	FactID            int64          `json:"fact_id,omitempty"`
}

// AuthDiffRunReport summarizes a completed read-only differential scan.
type AuthDiffRunReport struct {
	TaskID               int64                    `json:"task_id"`
	Origin               string                   `json:"origin"`
	Baseline             map[string]any           `json:"baseline_identity"`
	Compares             []map[string]any         `json:"compare_identities"`
	IncludeAnonymous     bool                     `json:"include_anonymous"`
	OPSECClamped         bool                     `json:"opsec_clamped"`
	TotalCandidates      int                      `json:"total_candidates"`
	TestedCount          int                      `json:"tested_count"`
	AnomaliesCount       int                      `json:"anomalies_count"`
	SignatureSkipped     int                      `json:"signature_skipped"`
	FactsWritten         []int64                  `json:"facts_written,omitempty"`
	Results              []AuthDiffEndpointResult `json:"results"`
	Note                 string                   `json:"note"`
}

// seedAuthDiffToolBindings binds auth_diff_readonly for existing installations
// without overriding later user edits.
func (s *Server) seedAuthDiffToolBindings() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const key = "auth_diff_readonly_tool_binding_v1"
	if s.m.pg.GetBool(key, false) {
		return
	}
	for _, ak := range []string{"worker", "pentest", "mainagent", "auth_logic_tester", "planner"} {
		_ = s.m.pg.AddAgentToToolBinding(ak, []string{"auth_diff_readonly"})
	}
	_ = s.m.pg.SetBool(key, true)
}

func (s *Server) authDiffReadonlyTool() actool.Tool {
	return wrTool(
		"auth_diff_readonly",
		"Capx + Identity 只读多身份自动差分越权引擎（零 Token 纯 Go 确定性重放）：\n"+
			"- 仅执行安全 GET 只读接口（自动排除静态资源、注销/删除/支付等写路径，带动态签名参数的接口自动标 signature_required 跳过不盲撞）；\n"+
			"- 省略 urls 时自动从 Capx 抓包流量采集同源 GET 接口；按基准身份 A、对比身份 B/低权、匿名态并发/隔离重放并计算清洗后 JSON 结构 Diff；\n"+
			"- 所有响应自动脱敏（绝不泄露 Cookie/Token），检出的高可疑 IDOR/未授权/垂直越权默认自动写成 Fact(confidence=inferred) 推上任务黑板（不绕过独立复核门禁）。",
		objSchema(map[string]any{
			"baseline_profile_id": strParam("基准已验证身份引用（如账号 A 或高权账号）"),
			"compare_profile_ids": map[string]any{"type": "array", "items": strParam("对比已验证身份引用（须为与基准不同的实际账号）"), "description": "可选：同级或低权对比身份引用列表"},
			"include_anonymous":   map[string]any{"type": "boolean", "description": "是否包含空凭据匿名对照，默认 true"},
			"urls":                map[string]any{"type": "array", "maxItems": authDiffHardMaxEndpoints, "items": strParam("显式同源 GET URL"), "description": "可选：显式指定待差分 GET URL；省略时自动从 Capx 同源抓包采集"},
			"path_prefix":         strParam("可选：仅筛选指定路径前缀的抓包接口（如 /api/）"),
			"max_endpoints":       map[string]any{"type": "integer", "description": "最大测试端点数（默认 20，上限 25；OPSEC 开启上限 8）"},
			"write_facts":         map[string]any{"type": "boolean", "description": "是否将高可疑越权/未授权异常自动写入任务黑板 Fact（默认 true）"},
		}, "baseline_profile_id"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			taskID, err := s.identityTask(ctx, true)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var req AuthDiffRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf("无效 auth_diff_readonly 参数：" + err.Error()), nil
			}
			intentID := agent.RunInfoFrom(ctx).IntentID
			report, err := s.runAuthDiff(ctx, taskID, intentID, req)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(report)
		},
	)
}

// ── HTTP API Handlers ───────────────────────────────────────────────────────

func (s *Server) authDiffCandidatesAPI(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "任务ID无效")
		return
	}
	profileID := strings.TrimSpace(r.URL.Query().Get("baseline_profile_id"))
	pathPrefix := strings.TrimSpace(r.URL.Query().Get("path_prefix"))
	maxN, _ := strconv.Atoi(r.URL.Query().Get("max"))
	if maxN <= 0 || maxN > 100 {
		maxN = 40
	}
	origin := strings.TrimSpace(r.URL.Query().Get("origin"))
	if origin == "" && profileID != "" {
		profiles, err := s.identityStore().List(r.Context(), taskID)
		if err == nil {
			for _, p := range profiles {
				if p.ID == profileID {
					origin = p.Origin
					break
				}
			}
		}
	}
	if origin == "" {
		writeErr(w, 400, "请提供 baseline_profile_id 或 origin")
		return
	}
	candidates, err := s.harvestReadonlyDiffCandidates(origin, pathPrefix, maxN)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"origin":     origin,
		"candidates": candidates,
		"total":      len(candidates),
	})
}

func (s *Server) authDiffRunAPI(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "任务ID无效")
		return
	}
	if err := s.captureTaskWritable(taskID); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 256<<10)
	var req AuthDiffRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	report, err := s.runAuthDiff(r.Context(), taskID, 0, req)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, report)
}

// ── Core Read-Only Differential Engine ──────────────────────────────────────

func (s *Server) runAuthDiff(ctx context.Context, taskID, intentID int64, req AuthDiffRequest) (*AuthDiffRunReport, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, errors.New("服务尚未就绪")
	}
	baseID := strings.TrimSpace(req.BaselineProfileID)
	if baseID == "" {
		return nil, errors.New("必须指定 baseline_profile_id")
	}
	includeAnon := true
	if req.IncludeAnonymous != nil {
		includeAnon = *req.IncludeAnonymous
	}
	writeFacts := true
	if req.WriteFacts != nil {
		writeFacts = *req.WriteFacts
	}
	store := s.identityStore(ctx)

	// 1. Validate baseline & compare identities (verified, same origin, distinct real subjects).
	baseMeta, _, err := store.Load(ctx, taskID, baseID)
	if err != nil {
		return nil, errors.New("基准身份不可用，请先确认该身份属于当前任务")
	}
	if baseMeta.State != "verified" || time.Now().After(baseMeta.ValidUntil) {
		return nil, fmt.Errorf("基准身份 %s (%s) 未验证或已过期，请先调用 auth_verify_identity", baseMeta.Label, baseMeta.ID)
	}
	origin := strings.TrimRight(strings.TrimSpace(baseMeta.Origin), "/")
	if origin == "" {
		return nil, errors.New("基准身份缺少 origin")
	}

	seenSubjects := map[string]string{baseMeta.Subject: baseMeta.Label}
	seenIDs := map[string]bool{baseMeta.ID: true}
	var compareProfiles []authstate.Profile
	for _, cid := range req.CompareProfileIDs {
		cid = strings.TrimSpace(cid)
		if cid == "" || seenIDs[cid] {
			continue
		}
		cp, _, cerr := store.Load(ctx, taskID, cid)
		if cerr != nil {
			return nil, fmt.Errorf("对比身份 %s 不可用", cid)
		}
		if cp.State != "verified" || time.Now().After(cp.ValidUntil) {
			return nil, fmt.Errorf("对比身份 %s (%s) 未验证或已过期，请先校验", cp.Label, cp.ID)
		}
		if !strings.EqualFold(strings.TrimRight(cp.Origin, "/"), origin) {
			return nil, fmt.Errorf("对比身份 %s 的源(%s)与基准身份(%s)不同", cp.Label, cp.Origin, origin)
		}
		if prev, dup := seenSubjects[cp.Subject]; dup {
			return nil, fmt.Errorf("对比身份 %s 与 %s 实际账号相同（%s），不能当作双账号越权对照", cp.Label, prev, cp.Subject)
		}
		seenSubjects[cp.Subject] = cp.Label
		seenIDs[cp.ID] = true
		compareProfiles = append(compareProfiles, cp)
	}
	if !includeAnon && len(compareProfiles) == 0 {
		return nil, errors.New("请至少提供一个不同的 compare_profile_id 或开启 include_anonymous")
	}

	opsec := agent.OpsecEnabled != nil && agent.OpsecEnabled()
	maxEndpoints := req.MaxEndpoints
	if maxEndpoints <= 0 {
		maxEndpoints = authDiffDefaultMaxEndpoints
	}
	if maxEndpoints > authDiffHardMaxEndpoints {
		maxEndpoints = authDiffHardMaxEndpoints
	}
	if opsec && maxEndpoints > authDiffOPSECMaxEndpoints {
		maxEndpoints = authDiffOPSECMaxEndpoints
	}

	// 2. Load asset intercept gate rules (global + task block/allow).
	var blockRules, allowRules []db.AssetInterceptRule
	if as := s.m.Assets(); as != nil {
		var rerr error
		blockRules, rerr = as.ListAssetInterceptRules()
		if rerr != nil {
			return nil, fmt.Errorf("读取资产拦截规则失败: %w", rerr)
		}
		tb, ta, terr := as.TaskInterceptRulesSplit(taskID)
		if terr != nil {
			return nil, fmt.Errorf("读取任务拦截规则失败: %w", terr)
		}
		blockRules = append(blockRules, tb...)
		allowRules = ta
	}

	// 3. Assemble candidate GET endpoints (explicit URLs OR auto-harvest from Capx traffic).
	var candidates []AuthDiffCandidate
	if len(req.URLs) > 0 {
		seenURL := map[string]bool{}
		for _, raw := range req.URLs {
			raw = strings.TrimSpace(raw)
			if raw == "" || seenURL[raw] {
				continue
			}
			seenURL[raw] = true
			candidates = append(candidates, inspectCandidateURL(raw, "", "", ""))
			if len(candidates) >= maxEndpoints {
				break
			}
		}
	} else {
		var herr error
		candidates, herr = s.harvestReadonlyDiffCandidates(origin, req.PathPrefix, maxEndpoints)
		if herr != nil {
			return nil, herr
		}
	}

	// Build isolated zero-credential client for anonymous control using the same transport.
	anonClient := &http.Client{
		Timeout: 15 * time.Second,
		Jar:     nil,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if store.Client != nil {
		anonClient.Transport = store.Client.Transport
	}

	report := &AuthDiffRunReport{
		TaskID:           taskID,
		Origin:           origin,
		Baseline:         map[string]any{"profile_id": baseMeta.ID, "label": baseMeta.Label, "subject": baseMeta.Subject, "role": baseMeta.Role},
		Compares:         make([]map[string]any, 0, len(compareProfiles)),
		IncludeAnonymous: includeAnon,
		OPSECClamped:     opsec,
		TotalCandidates:  len(candidates),
		Results:          make([]AuthDiffEndpointResult, 0, len(candidates)),
		Note:             "本结果仅基于安全只读 GET 差分信号自动生成，异常项以 inferred 事实写入黑板供 Agent 深度核实与独立复核，不自动确认漏洞。",
	}
	for _, cp := range compareProfiles {
		report.Compares = append(report.Compares, map[string]any{"profile_id": cp.ID, "label": cp.Label, "subject": cp.Subject, "role": cp.Role})
	}

	var taskObj *Task
	if t, ok := s.m.Task(strconv.FormatInt(taskID, 10)); ok {
		taskObj = t
	}

	// 4. Execute safe deterministic matrix for each candidate URL.
	for idx, cand := range candidates {
		if ctx.Err() != nil {
			break
		}
		if cand.SignatureRequired {
			report.SignatureSkipped++
			report.Results = append(report.Results, AuthDiffEndpointResult{
				URL:         cand.URL,
				TrafficID:   cand.TrafficID,
				HasObjectID: cand.HasObjectID,
				Verdict:     "signature_required",
				Severity:    "info",
				Reason:      cand.SignatureReason + "（已跳过盲重放，建议交 js_analyst / 浏览器 Hook 处理签名）",
			})
			continue
		}
		if cand.SkipReason != "" {
			report.Results = append(report.Results, AuthDiffEndpointResult{
				URL:         cand.URL,
				TrafficID:   cand.TrafficID,
				HasObjectID: cand.HasObjectID,
				Verdict:     "skipped",
				Severity:    "safe",
				Reason:      cand.SkipReason,
			})
			continue
		}
		if !sameOriginURL(cand.URL, origin) {
			report.Results = append(report.Results, AuthDiffEndpointResult{
				URL:      cand.URL,
				Verdict:  "skipped",
				Severity: "safe",
				Reason:   "与基准身份不同源，拒绝跨源注入身份凭据",
			})
			continue
		}
		if err := checkURLAssetGate(cand.URL, blockRules, allowRules); err != nil {
			report.Results = append(report.Results, AuthDiffEndpointResult{
				URL:      cand.URL,
				Verdict:  "skipped",
				Severity: "safe",
				Reason:   err.Error(),
			})
			continue
		}
		if opsec && idx > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(200 * time.Millisecond):
			}
			if ctx.Err() != nil {
				break
			}
		}
		if s.defenseGuard != nil {
			if pu, perr := url.Parse(cand.URL); perr == nil && pu.Hostname() != "" {
				if waitDur := s.defenseGuard.HostCooldownRemaining(pu.Hostname()); waitDur > 0 {
					if waitDur > 10*time.Second {
						waitDur = 10 * time.Second
					}
					select {
					case <-ctx.Done():
					case <-time.After(waitDur):
					}
					if ctx.Err() != nil {
						break
					}
				}
			}
		}

		report.TestedCount++

		// 4a. Baseline identity request
		baseResp, baseErr := store.Request(ctx, taskID, baseMeta.ID, "GET", cand.URL, nil, nil)
		baseSnap := buildDiffSnapshot(baseMeta.ID, baseMeta.Label, baseMeta.Subject, baseMeta.Role, baseResp, baseErr)
		if baseErr != nil || baseSnap.cell.Status < 200 || baseSnap.cell.Status >= 300 || baseSnap.cell.IsErrorBody {
			reason := fmt.Sprintf("基准身份访问未返回有效 2xx 业务数据（status=%d）", baseSnap.cell.Status)
			if baseErr != nil {
				reason = "基准身份请求失败：" + baseErr.Error()
			}
			report.Results = append(report.Results, AuthDiffEndpointResult{
				URL:         cand.URL,
				TrafficID:   cand.TrafficID,
				HasObjectID: cand.HasObjectID,
				Verdict:     "baseline_failed",
				Severity:    "info",
				Reason:      reason,
				Baseline:    &baseSnap.cell,
			})
			continue
		}

		// 4b. Anonymous control (empty credentials)
		var anonSnap *diffSnapshot
		if includeAnon {
			aSnap := fetchAnonymousSnapshot(ctx, anonClient, cand.URL)
			aSnap.cell.Similarity = snapshotSimilarity(baseSnap, aSnap)
			aSnap.cell.SharedKeys = overlapKeys(baseSnap.keys, aSnap.keys)
			anonSnap = &aSnap
		}

		// 4c. Compare verified identities
		compareSnaps := make([]diffSnapshot, 0, len(compareProfiles))
		for _, cp := range compareProfiles {
			cResp, cErr := store.Request(ctx, taskID, cp.ID, "GET", cand.URL, nil, nil)
			cSnap := buildDiffSnapshot(cp.ID, cp.Label, cp.Subject, cp.Role, cResp, cErr)
			cSnap.cell.Similarity = snapshotSimilarity(baseSnap, cSnap)
			cSnap.cell.SharedKeys = overlapKeys(baseSnap.keys, cSnap.keys)
			compareSnaps = append(compareSnaps, cSnap)
		}

		// 4d. Deterministic classification
		epResult := classifyAuthDiffResult(cand, baseMeta, baseSnap, anonSnap, compareProfiles, compareSnaps)
		if epResult.Severity == "high" || epResult.Severity == "medium" {
			report.AnomaliesCount++
			if writeFacts && taskObj != nil && taskObj.Store != nil {
				if fid := recordAuthDiffFact(taskObj.Store, intentID, baseMeta, epResult); fid > 0 {
					epResult.FactID = fid
					report.FactsWritten = append(report.FactsWritten, fid)
				}
			}
		}
		report.Results = append(report.Results, epResult)
	}

	if len(report.FactsWritten) > 0 && taskObj != nil && !isTerminalStatus(taskObj.lifecycleSnapshot().Status) {
		taskObj.Notify()
	}
	return report, nil
}

func (s *Server) harvestReadonlyDiffCandidates(origin, pathPrefix string, limit int) ([]AuthDiffCandidate, error) {
	tr := s.m.Traffic()
	if tr == nil {
		return []AuthDiffCandidate{}, nil
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("无效 origin: %s", origin)
	}
	host := u.Host
	hosts := []string{host}
	if hn := u.Hostname(); hn != "" && hn != host {
		hosts = append(hosts, hn)
	}
	rows, _, err := tr.Page(traffic.PageQuery{
		Hosts:   hosts,
		Method:  "GET",
		Path:    pathPrefix,
		Status:  "2xx",
		RespMin: -1,
		RespMax: -1,
	}, 0, 250)
	if err != nil {
		return nil, err
	}
	seenURL := map[string]bool{}
	seenTmpl := map[string]int{}
	var candidates []AuthDiffCandidate
	for _, row := range rows {
		if !sameOriginURL(row.URL, origin) {
			continue
		}
		if seenURL[row.URL] {
			continue
		}
		if pathPrefix != "" {
			if pu, perr := url.Parse(row.URL); perr == nil && !strings.HasPrefix(pu.Path, pathPrefix) {
				continue
			}
		}
		// Avoid scanning 50 identical pagination variants of the same template (cap 2 per template).
		tmpl := row.URLTemplate
		if tmpl == "" {
			tmpl = row.URL
		}
		if seenTmpl[tmpl] >= 2 {
			continue
		}
		reqHead := ""
		if rawReq, _, gerr := tr.Get(row.ID); gerr == nil {
			if idx := strings.Index(rawReq, "\r\n\r\n"); idx > 0 {
				reqHead = rawReq[:idx]
			} else if idx := strings.Index(rawReq, "\n\n"); idx > 0 {
				reqHead = rawReq[:idx]
			} else {
				reqHead = rawReq
			}
		}
		cand := inspectCandidateURL(row.URL, tmpl, row.ID, reqHead)
		if cand.SkipReason != "" {
			continue
		}
		seenURL[row.URL] = true
		seenTmpl[tmpl]++
		candidates = append(candidates, cand)
	}
	// Enrich with synthesized read-only GET candidates from passive OpenAPI/JS/object-ID inventory.
	if inv, ierr := s.buildTaskAPIInventory(context.Background(), 0, origin, 250); ierr == nil && inv != nil {
		for _, synthURL := range inv.SynthesizedGETURLs {
			if !sameOriginURL(synthURL, origin) || seenURL[synthURL] {
				continue
			}
			if pathPrefix != "" {
				if pu, perr := url.Parse(synthURL); perr == nil && !strings.HasPrefix(pu.Path, pathPrefix) {
					continue
				}
			}
			cand := inspectCandidateURL(synthURL, "", "", "")
			if cand.SkipReason != "" {
				continue
			}
			seenURL[synthURL] = true
			candidates = append(candidates, cand)
		}
	}
	// Prioritize endpoints carrying object IDs (highest IDOR/BOLA yield), then non-signed first.
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].SignatureRequired != candidates[j].SignatureRequired {
			return !candidates[i].SignatureRequired
		}
		if candidates[i].HasObjectID != candidates[j].HasObjectID {
			return candidates[i].HasObjectID
		}
		return candidates[i].URL < candidates[j].URL
	})
	if limit > 0 && len(candidates) > limit {
		candidates = candidates[:limit]
	}
	return candidates, nil
}

func inspectCandidateURL(rawURL, tmpl, trafficID, reqHead string) AuthDiffCandidate {
	cand := AuthDiffCandidate{
		URL:         rawURL,
		URLTemplate: tmpl,
		TrafficID:   trafficID,
		HasObjectID: reObjectIDHint.MatchString(rawURL),
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		cand.SkipReason = "无效 HTTP(S) URL"
		return cand
	}
	if reStaticAssetExt.MatchString(u.Path) {
		cand.SkipReason = "静态资源文件，已排除"
		return cand
	}
	if reUnsafeReadPath.MatchString(u.Path) {
		cand.SkipReason = "命中潜在状态变更/注销路径关键词，安全跳过"
		return cand
	}
	for k := range u.Query() {
		if reSignatureParam.MatchString(k) {
			cand.SignatureRequired = true
			cand.SignatureReason = fmt.Sprintf("查询参数包含动态签名/防重放字段 %q", k)
			return cand
		}
	}
	if reqHead != "" {
		for _, line := range strings.Split(strings.ReplaceAll(reqHead, "\r\n", "\n"), "\n") {
			name, _, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			name = strings.TrimSpace(name)
			if reSignatureParam.MatchString(name) {
				cand.SignatureRequired = true
				cand.SignatureReason = fmt.Sprintf("抓包请求头包含动态签名/防重放字段 %q", name)
				return cand
			}
		}
	}
	return cand
}

func sameOriginURL(rawURL, origin string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	o, oerr := url.Parse(strings.TrimSpace(origin))
	if err != nil || oerr != nil || u.Scheme == "" || o.Scheme == "" || u.Host == "" || o.Host == "" {
		return false
	}
	if !strings.EqualFold(u.Scheme, o.Scheme) {
		return false
	}
	return strings.EqualFold(normalizedHostPort(u), normalizedHostPort(o))
}

func normalizedHostPort(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else if strings.EqualFold(u.Scheme, "http") {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

func checkURLAssetGate(rawURL string, blockRules, allowRules []db.AssetInterceptRule) error {
	if len(blockRules) == 0 && len(allowRules) == 0 {
		return nil
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return errors.New("无效目标 URL")
	}
	host := u.Hostname()
	var domains, ips []string
	if ip := net.ParseIP(host); ip != nil {
		ips = []string{ip.String()}
	} else if host != "" {
		domains = []string{strings.ToLower(host)}
	}
	dec := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, []string{rawURL})
	if !dec.Allowed {
		return fmt.Errorf("未通过资产拦截/范围校验：%s", dec.Reason)
	}
	return nil
}

// ── Snapshot Normalization & Diff Math ──────────────────────────────────────

type diffSnapshot struct {
	cell           AuthDiffCell
	normText       string
	tokens         map[string]struct{}
	keys           map[string]struct{}
	hasPrivateKeys bool
	isJSON         bool
}

func buildDiffSnapshot(id, label, subject, role string, resp authstate.Response, reqErr error) diffSnapshot {
	snap := diffSnapshot{
		cell: AuthDiffCell{
			IdentityID: id,
			Label:      label,
			Subject:    subject,
			Role:       role,
			Status:     resp.Status,
		},
		tokens: map[string]struct{}{},
		keys:   map[string]struct{}{},
	}
	if reqErr != nil {
		snap.cell.Error = reqErr.Error()
		return snap
	}
	populateSnapshotFromData(&snap, resp.Data)
	return snap
}

func fetchAnonymousSnapshot(ctx context.Context, client *http.Client, targetURL string) diffSnapshot {
	snap := diffSnapshot{
		cell: AuthDiffCell{
			IdentityID: "anonymous",
			Label:      "匿名对照（无凭据）",
		},
		tokens: map[string]struct{}{},
		keys:   map[string]struct{}{},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		snap.cell.Error = err.Error()
		return snap
	}
	req.Header.Set("Accept", "application/json, text/plain, */*")
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := client.Do(req)
	if err != nil {
		snap.cell.Error = err.Error()
		return snap
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, authDiffMaxBodyBytes))
	snap.cell.Status = resp.StatusCode
	var parsed any
	if json.Unmarshal(body, &parsed) == nil {
		populateSnapshotFromData(&snap, parsed)
	} else {
		populateSnapshotFromData(&snap, string(body))
	}
	return snap
}

func populateSnapshotFromData(snap *diffSnapshot, data any) {
	var rawStr string
	switch v := data.(type) {
	case nil:
		rawStr = ""
	case string:
		rawStr = v
	default:
		snap.isJSON = true
		cleaned := stripVolatileJSON(v, snap.keys)
		b, _ := json.Marshal(cleaned)
		rawStr = string(b)
	}
	snap.cell.Length = len(rawStr)
	sum := sha256.Sum256([]byte(rawStr))
	snap.cell.BodyHash = hex.EncodeToString(sum[:8])
	snap.cell.Excerpt = preview(rawStr, 260)

	// Detect application-level error envelopes returned with HTTP 200.
	if snap.isJSON {
		if m, ok := data.(map[string]any); ok {
			if codeVal, hasCode := m["code"]; hasCode {
				if f, ok := codeVal.(float64); ok && (f == 401 || f == 403 || f == 40100 || f == 40300) {
					snap.cell.IsErrorBody = true
				}
			}
			if okVal, hasOK := m["ok"]; hasOK {
				if b, isBool := okVal.(bool); isBool && !b && reErrorEnvelope.MatchString(rawStr) {
					snap.cell.IsErrorBody = true
				}
			}
			if okVal, hasSucc := m["success"]; hasSucc {
				if b, isBool := okVal.(bool); isBool && !b && reErrorEnvelope.MatchString(rawStr) {
					snap.cell.IsErrorBody = true
				}
			}
		}
	}
	if snap.cell.Status >= 400 || (len(rawStr) < 600 && reErrorEnvelope.MatchString(rawStr) && !hasPrivateKeysInSet(snap.keys)) {
		snap.cell.IsErrorBody = true
	}

	snap.hasPrivateKeys = hasPrivateKeysInSet(snap.keys)
	norm := reDiffNoiseText.ReplaceAllString(strings.ToLower(rawStr), " ")
	snap.normText = norm
	for _, tok := range reDiffTokens.FindAllString(norm, 512) {
		snap.tokens[tok] = struct{}{}
	}
}

func stripVolatileJSON(v any, keys map[string]struct{}) any {
	switch cur := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(cur))
		for k, val := range cur {
			if reVolatileKey.MatchString(k) {
				continue
			}
			keys[strings.ToLower(k)] = struct{}{}
			out[k] = stripVolatileJSON(val, keys)
		}
		return out
	case []any:
		out := make([]any, 0, len(cur))
		for i, item := range cur {
			if i >= 50 {
				break
			}
			out = append(out, stripVolatileJSON(item, keys))
		}
		return out
	default:
		return v
	}
}

func hasPrivateKeysInSet(keys map[string]struct{}) bool {
	for k := range keys {
		if rePrivateKeyHint.MatchString(k) {
			return true
		}
	}
	return false
}

func snapshotSimilarity(a, b diffSnapshot) float64 {
	if b.cell.Error != "" || b.cell.Status < 200 || b.cell.Status >= 300 {
		return 0
	}
	if a.normText == "" && b.normText == "" {
		return 1
	}
	if a.normText == b.normText {
		return 1
	}
	if len(a.tokens) == 0 || len(b.tokens) == 0 {
		return 0
	}
	inter := 0
	for k := range a.tokens {
		if _, ok := b.tokens[k]; ok {
			inter++
		}
	}
	union := len(a.tokens) + len(b.tokens) - inter
	if union <= 0 {
		return 0
	}
	sim := float64(inter) / float64(union)
	return float64(int(sim*1000)) / 1000
}

func overlapKeys(a, b map[string]struct{}) []string {
	var out []string
	for k := range a {
		if _, ok := b[k]; ok {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	if len(out) > 15 {
		out = out[:15]
	}
	return out
}

func classifyAuthDiffResult(
	cand AuthDiffCandidate,
	baseProfile authstate.Profile,
	baseSnap diffSnapshot,
	anonSnap *diffSnapshot,
	compareProfiles []authstate.Profile,
	compareSnaps []diffSnapshot,
) AuthDiffEndpointResult {
	res := AuthDiffEndpointResult{
		URL:         cand.URL,
		TrafficID:   cand.TrafficID,
		HasObjectID: cand.HasObjectID,
		Baseline:    &baseSnap.cell,
		Compares:    make([]AuthDiffCell, 0, len(compareSnaps)),
	}
	if anonSnap != nil {
		c := anonSnap.cell
		res.Anonymous = &c
	}
	for _, cs := range compareSnaps {
		res.Compares = append(res.Compares, cs.cell)
	}

	anonAccessible := anonSnap != nil && anonSnap.cell.Error == "" &&
		anonSnap.cell.Status >= 200 && anonSnap.cell.Status < 300 &&
		!anonSnap.cell.IsErrorBody && anonSnap.cell.Similarity >= 0.85

	// 1. Anonymous accessed private/non-trivial payload identically to authenticated baseline.
	if anonAccessible {
		if baseSnap.hasPrivateKeys || cand.HasObjectID || baseSnap.cell.Length >= 160 {
			res.Verdict = "unauth_access"
			res.Severity = "high"
			res.SuspectIdentities = []string{"anonymous"}
			res.Reason = fmt.Sprintf("空凭据匿名请求返回 HTTP %d 且与基准账号(%s)响应高度一致(相似度 %.2f)，包含疑似业务/敏感对象字段，怀疑未授权访问",
				anonSnap.cell.Status, baseProfile.Label, anonSnap.cell.Similarity)
			return res
		}
		res.Verdict = "public_or_identical"
		res.Severity = "info"
		res.Reason = fmt.Sprintf("匿名与认证态返回一致的简短非敏感响应（len=%d），疑似公开接口", baseSnap.cell.Length)
		return res
	}

	// 2. Compare distinct authenticated identities (anonymous was properly blocked or not identical).
	var highSuspects, medSuspects []string
	var highKind string
	var highReason string
	for i, cs := range compareSnaps {
		cp := compareProfiles[i]
		if cs.cell.Error != "" || cs.cell.Status < 200 || cs.cell.Status >= 300 || cs.cell.IsErrorBody {
			continue
		}
		// High-confidence IDOR / Privilege Leak
		roleDiff := baseProfile.Role != "" && cp.Role != "" && !strings.EqualFold(baseProfile.Role, cp.Role)
		if cs.cell.Similarity >= 0.90 && (cand.HasObjectID || baseSnap.hasPrivateKeys || roleDiff) {
			highSuspects = append(highSuspects, fmt.Sprintf("%s(%s)", cp.Label, cp.Subject))
			if roleDiff {
				highKind = "privilege_leak_suspected"
				highReason = fmt.Sprintf("不同角色账号 %s(%s) 返回 HTTP %d，与高权基准 %s(%s) 数据高度一致(相似度 %.2f)，匿名被拦截，疑似垂直越权(BFLA)",
					cp.Label, cp.Role, cs.cell.Status, baseProfile.Label, baseProfile.Role, cs.cell.Similarity)
			} else {
				if highKind == "" {
					highKind = "idor_suspected"
				}
				highReason = fmt.Sprintf("不同账号 %s(%s) 访问同一对象接口返回 HTTP %d 且与基准账号 %s(%s) 数据一致(相似度 %.2f)，匿名被拦截，高度疑似水平越权(IDOR/BOLA)",
					cp.Label, cp.Subject, cs.cell.Status, baseProfile.Label, baseProfile.Subject, cs.cell.Similarity)
			}
		} else if cs.cell.Similarity >= 0.55 && (cand.HasObjectID || baseSnap.hasPrivateKeys) {
			medSuspects = append(medSuspects, fmt.Sprintf("%s(%s)", cp.Label, cp.Subject))
		}
	}

	if len(highSuspects) > 0 {
		res.Verdict = highKind
		res.Severity = "high"
		res.SuspectIdentities = highSuspects
		res.Reason = highReason
		return res
	}
	if len(medSuspects) > 0 {
		res.Verdict = "partial_leak_suspected"
		res.Severity = "medium"
		res.SuspectIdentities = medSuspects
		res.Reason = fmt.Sprintf("对比账号 %s 返回 HTTP 2xx 且与基准响应存在显著结构/敏感字段重叠，建议人工或 auth_logic_tester 核验归属", strings.Join(medSuspects, "、"))
		return res
	}

	res.Verdict = "properly_blocked"
	res.Severity = "safe"
	res.Reason = "匿名及对比身份均被拦截或返回与基准隔离的独立数据，未发现明显只读越权异常"
	return res
}

func recordAuthDiffFact(store *db.ExplorationStore, intentID int64, baseProfile authstate.Profile, res AuthDiffEndpointResult) int64 {
	if store == nil {
		return 0
	}
	summary := fmt.Sprintf("【多身份自动差分·%s】%s — %s", res.Verdict, res.URL, preview(res.Reason, 180))
	detailObj := map[string]any{
		"verdict":            res.Verdict,
		"severity":           res.Severity,
		"url":                res.URL,
		"traffic_id":         res.TrafficID,
		"baseline":           res.Baseline,
		"anonymous":          res.Anonymous,
		"compares":           res.Compares,
		"suspect_identities": res.SuspectIdentities,
	}
	detailRaw, _ := json.Marshal(detailObj)
	payload := map[string]any{
		"summary":           summary,
		"detail":            string(detailRaw),
		"evidence":          fmt.Sprintf("auth_diff_readonly GET %s (baseline=%s status=%d; suspects=%s)", res.URL, baseProfile.Label, res.Baseline.Status, strings.Join(res.SuspectIdentities, ",")),
		"confidence":        "inferred",
		"auth_diff_verdict": res.Verdict,
	}
	fid, err := store.AddNode(db.KindFact, payload, 0, "confirmed", "auth_diff", nil)
	if err != nil {
		log.Printf("[auth_diff] 写入黑板事实失败: %v", err)
		return 0
	}
	if intentID > 0 {
		_ = store.Link(intentID, db.RelYields, fid)
	} else if origin, _ := store.OriginFactID(); origin > 0 {
		_ = store.Link(origin, db.RelSpawns, fid)
	}
	return fid
}
