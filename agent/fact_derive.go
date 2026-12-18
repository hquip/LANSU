package agent

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"lansu/db"
)

var (
	reNegativeFactText     = regexp.MustCompile(`(?i)(?:不可注入|不可利用|已排除|未发现|无漏洞|不存在|已修复|确认安全|均返回\s*40[34]|refuted|not vulnerable|false positive|误报|inconclusive|不可判定|不可测|全部未注册|未注册|软\s*404|方法面.{0,8}窄|已确认窄|不可得|缺失|被拒|无新增|无有效|零命中|占位串|经核实为无效|已封线|已闭环|未证实也未被证伪|\bpartial\b|无法取得|边界成立|未失控)`)
	reNegatedHighSignal    = regexp.MustCompile(`(?i)(?:无\s*sourcemap|sourcemap\s*缺失|source\s*map\s*缺失|无内网|不含.{0,12}(?:sourcemap|管理后台|内网)|不构成)`)
	reAlreadyFindingFact   = regexp.MustCompile(`(?i)(?:finding\s*#\d+|已上报漏洞|已报漏洞)`)
	reFactFullURL          = regexp.MustCompile(`https?://[a-zA-Z0-9._-]+(?::\d+)?(?:/[^\s"'<>)\]}，。；、]*)?`)
	reFactRelRoute         = regexp.MustCompile(`(?:^|[\s"'(\[:])(/(?:_next/image|api/[a-zA-Z0-9._/:-]+|v\d+/[a-zA-Z0-9._/:-]+|graphql\b[^\s"'<>)\]}，。；、]*|oauth2?/[a-zA-Z0-9._/:-]+|auth/[a-zA-Z0-9._/:-]+|register\b[^\s"'<>)\]}，。；、]*|signup\b[^\s"'<>)\]}，。；、]*|login\b[^\s"'<>)\]}，。；、]*|signin\b[^\s"'<>)\]}，。；、]*|authorize\b[^\s"'<>)\]}，。；、]*|callback\b[^\s"'<>)\]}，。；、]*|proxy\b[^\s"'<>)\]}，。；、]*|fetch\b[^\s"'<>)\]}，。；、]*|preview\b[^\s"'<>)\]}，。；、]*|render\b[^\s"'<>)\]}，。；、]*|webhook\b[^\s"'<>)\]}，。；、]*|upload\b[^\s"'<>)\]}，。；、]*|download\b[^\s"'<>)\]}，。；、]*|coupons?\b[^\s"'<>)\]}，。；、]*|redeem\b[^\s"'<>)\]}，。；、]*|apply\b[^\s"'<>)\]}，。；、]*|claim\b[^\s"'<>)\]}，。；、]*|voucher\b[^\s"'<>)\]}，。；、]*|promo\b[^\s"'<>)\]}，。；、]*|wallet\b[^\s"'<>)\]}，。；、]*|profile\b[^\s"'<>)\]}，。；、]*|users?\b[^\s"'<>)\]}，。；、]*|admin\b[^\s"'<>)\]}，。；、]*|\.well-known/[a-zA-Z0-9._/-]+))`)
	reStaticAssetExt       = regexp.MustCompile(`(?i)\.(?:css|png|jpg|jpeg|gif|svg|ico|woff2?|ttf|eot|mp4|webm|webp)(?:\?|$)`)
	reSSRFSinkRoute        = regexp.MustCompile(`(?i)(?:/_next/image|/proxy|/fetch|/webhook|/import|/render|/screenshot|/preview|/avatar|/image|/url|/check|/link|/load)`)
	reSSRFParam            = regexp.MustCompile(`(?i)\b(url|uri|src|target|endpoint|callback|webhook|dest|feed|image_url|redirect|link)\b`)
	reLogicRoute           = regexp.MustCompile(`(?i)(?:/coupons?|/redeem|/apply|/claim|/voucher|/promo|/discount|/transfer|/withdraw|/checkout|/order|/wallet|/balance|/points)`)
	reProfileRoute         = regexp.MustCompile(`(?i)(?:/profile|/users?\b|/account|/member|/role|/settings)`)
	reRedirectRoute        = regexp.MustCompile(`(?i)(?:/login|/oauth|/authorize|/callback|/logout|/sso|/redirect|/auth|/signin)`)
	reRedirectParam        = regexp.MustCompile(`(?i)\b(redirect_uri|redirect_url|redirect|returnurl|return_url|next|fwd|continue|goto|callback_url|target_url)\b`)
	reRedirectParamExplicit = regexp.MustCompile(`(?i)(?:[?&"'])(redirect_uri|redirect_url|redirect|returnurl|return_url|next|fwd|continue|goto|callback_url|target_url)(?:["']?\s*[:=])`)
	reIDORParam            = regexp.MustCompile(`(?i)\b(organizationid|org_id|orgid|accountid|account_id|userid|user_id|projectid|project_id|deploymentid|orderid|ticketid|tenant_id|tenantid|member_id|namespace)\b`)
	reAuthGapSignal        = regexp.MustCompile(`(?i)(?:未鉴权|无鉴权|无需登录|未认证|缺少鉴权|水平越权|垂直越权|跨租户|unauthenticated|missing auth|no auth|idor|bola|bfla|org_scope)`)
	reUploadTravRoute      = regexp.MustCompile(`(?i)(?:/upload|/download|/file|/export|/import|/template|/attachment)`)
	reUploadTravParam      = regexp.MustCompile(`(?i)\b(file|filepath|filename|path|template|doc|document|attachment)\b`)
	reUploadTravSignal     = regexp.MustCompile(`(?i)(?:路径穿越|目录遍历|任意文件|文件上传|path traversal|lfi|arbitrary file|file upload|\.\./)`)
	reHighSignalLead       = regexp.MustCompile(`(?i)(?:-(?:ci|dev|stage|staging|gamedev|internal|admin|qa|uat|sandbox)\.[a-z0-9.-]+|devportal\.[a-z0-9.-]+|/graphql\b|/swagger|/openapi|/\.well-known/(?:openid-configuration|jwks\.json)|\.js\.map\b|sourcemap|管理后台|内网|预发环境|测试环境|调试接口)`)
)

func isBareOrMalformedRoute(p string) bool {
	if p == "" || p == "/" {
		return true
	}
	// Reject malformed prose fragments like "/api/v1/datasets/{view" or wildcard globs.
	if strings.ContainsAny(p, "*<>") {
		return true
	}
	if strings.Count(p, "{") != strings.Count(p, "}") {
		return true
	}
	low := strings.ToLower(strings.TrimRight(p, "/"))
	switch low {
	case "", "/api", "/api/i", "/api/v1", "/api/v2", "/api/v3", "/v1", "/v2", "/v3", "/auth", "/oauth", "/oauth2":
		return true
	}
	return false
}

func cleanAutoLeadTitle(summary, fallbackRoute string) string {
	s := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(summary, "\r", " "), "\n", " "))
	if s == "" {
		s = fallbackRoute
	}
	// Prefer a complete first clause instead of chopping mid-word at 140 runes.
	if len([]rune(s)) > 64 {
		for _, sep := range []string{"。", "；", ";", "：", ":"} {
			if idx := strings.Index(s, sep); idx > 0 {
				cand := strings.TrimSpace(s[:idx])
				if rlen := len([]rune(cand)); rlen >= 12 && rlen <= 64 {
					s = cand
					break
				}
			}
		}
	}
	return trimPreview("自动线索："+s, 72)
}

func trimPreview(s string, maxRunes int) string {
	s = strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r", " "), "\n", " "))
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "…"
}

func inferHTTPMethod(text string) string {
	upper := strings.ToUpper(text)
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if strings.Contains(upper, " "+m+" ") || strings.HasPrefix(upper, m+" ") || strings.Contains(upper, m+" /") || strings.Contains(upper, m+" HTTP") {
			return m
		}
	}
	return "GET"
}

func cleanRoutePath(raw string) (string, url.Values) {
	raw = strings.TrimSpace(strings.TrimRight(raw, ".,;:)'>\"`"))
	if raw == "" {
		return "", nil
	}
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", nil
		}
		p := u.Path
		if p == "" {
			p = "/"
		}
		return p, u.Query()
	}
	if !strings.HasPrefix(raw, "/") {
		return "", nil
	}
	u, err := url.Parse("https://placeholder.invalid" + raw)
	if err != nil {
		return raw, nil
	}
	return u.Path, u.Query()
}

// ExtractStructuredArtifactsFromFact deterministically derives high-signal
// candidate source-sinks and structured intelligence leads from a recorded fact.
// It avoids speculative noise and ignores explicitly negative/refuted facts.
func ExtractStructuredArtifactsFromFact(factID int64, summary, detail, evidence, confidence string, assetIDs []int64) ([]db.SourceSinkInput, []db.IntelligenceInput) {
	summary = strings.TrimSpace(summary)
	detail = strings.TrimSpace(detail)
	evidence = strings.TrimSpace(evidence)
	if summary == "" && detail == "" {
		return nil, nil
	}
	if reNegativeFactText.MatchString(summary) {
		return nil, nil
	}
	conf := strings.ToLower(strings.TrimSpace(confidence))
	if conf != "observed" && conf != "inferred" {
		conf = "observed"
	}
	combined := summary + "\n" + detail + "\n" + evidence
	sourceRef := fmt.Sprintf("fact:%d", factID)
	if factID <= 0 {
		sourceRef = "fact:derived"
	}
	basis := trimPreview(summary, 220)
	if evidence != "" {
		basis = trimPreview(summary+" | 证据: "+evidence, 420)
	}
	method := inferHTTPMethod(combined)

	// Collect unique candidate routes (full URLs first, then relative paths).
	type routeCand struct {
		path  string
		query url.Values
		raw   string
	}
	var routes []routeCand
	seenRoute := map[string]bool{}
	addRoute := func(raw string) {
		p, q := cleanRoutePath(raw)
		if isBareOrMalformedRoute(p) || reStaticAssetExt.MatchString(p) {
			return
		}
		if len(p) > 240 {
			p = p[:240]
		}
		if seenRoute[p] {
			return
		}
		seenRoute[p] = true
		routes = append(routes, routeCand{path: p, query: q, raw: raw})
	}
	for _, u := range reFactFullURL.FindAllString(combined, 8) {
		addRoute(u)
	}
	for _, m := range reFactRelRoute.FindAllStringSubmatch(combined, 8) {
		if len(m) > 1 {
			addRoute(m[1])
		}
	}

	var sinks []db.SourceSinkInput
	seenSink := map[string]bool{}
	addSink := func(sinkType, route string, params []db.SourceSinkParam, authGap, authNote string) {
		if len(sinks) >= 2 {
			return
		}
		key := sinkType + "\x00" + route
		if seenSink[key] {
			return
		}
		seenSink[key] = true
		if authGap == "" {
			authGap = "unknown"
		}
		sinks = append(sinks, db.SourceSinkInput{
			SinkType:    sinkType,
			RoutePath:   route,
			HTTPMethod:  method,
			ParamSpec:   params,
			AuthGap:     authGap,
			AuthGapNote: authNote,
			SourceRef:   sourceRef,
			Basis:       basis,
			Confidence:  conf,
			Status:      "unverified",
		})
	}

	hasAuthGap := reAuthGapSignal.MatchString(combined)
	hasTravSig := reUploadTravSignal.MatchString(combined)

	for _, rc := range routes {
		if len(sinks) >= 2 {
			break
		}
		// 1. SSRF candidate
		if reSSRFSinkRoute.MatchString(rc.path) {
			var params []db.SourceSinkParam
			for k := range rc.query {
				if reSSRFParam.MatchString(k) {
					params = append(params, db.SourceSinkParam{Name: k, In: "query", Shape: "url"})
				}
			}
			if len(params) == 0 {
				if m := reSSRFParam.FindStringSubmatch(combined); len(m) > 1 {
					params = append(params, db.SourceSinkParam{Name: m[1], In: "query", Shape: "url"})
				}
			}
			if len(params) > 0 {
				addSink("ssrf", rc.path, params, "unknown", "事实观察到 URL 拉取/代理类路由参数，待验证白名单与回源边界")
				continue
			}
		}
		// 2. Open Redirect / OAuth redirect_uri candidate (require explicit param
		//    syntax in query/key=value so prose words like "next"/"continue" do not
		//    falsely flag standard login pages).
		if reRedirectRoute.MatchString(rc.path) {
			var params []db.SourceSinkParam
			for k := range rc.query {
				if reRedirectParam.MatchString(k) {
					params = append(params, db.SourceSinkParam{Name: k, In: "query", Shape: "url"})
				}
			}
			if len(params) == 0 {
				if m := reRedirectParamExplicit.FindStringSubmatch(combined); len(m) > 1 {
					params = append(params, db.SourceSinkParam{Name: m[1], In: "query", Shape: "url"})
				}
			}
			if len(params) > 0 {
				addSink("open_redirect", rc.path, params, "unknown", "事实观察到登录/OAuth 跳转参数，待核查跳转域校验")
				continue
			}
		}
		// 3. Path traversal / File upload candidate
		if reUploadTravRoute.MatchString(rc.path) && hasTravSig {
			var params []db.SourceSinkParam
			for k := range rc.query {
				if reUploadTravParam.MatchString(k) {
					params = append(params, db.SourceSinkParam{Name: k, In: "query", Shape: "path"})
				}
			}
			if len(params) == 0 {
				if m := reUploadTravParam.FindStringSubmatch(combined); len(m) > 1 {
					params = append(params, db.SourceSinkParam{Name: m[1], In: "query", Shape: "path"})
				}
			}
			sinkType := "path_traversal"
			if strings.Contains(strings.ToLower(rc.path), "upload") {
				sinkType = "file_upload"
			}
			addSink(sinkType, rc.path, params, "unknown", "事实观察到文件读写/上传路径参数，待验证目录边界与类型校验")
			continue
		}
		// 4. IDOR / Auth-bypass candidate on API/GraphQL routes
		if (strings.HasPrefix(strings.ToLower(rc.path), "/api/") || strings.Contains(strings.ToLower(rc.path), "graphql")) && hasAuthGap {
			var params []db.SourceSinkParam
			for k := range rc.query {
				if reIDORParam.MatchString(k) {
					params = append(params, db.SourceSinkParam{Name: k, In: "query", Shape: "id"})
				}
			}
			if len(params) == 0 {
				if m := reIDORParam.FindStringSubmatch(combined); len(m) > 1 {
					params = append(params, db.SourceSinkParam{Name: m[1], In: "body", Shape: "id"})
				}
			}
			sinkType := "auth_bypass"
			if len(params) > 0 {
				sinkType = "idor"
			}
			addSink(sinkType, rc.path, params, "missing", "事实提及接口存在未鉴权或租户/对象隔离风险，待实证对照组")
			continue
		}
		// 5. State-machine / business-logic & profile access-control routes
		if reLogicRoute.MatchString(rc.path) {
			addSink("business_logic", rc.path, nil, "unknown", "事实观察到优惠券/订单/状态流转路由，待核查幂等性与并发状态边界")
			continue
		}
		if reProfileRoute.MatchString(rc.path) && (strings.HasPrefix(strings.ToLower(rc.path), "/api/") || strings.Contains(strings.ToLower(combined), "role") || strings.Contains(strings.ToLower(combined), "tenant") || strings.Contains(strings.ToLower(combined), "profile")) {
			addSink("idor", rc.path, nil, "unknown", "事实观察到用户/资料/角色路由，待核查对象级权限隔离与可写字段边界")
		}
	}

	// 5. High-signal observed lead intelligence (internal/dev/graphql/openapi/oidc/sourcemap).
	//    Match strictly against summary (not incidental words in detail/evidence such as
	//    "Source Map 缺失"), skip negated mentions and already-reported findings.
	var leads []db.IntelligenceInput
	if conf == "observed" &&
		reHighSignalLead.MatchString(summary) &&
		!reNegatedHighSignal.MatchString(summary) &&
		!reAlreadyFindingFact.MatchString(summary) &&
		(len(routes) > 0 || reFactFullURL.MatchString(combined)) {
		ev := evidence
		if ev == "" {
			ev = trimPreview(detail, 300)
		}
		if ev == "" {
			ev = trimPreview(summary, 300)
		}
		fallbackRoute := ""
		if len(routes) > 0 {
			fallbackRoute = routes[0].path
		}
		title := cleanAutoLeadTitle(summary, fallbackRoute)
		content := strings.TrimSpace(summary)
		if detail != "" {
			content = strings.TrimSpace(content + "\n" + detail)
		}
		content = trimPreview(content, 2000)
		leads = append(leads, db.IntelligenceInput{
			Kind:       "lead",
			Title:      title,
			Content:    content,
			Evidence:   trimPreview(ev, 800),
			Confidence: "observed",
			Status:     "pending",
			AssetIDs:   assetIDs,
		})
	}
	return sinks, leads
}

// autoDeriveFactArtifacts best-effort derives structured source-sinks, leads,
// and observed loot from a newly recorded fact, never failing the parent
// record_fact call.
func (t *ToolSet) autoDeriveFactArtifacts(ctx context.Context, factID int64, it factItem) {
	assetIDs := pidList(it.AssetIDs)
	if intelligenceEnabled() || sourceSinkEnabled() {
		sinks, leads := ExtractStructuredArtifactsFromFact(factID, it.Summary, it.Detail, it.Evidence, it.Confidence, assetIDs)
		if sourceSinkEnabled() {
			for _, sink := range sinks {
				if len(assetIDs) > 0 {
					aid := assetIDs[0]
					sink.TargetAssetID = &aid
				}
				_, _ = t.saveSourceSink(ctx, factID, sink)
			}
		}
		if intelligenceEnabled() && len(it.Intelligence) == 0 {
			for _, lead := range leads {
				_, _ = t.saveIntelligence(ctx, factID, lead)
			}
		}
	}
	if lootEnabled() && len(it.Loot) == 0 {
		for _, lt := range ExtractLootFromText(it.Summary, it.Detail, it.Evidence, it.Confidence, assetIDs, 0) {
			t.saveLootAuto(ctx, factID, lt)
		}
	}
}
