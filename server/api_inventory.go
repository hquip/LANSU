package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"lansu/traffic"
	actool "xbai/tool"
)

const (
	apiInventoryDefaultLimit = 300
	apiInventoryMaxLimit     = 600
	apiInventoryMaxObjects   = 120
	apiInventoryMaxSynthGETs = 40
)

var (
	reOpenAPIPathHint = regexp.MustCompile(`(?i)(?:openapi|swagger|api-docs|api_docs|schema\.json)`)
	reJSRouteLiteral  = regexp.MustCompile(`["']((?:/api|/v[1-9]|/admin|/internal|/graphql|/rest|/rpc)[a-zA-Z0-9_./{}:-]{2,120})["']`)
	reTemplateParam   = regexp.MustCompile(`\{([a-zA-Z0-9_.-]+)\}|:([a-zA-Z_][a-zA-Z0-9_]*)`)
	reObjectIDField   = regexp.MustCompile(`(?i)^(?:id|uid|user_?id|order_?id|order_?no|bill_?id|payment_?id|coupon_?id|voucher_?id|contract_?id|apply_?id|approval_?id|file_?id|doc_?id|invoice_?id|account_?id|record_?id|item_?id|project_?id|task_?id|report_?id|ticket_?id|tenant_?id|org_?id|customer_?id|member_?id)$`)
	reNumericOrUUID   = regexp.MustCompile(`^(?:\d{2,18}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[a-zA-Z0-9_-]{6,36})$`)
)

// APIInventoryEndpoint describes a normalized API endpoint discovered passively
// from Capx traffic, OpenAPI/Swagger documents, or JavaScript bundles.
type APIInventoryEndpoint struct {
	Method        string   `json:"method"`
	Origin        string   `json:"origin"`
	URLTemplate   string   `json:"url_template"`
	SampleURL     string   `json:"sample_url"`
	Source        string   `json:"source"` // traffic | openapi | js_bundle
	Statuses      []int    `json:"statuses,omitempty"`
	QueryParams   []string `json:"query_params,omitempty"`
	ResponseKeys  []string `json:"response_keys,omitempty"`
	HasObjectID   bool     `json:"has_object_id"`
	ObservedCount int      `json:"observed_count"`
}

// APIObjectOwnership records a business object identifier observed in a 2xx
// response along with the anonymized identity fingerprint that created/read it.
type APIObjectOwnership struct {
	Field        string `json:"field"`
	Value        string `json:"value"`
	Origin       string `json:"origin"`
	SourceMethod string `json:"source_method"`
	SourcePath   string `json:"source_path"`
	IdentityTag  string `json:"identity_tag"` // anonymized hash prefix or "anonymous"
	TrafficID    string `json:"traffic_id,omitempty"`
}

// APIInventoryReport summarizes the passive API surface and object-ID ownership
// map for a task or origin, plus synthesized read-only GET diff candidates.
type APIInventoryReport struct {
	TaskID               int64                  `json:"task_id"`
	Origin               string                 `json:"origin,omitempty"`
	TotalTrafficScanned  int                    `json:"total_traffic_scanned"`
	OpenAPISpecsFound    int                    `json:"openapi_specs_found"`
	JSBundlesScanned     int                    `json:"js_bundles_scanned"`
	EndpointsCount       int                    `json:"endpoints_count"`
	ObjectsCount         int                    `json:"objects_count"`
	SynthesizedGETCount  int                    `json:"synthesized_get_count"`
	Endpoints            []APIInventoryEndpoint `json:"endpoints"`
	Objects              []APIObjectOwnership   `json:"objects"`
	SynthesizedGETURLs   []string               `json:"synthesized_get_urls,omitempty"`
}

// seedAPIInventoryToolBindings binds list_api_inventory once for existing DBs.
func (s *Server) seedAPIInventoryToolBindings() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const key = "list_api_inventory_tool_binding_v1"
	if s.m.pg.GetBool(key, false) {
		return
	}
	for _, ak := range []string{"worker", "pentest", "mainagent", "auth_logic_tester", "planner", "js_analyst"} {
		_ = s.m.pg.AddAgentToToolBinding(ak, []string{"list_api_inventory"})
	}
	_ = s.m.pg.SetBool(key, true)
}

func (s *Server) apiInventoryTool() actool.Tool {
	return wrTool(
		"list_api_inventory",
		"被动流量 API 资产清单与对象归属图（零发包、零 Token 确定性解析）：\n"+
			"- 自动汇总 Capx 已抓取流量、响应中的 OpenAPI/Swagger 文档以及 JS Bundle 内嵌路由，输出归一化端点表（Method + URLTemplate + Query/Response 字段）；\n"+
			"- 自动从 2xx 业务响应（含 POST 创建接口）提取对象 ID（order_id/file_id/user_id 等）及其匿名化身份归属标签，并自动合成可供 auth_diff_readonly / batch_probe 使用的只读 GET 候选 URL。",
		objSchema(map[string]any{
			"origin": strParam("可选：按源过滤（如 https://target.example）；省略则扫描当前任务关联流量"),
			"limit":  map[string]any{"type": "integer", "description": "最多扫描的历史流量条数（默认 300，上限 600）"},
		}),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			taskID, err := s.identityTask(ctx, true)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var args struct {
				Origin string `json:"origin"`
				Limit  int    `json:"limit"`
			}
			if len(raw) > 0 {
				_ = json.Unmarshal(raw, &args)
			}
			rep, err := s.buildTaskAPIInventory(ctx, taskID, args.Origin, args.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(rep)
		},
	)
}

func (s *Server) apiInventoryAPI(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "任务ID无效")
		return
	}
	origin := strings.TrimSpace(r.URL.Query().Get("origin"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	rep, err := s.buildTaskAPIInventory(r.Context(), taskID, origin, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rep)
}

func (s *Server) buildTaskAPIInventory(ctx context.Context, taskID int64, originFilter string, limit int) (*APIInventoryReport, error) {
	if s == nil || s.m == nil {
		return nil, errors.New("服务尚未就绪")
	}
	tr := s.m.Traffic()
	if tr == nil {
		return &APIInventoryReport{
			TaskID:    taskID,
			Origin:    originFilter,
			Endpoints: []APIInventoryEndpoint{},
			Objects:   []APIObjectOwnership{},
		}, nil
	}
	if limit <= 0 {
		limit = apiInventoryDefaultLimit
	}
	if limit > apiInventoryMaxLimit {
		limit = apiInventoryMaxLimit
	}

	originFilter = strings.TrimRight(strings.TrimSpace(originFilter), "/")
	var hosts []string
	if originFilter != "" {
		if u, err := url.Parse(originFilter); err == nil && u.Host != "" {
			hosts = append(hosts, u.Host)
			if hn := u.Hostname(); hn != "" && hn != u.Host {
				hosts = append(hosts, hn)
			}
		}
	}

	rows, _, err := tr.Page(traffic.PageQuery{
		Hosts:   hosts,
		RespMin: -1,
		RespMax: -1,
	}, 0, limit)
	if err != nil {
		return nil, err
	}

	type epAcc struct {
		ep       APIInventoryEndpoint
		statuses map[int]bool
		qparams  map[string]bool
		rkeys    map[string]bool
	}
	epMap := map[string]*epAcc{}
	upsertEP := func(method, origin, tmpl, sampleURL, source string, status int, qparams, rkeys []string) {
		method = strings.ToUpper(strings.TrimSpace(method))
		if method == "" {
			method = "GET"
		}
		origin = strings.TrimRight(strings.TrimSpace(origin), "/")
		tmpl = strings.TrimSpace(tmpl)
		if origin == "" || tmpl == "" {
			return
		}
		if !strings.HasPrefix(tmpl, "/") {
			tmpl = "/" + tmpl
		}
		if reStaticAssetExt.MatchString(tmpl) {
			return
		}
		key := method + " " + strings.ToLower(origin) + " " + tmpl
		acc, exists := epMap[key]
		if !exists {
			if sampleURL == "" {
				sampleURL = origin + tmpl
			}
			acc = &epAcc{
				ep: APIInventoryEndpoint{
					Method:      method,
					Origin:      origin,
					URLTemplate: tmpl,
					SampleURL:   sampleURL,
					Source:      source,
					HasObjectID: reObjectIDHint.MatchString(sampleURL) || reTemplateParam.MatchString(tmpl),
				},
				statuses: map[int]bool{},
				qparams:  map[string]bool{},
				rkeys:    map[string]bool{},
			}
			epMap[key] = acc
		}
		if source == "traffic" {
			acc.ep.ObservedCount++
			if acc.ep.Source != "traffic" {
				acc.ep.Source = "traffic"
				acc.ep.SampleURL = sampleURL
			}
		}
		if status > 0 {
			acc.statuses[status] = true
		}
		for _, q := range qparams {
			if q != "" {
				acc.qparams[q] = true
			}
		}
		for _, rk := range rkeys {
			if rk != "" {
				acc.rkeys[rk] = true
			}
		}
	}

	report := &APIInventoryReport{
		TaskID:              taskID,
		Origin:              originFilter,
		TotalTrafficScanned: len(rows),
	}

	seenObj := map[string]bool{}
	var objects []APIObjectOwnership

	for _, row := range rows {
		if ctx.Err() != nil {
			break
		}
		if originFilter != "" && !sameOriginURL(row.URL, originFilter) {
			continue
		}
		u, uerr := url.Parse(row.URL)
		if uerr != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		rowOrigin := u.Scheme + "://" + u.Host
		var qKeys []string
		for k := range u.Query() {
			qKeys = append(qKeys, k)
		}

		rawReq, rawResp, gerr := tr.Get(row.ID)
		idTag := "anonymous"
		var respKeys []string
		if gerr == nil {
			idTag = anonymizedRequestIdentityTag(rawReq)
			respBody := extractRawHTTPBody(rawResp)
			ct := strings.ToLower(row.ContentType)

			// 1. JSON response analysis (OpenAPI spec detection + response keys + object ID ownership).
			if strings.Contains(ct, "json") || strings.HasPrefix(strings.TrimSpace(respBody), "{") || strings.HasPrefix(strings.TrimSpace(respBody), "[") {
				var parsed any
				if json.Unmarshal([]byte(respBody), &parsed) == nil {
					if m, isObj := parsed.(map[string]any); isObj && isOpenAPIDocument(m, u.Path) {
						report.OpenAPISpecsFound++
						for _, specEP := range extractOpenAPIEndpoints(m, rowOrigin) {
							upsertEP(specEP.Method, rowOrigin, specEP.URLTemplate, "", "openapi", 0, specEP.QueryParams, nil)
						}
					} else {
						kset := map[string]struct{}{}
						_ = stripVolatileJSON(parsed, kset)
						for k := range kset {
							respKeys = append(respKeys, k)
						}
						if row.Status >= 200 && row.Status < 300 && len(objects) < apiInventoryMaxObjects {
							extracted := extractObjectIDsFromJSON(parsed, 0)
							for _, pair := range extracted {
								if len(objects) >= apiInventoryMaxObjects {
									break
								}
								okKey := strings.ToLower(rowOrigin) + "|" + strings.ToLower(pair[0]) + "|" + pair[1]
								if seenObj[okKey] {
									continue
								}
								seenObj[okKey] = true
								objects = append(objects, APIObjectOwnership{
									Field:        pair[0],
									Value:        pair[1],
									Origin:       rowOrigin,
									SourceMethod: row.Method,
									SourcePath:   u.Path,
									IdentityTag:  idTag,
									TrafficID:    row.ID,
								})
							}
						}
					}
				}
			}

			// 2. JavaScript bundle passive route discovery.
			if strings.Contains(ct, "javascript") || strings.HasSuffix(strings.ToLower(u.Path), ".js") || strings.HasSuffix(strings.ToLower(u.Path), ".mjs") {
				report.JSBundlesScanned++
				for _, route := range extractRoutesFromJSBody(respBody) {
					upsertEP("GET", rowOrigin, route, "", "js_bundle", 0, nil, nil)
				}
			}
		}

		tmpl := row.URLTemplate
		if tmpl == "" {
			tmpl = u.Path
		}
		upsertEP(row.Method, rowOrigin, tmpl, row.URL, "traffic", row.Status, qKeys, respKeys)
	}

	endpoints := make([]APIInventoryEndpoint, 0, len(epMap))
	for _, acc := range epMap {
		for st := range acc.statuses {
			acc.ep.Statuses = append(acc.ep.Statuses, st)
		}
		sort.Ints(acc.ep.Statuses)
		for q := range acc.qparams {
			acc.ep.QueryParams = append(acc.ep.QueryParams, q)
		}
		sort.Strings(acc.ep.QueryParams)
		for rk := range acc.rkeys {
			acc.ep.ResponseKeys = append(acc.ep.ResponseKeys, rk)
		}
		sort.Strings(acc.ep.ResponseKeys)
		if len(acc.ep.ResponseKeys) > 25 {
			acc.ep.ResponseKeys = acc.ep.ResponseKeys[:25]
		}
		endpoints = append(endpoints, acc.ep)
	}
	sort.Slice(endpoints, func(i, j int) bool {
		if endpoints[i].HasObjectID != endpoints[j].HasObjectID {
			return endpoints[i].HasObjectID
		}
		if endpoints[i].Source != endpoints[j].Source {
			return endpoints[i].Source < endpoints[j].Source
		}
		if endpoints[i].URLTemplate != endpoints[j].URLTemplate {
			return endpoints[i].URLTemplate < endpoints[j].URLTemplate
		}
		return endpoints[i].Method < endpoints[j].Method
	})

	synth := synthesizeReadonlyGETURLs(endpoints, objects, originFilter, apiInventoryMaxSynthGETs)
	report.Endpoints = endpoints
	report.Objects = objects
	report.EndpointsCount = len(endpoints)
	report.ObjectsCount = len(objects)
	report.SynthesizedGETURLs = synth
	report.SynthesizedGETCount = len(synth)
	return report, nil
}

// synthesizeReadonlyGETURLs instantiates parameterized GET templates (from
// OpenAPI, JS bundles, or traffic) with passively observed object IDs so the
// read-only auth-diff engine can audit endpoints not yet directly clicked.
func synthesizeReadonlyGETURLs(endpoints []APIInventoryEndpoint, objects []APIObjectOwnership, originFilter string, limit int) []string {
	if limit <= 0 {
		return nil
	}
	observedExact := map[string]bool{}
	for _, ep := range endpoints {
		if ep.Source == "traffic" && ep.Method == "GET" && ep.SampleURL != "" {
			observedExact[ep.SampleURL] = true
		}
	}

	// Group object values by (origin, normalized field name).
	objByOriginField := map[string]map[string][]string{}
	for _, obj := range objects {
		org := strings.ToLower(strings.TrimRight(obj.Origin, "/"))
		if objByOriginField[org] == nil {
			objByOriginField[org] = map[string][]string{}
		}
		fKey := strings.ToLower(obj.Field)
		objByOriginField[org][fKey] = append(objByOriginField[org][fKey], obj.Value)
		// Also register generic "id" fallback bucket when field ends in "_id".
		if strings.HasSuffix(fKey, "_id") {
			objByOriginField[org]["id"] = append(objByOriginField[org]["id"], obj.Value)
		}
	}

	seen := map[string]bool{}
	var out []string
	addURL := func(raw string) {
		if len(out) >= limit || raw == "" || seen[raw] || observedExact[raw] {
			return
		}
		cand := inspectCandidateURL(raw, "", "", "")
		if cand.SkipReason != "" || cand.SignatureRequired {
			return
		}
		seen[raw] = true
		out = append(out, raw)
	}

	for _, ep := range endpoints {
		if len(out) >= limit {
			break
		}
		if ep.Method != "GET" {
			continue
		}
		if originFilter != "" && !strings.EqualFold(ep.Origin, strings.TrimRight(originFilter, "/")) {
			continue
		}
		if reUnsafeReadPath.MatchString(ep.URLTemplate) || reStaticAssetExt.MatchString(ep.URLTemplate) {
			continue
		}
		matches := reTemplateParam.FindAllStringSubmatch(ep.URLTemplate, -1)
		if len(matches) == 0 {
			// Unvisited static GET route from OpenAPI or JS bundle.
			if ep.Source != "traffic" {
				addURL(ep.Origin + ep.URLTemplate)
			}
			continue
		}

		// Hydrate {param} / :param placeholders using observed object IDs on the same origin.
		orgKey := strings.ToLower(strings.TrimRight(ep.Origin, "/"))
		fieldMap := objByOriginField[orgKey]
		if len(fieldMap) == 0 {
			continue
		}
		hydrated := ep.URLTemplate
		allMatched := true
		for _, m := range matches {
			pName := strings.ToLower(firstNonEmpty(m[1], m[2]))
			val := pickMatchingObjectID(ep.URLTemplate, pName, fieldMap)
			if val == "" {
				allMatched = false
				break
			}
			hydrated = strings.Replace(hydrated, m[0], url.PathEscape(val), 1)
		}
		if allMatched && !strings.ContainsAny(hydrated, "{}") {
			addURL(ep.Origin + hydrated)
		}
	}
	return out
}

func pickMatchingObjectID(tmpl, paramName string, fieldMap map[string][]string) string {
	// 1. Exact parameter name match (e.g. {order_id} -> order_id)
	if vals := fieldMap[paramName]; len(vals) > 0 {
		return vals[0]
	}
	// 2. Strip underscores / camelCase normalization (orderId -> order_id)
	normParam := strings.ReplaceAll(strings.ToLower(paramName), "_", "")
	for k, vals := range fieldMap {
		if strings.ReplaceAll(k, "_", "") == normParam && len(vals) > 0 {
			return vals[0]
		}
	}
	// 3. Context segment match: /api/orders/{id} -> order_id
	if paramName == "id" || paramName == "num" || paramName == "uuid" {
		segs := strings.Split(strings.ToLower(tmpl), "/")
		for i := len(segs) - 1; i >= 0; i-- {
			seg := strings.TrimSpace(segs[i])
			if seg == "" || strings.ContainsAny(seg, "{}:") {
				continue
			}
			singular := strings.TrimSuffix(seg, "s")
			if vals := fieldMap[singular+"_id"]; len(vals) > 0 {
				return vals[0]
			}
			if vals := fieldMap[seg+"_id"]; len(vals) > 0 {
				return vals[0]
			}
			break
		}
		if vals := fieldMap["id"]; len(vals) > 0 {
			return vals[0]
		}
	}
	return ""
}

func isOpenAPIDocument(m map[string]any, path string) bool {
	if _, hasPaths := m["paths"].(map[string]any); !hasPaths {
		return false
	}
	if _, ok := m["openapi"]; ok {
		return true
	}
	if _, ok := m["swagger"]; ok {
		return true
	}
	return reOpenAPIPathHint.MatchString(path)
}

func extractOpenAPIEndpoints(doc map[string]any, origin string) []APIInventoryEndpoint {
	paths, ok := doc["paths"].(map[string]any)
	if !ok {
		return nil
	}
	basePath := ""
	if bp, ok := doc["basePath"].(string); ok {
		basePath = strings.TrimRight(strings.TrimSpace(bp), "/")
	}
	var out []APIInventoryEndpoint
	for rawPath, val := range paths {
		ops, ok := val.(map[string]any)
		if !ok {
			continue
		}
		fullPath := joinRoutePaths(basePath, rawPath)
		for method, opVal := range ops {
			mUpper := strings.ToUpper(strings.TrimSpace(method))
			switch mUpper {
			case "GET", "POST", "PUT", "DELETE", "PATCH":
			default:
				continue
			}
			var qparams []string
			if opMap, ok := opVal.(map[string]any); ok {
				if params, ok := opMap["parameters"].([]any); ok {
					for _, p := range params {
						if pm, ok := p.(map[string]any); ok {
							if inVal, _ := pm["in"].(string); strings.EqualFold(inVal, "query") {
								if name, _ := pm["name"].(string); name != "" {
									qparams = append(qparams, name)
								}
							}
						}
					}
				}
			}
			out = append(out, APIInventoryEndpoint{
				Method:      mUpper,
				Origin:      origin,
				URLTemplate: fullPath,
				QueryParams: qparams,
				Source:      "openapi",
			})
		}
	}
	return out
}

func extractRoutesFromJSBody(body string) []string {
	if len(body) > 512*1024 {
		body = body[:512*1024]
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range reJSRouteLiteral.FindAllStringSubmatch(body, 120) {
		if len(m) < 2 {
			continue
		}
		p := strings.TrimSpace(m[1])
		if p == "" || seen[p] || strings.ContainsAny(p, " \t\r\n<>\"'") || reStaticAssetExt.MatchString(p) {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

func extractObjectIDsFromJSON(v any, depth int) [][2]string {
	if depth > 4 {
		return nil
	}
	var out [][2]string
	switch cur := v.(type) {
	case map[string]any:
		for k, val := range cur {
			if reObjectIDField.MatchString(k) {
				if s := scalarIDString(val); s != "" {
					out = append(out, [2]string{k, s})
				}
			}
			if len(out) < 20 {
				out = append(out, extractObjectIDsFromJSON(val, depth+1)...)
			}
		}
	case []any:
		for i, item := range cur {
			if i >= 10 || len(out) >= 20 {
				break
			}
			out = append(out, extractObjectIDsFromJSON(item, depth+1)...)
		}
	}
	return out
}

func scalarIDString(v any) string {
	switch x := v.(type) {
	case float64:
		if x >= 10 && x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
	case string:
		s := strings.TrimSpace(x)
		if reNumericOrUUID.MatchString(s) && !strings.EqualFold(s, "true") && !strings.EqualFold(s, "false") {
			return s
		}
	}
	return ""
}

func extractRawHTTPBody(raw string) string {
	if idx := strings.Index(raw, "\r\n\r\n"); idx >= 0 {
		return raw[idx+4:]
	}
	if idx := strings.Index(raw, "\n\n"); idx >= 0 {
		return raw[idx+2:]
	}
	// Fallback when head lacked trailing newline before assembleRaw's single '\n'.
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	i := 0
	if i < len(lines) && strings.HasPrefix(strings.ToUpper(strings.TrimSpace(lines[i])), "HTTP") {
		i++
	}
	for i < len(lines) {
		ln := strings.TrimSpace(lines[i])
		if ln == "" {
			i++
			break
		}
		if strings.HasPrefix(ln, "{") || strings.HasPrefix(ln, "[") || !strings.Contains(ln, ":") {
			break
		}
		k, _, _ := strings.Cut(ln, ":")
		if strings.ContainsAny(strings.TrimSpace(k), " \t\"'{}") {
			break
		}
		i++
	}
	if i < len(lines) {
		return strings.Join(lines[i:], "\n")
	}
	return ""
}

// anonymizedRequestIdentityTag returns a non-reversible short hash tag for any
// Authorization/Cookie credential present on a captured request (zero secret exposure).
func anonymizedRequestIdentityTag(rawReq string) string {
	head := rawReq
	if idx := strings.Index(rawReq, "\r\n\r\n"); idx >= 0 {
		head = rawReq[:idx]
	} else if idx := strings.Index(rawReq, "\n\n"); idx >= 0 {
		head = rawReq[:idx]
	}
	var authVal, cookieVal string
	for _, line := range strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		kl := strings.ToLower(strings.TrimSpace(k))
		vl := strings.TrimSpace(v)
		switch kl {
		case "authorization", "x-auth-token", "x-access-token":
			if vl != "" {
				authVal = vl
			}
		case "cookie":
			if vl != "" {
				cookieVal = vl
			}
		}
	}
	material := authVal + "|" + cookieVal
	if material == "|" {
		return "anonymous"
	}
	sum := sha256.Sum256([]byte(material))
	return "id-" + hex.EncodeToString(sum[:4])
}
