package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"lansu/db"
	"lansu/recon/contract"
	actool "xbai/tool"
)

// importAPIContract is a deterministic, low-token recon front-end: it parses a
// user-supplied API contract (OpenAPI/Swagger, GraphQL introspection, Postman,
// WSDL, or a JS route table) with lansu/recon/contract — no source execution and
// no network request — and batch-registers the declared endpoints into the
// current task's endpoint assets via the same UpsertEndpoint path as
// insert_assets. One call turns a whole spec into a typed to-test endpoint list,
// so the LLM does not have to read and transcribe docs endpoint by endpoint.
func (t *ToolSet) importAPIContract() actool.Tool {
	return writeTool(
		"import_api_contract",
		"把一份结构化 API 契约【确定性】解析成带参数类型的待测端点，批量登记进【本任务】的 endpoint 资产（等价于逐条 insert_assets，但一次完成且不耗脑力）。\n"+
			"支持 format：openapi(3.x)/swagger(2.0)/graphql(introspection JSON)/postman(v2.x)/wsdl/js(前端路由表)；留空自动识别（js 必须显式指定）。接受 JSON 或 YAML。仅解析文本，不执行代码、不访问任何目标。\n"+
			"base：契约内已带绝对地址（如 OpenAPI servers）时无需填；契约只有相对路径或用 {{变量}} 占位时，用 base 提供真实根地址（如 https://host:port），否则该端点因无法定位而跳过。\n"+
			"拿到 API 文档/Swagger/GraphQL schema 时优先用本工具导入，不要让模型逐页抄录端点。返回：{imported, skipped, by_source, endpoints:[{method,url}](最多50条预览), errors}。",
		obj(map[string]any{
			"content":  str("契约原文（OpenAPI/Swagger/Postman/GraphQL introspection 的 JSON 或 YAML、WSDL XML，或 JS 源码）"),
			"format":   str("契约格式：openapi/swagger/graphql/postman/wsdl/js；留空自动识别（js 必须显式指定）"),
			"base":     str("可选：为缺少绝对地址的端点补上的根地址，如 https://127.0.0.1:8787"),
			"location": str("可选：GraphQL transport URL（仅作为 base 记录，不会被请求）"),
		}, "content"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("import_api_contract 未启用: AssetStore 未初始化"), nil
			}
			var a struct {
				Content  string `json:"content"`
				Format   string `json:"format"`
				Base     string `json:"base"`
				Location string `json:"location"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if strings.TrimSpace(a.Content) == "" {
				return actool.Errorf("content 不能为空"), nil
			}
			endpoints, err := contract.Parse([]byte(a.Content), contract.Format(strings.ToLower(strings.TrimSpace(a.Format))), strings.TrimSpace(a.Location))
			if err != nil {
				return actool.Errorf("契约解析失败: " + err.Error()), nil
			}

			taskID := t.taskID
			overrideBase := strings.TrimRight(strings.TrimSpace(a.Base), "/")

			// 资产闸门（与 insert_assets 一致）：全局 ∪ 任务级 block 拦截，任务级 allow 放行。
			blockRules, _ := t.as.ListAssetInterceptRules()
			var allowRules []db.AssetInterceptRule
			if taskID > 0 {
				if tb, ta, err := t.as.TaskInterceptRulesSplit(taskID); err == nil {
					blockRules = append(blockRules, tb...)
					allowRules = ta
				}
			}

			type epOut struct {
				Method string `json:"method"`
				URL    string `json:"url"`
			}
			var preview []epOut
			var errs []string
			bySource := map[string]int{}
			imported, skipped := 0, 0

			for _, ep := range endpoints {
				url, ok := resolveContractURL(ep, overrideBase)
				if !ok {
					skipped++
					if len(errs) < 20 {
						errs = append(errs, fmt.Sprintf("%s %s：缺少可定位的 base（请用 base 参数补根地址）", ep.Method, ep.Path))
					}
					continue
				}
				// 资产闸门：被拒的端点跳过登记。
				domains, ips, urls := assetInterceptCandidates(assetInputItem{URL: url})
				if d := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
					skipped++
					if len(errs) < 20 {
						errs = append(errs, fmt.Sprintf("%s %s %s", ep.Method, url, d.Reason))
					}
					continue
				}
				id, err := t.as.UpsertEndpoint(db.UpsertEndpointReq{
					URL:    url,
					Method: ep.Method,
					Params: contractParams(ep),
					TaskID: taskID,
				})
				if err != nil {
					skipped++
					if len(errs) < 20 {
						errs = append(errs, fmt.Sprintf("%s %s：%s", ep.Method, url, err.Error()))
					}
					continue
				}
				imported++
				bySource[string(ep.Source)]++
				t.writes.Assets++
				t.anchorOwner(id)
				if taskID > 0 {
					var sourceNodeID *int64
					if t.ownerNode > 0 {
						nodeID := t.ownerNode
						sourceNodeID = &nodeID
					}
					summary := "Agent 通过 import_api_contract 导入契约端点"
					if t.ownerNode > 0 {
						summary = fmt.Sprintf("Worker 意图 #%d 通过 import_api_contract 导入契约端点", t.ownerNode)
					}
					_ = t.as.SetTaskAssetSource(taskID, id, "agent", summary, sourceNodeID)
					_ = t.as.AddAutoScope(taskID, "endpoint", "", url, "")
				}
				if len(preview) < 50 {
					preview = append(preview, epOut{Method: ep.Method, URL: url})
				}
			}

			sources := make([]string, 0, len(bySource))
			for k := range bySource {
				sources = append(sources, k)
			}
			sort.Strings(sources)
			ordered := map[string]int{}
			for _, k := range sources {
				ordered[k] = bySource[k]
			}

			out := map[string]any{
				"imported":  imported,
				"skipped":   skipped,
				"by_source": ordered,
				"endpoints": preview,
			}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		},
	)
}

// resolveContractURL turns a parsed endpoint into an absolute URL suitable for
// UpsertEndpoint. A contract base that is a real http(s) origin is used as-is;
// an empty base or a {{var}} placeholder is replaced by the caller-supplied
// override. Without a usable origin the endpoint cannot be located and is skipped.
func resolveContractURL(ep contract.Endpoint, overrideBase string) (string, bool) {
	base := strings.TrimSpace(ep.Base)
	switch {
	case base == "" || strings.HasPrefix(base, "{{"):
		base = overrideBase
	case strings.HasPrefix(base, "//"):
		scheme := "https:"
		if strings.HasPrefix(overrideBase, "http://") {
			scheme = "http:"
		}
		base = scheme + base
	case strings.HasPrefix(base, "/"):
		if overrideBase == "" {
			return "", false
		}
		base = strings.TrimRight(overrideBase, "/") + base
	}
	if base == "" {
		return "", false
	}
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		return "", false
	}
	path := ep.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	resolved := strings.TrimRight(base, "/") + path
	parsed, err := url.Parse(resolved)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil {
		return "", false
	}
	return resolved, true
}

// contractParams flattens a parsed endpoint's declared parameters into the
// location/name/type/required maps that UpsertEndpoint stores and merges.
func contractParams(ep contract.Endpoint) []map[string]any {
	var out []map[string]any
	add := func(p contract.Parameter, op *contract.Operation) {
		m := map[string]any{
			"location": p.Location,
			"name":     p.Name,
			"type":     p.Type,
			"required": p.Required,
		}
		if op != nil {
			m["operation"] = op.Name
			if op.Kind != "" {
				m["operation_kind"] = op.Kind
			}
		}
		out = append(out, m)
	}
	for _, p := range ep.Parameters {
		add(p, nil)
	}
	for i := range ep.Operations {
		op := &ep.Operations[i]
		if len(op.Parameters) == 0 {
			out = append(out, map[string]any{"operation": op.Name, "operation_kind": op.Kind})
			continue
		}
		for _, p := range op.Parameters {
			add(p, op)
		}
	}
	return out
}
