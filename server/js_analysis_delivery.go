package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"lansu/db"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

type jsDeliverySource struct {
	SourceID    string   `json:"source_id"`
	SHA256      string   `json:"sha256"`
	Limitations []string `json:"limitations"`
}
type jsDeliveryEndpoint struct {
	SourceID   string `json:"source_id"`
	Line       int    `json:"line"`
	Path       string `json:"path"`
	Method     string `json:"method"`
	Confidence string `json:"confidence"`
	Basis      string `json:"basis"`
}
type jsDeliveryFlow struct {
	SourceID   string `json:"source_id"`
	Line       int    `json:"line"`
	Source     string `json:"source"`
	Sink       string `json:"sink"`
	Basis      string `json:"basis"`
	Confidence string `json:"confidence"`
}
type jsValidationTask struct {
	ID            string   `json:"id"`
	SourceID      string   `json:"source_id"`
	Line          int      `json:"line"`
	Hypothesis    string   `json:"hypothesis"`
	Entrypoint    string   `json:"entrypoint"`
	Prerequisites []string `json:"prerequisites"`
	Baseline      string   `json:"baseline"`
	Vulnerable    string   `json:"expected_if_vulnerable"`
	Safe          string   `json:"expected_if_safe"`
}
type jsMaterialRequest struct {
	SourceID  string `json:"source_id"`
	Reference string `json:"reference"`
	Reason    string `json:"reason"`
}
type jsAnalysisDelivery struct {
	Version          int                  `json:"schema_version"`
	Status           string               `json:"status"`
	Summary          string               `json:"summary"`
	Sources          []jsDeliverySource   `json:"sources"`
	Endpoints        []jsDeliveryEndpoint `json:"endpoints"`
	Flows            []jsDeliveryFlow     `json:"data_flows"`
	ValidationTasks  []jsValidationTask   `json:"validation_tasks"`
	MaterialRequests []jsMaterialRequest  `json:"material_requests"`
	Limitations      []string             `json:"limitations"`
}

// normalizeJSDeliveryJSON applies lossless scalar/empty-array coercions for
// common LLM tool-call serialization quirks (e.g. "schema_version": "1",
// "line": "42", or empty arrays serialized as "") while preserving unknown
// fields so strict contract checks (like rejecting forged computed_coverage)
// remain intact.
func normalizeJSDeliveryJSON(body []byte) []byte {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return body
	}
	var root map[string]any
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil || root == nil {
		return body
	}
	var tail any
	if dec.Decode(&tail) != io.EOF {
		return body
	}
	coerceInt := func(m map[string]any, key string) {
		raw, ok := m[key]
		if !ok {
			return
		}
		if s, ok := raw.(string); ok {
			if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
				m[key] = n
			}
		}
	}
	coerceEmptyArray := func(m map[string]any, key string) {
		raw, ok := m[key]
		if !ok {
			return
		}
		if s, ok := raw.(string); ok && strings.TrimSpace(s) == "" {
			m[key] = []any{}
		}
	}
	coerceInt(root, "schema_version")
	for _, key := range []string{"sources", "endpoints", "data_flows", "validation_tasks", "material_requests", "limitations"} {
		coerceEmptyArray(root, key)
	}
	if items, ok := root["sources"].([]any); ok {
		for _, item := range items {
			if obj, ok := item.(map[string]any); ok {
				coerceEmptyArray(obj, "limitations")
			}
		}
	}
	for _, key := range []string{"endpoints", "data_flows", "validation_tasks"} {
		if items, ok := root[key].([]any); ok {
			for _, item := range items {
				if obj, ok := item.(map[string]any); ok {
					coerceInt(obj, "line")
					if key == "validation_tasks" {
						coerceEmptyArray(obj, "prerequisites")
					}
				}
			}
		}
	}
	out, err := json.Marshal(root)
	if err != nil {
		return body
	}
	return out
}

func validateJSDelivery(body []byte, m *jsAnalysisManifest) (jsAnalysisDelivery, error) {
	var d jsAnalysisDelivery
	if !utf8.Valid(body) {
		return d, errors.New("js-analysis.json 必须为合法 UTF-8 JSON 对象")
	}
	normalized := normalizeJSDeliveryJSON(body)
	decoder := json.NewDecoder(bytes.NewReader(normalized))
	decoder.DisallowUnknownFields()
	if decErr := decoder.Decode(&d); decErr != nil {
		return d, fmt.Errorf("js-analysis.json 必须为契约规定的JSON对象，不能缺字段或增加未定义字段（解析详情: %v）", decErr)
	}
	var tail any
	if decoder.Decode(&tail) != io.EOF {
		return d, errors.New("JSON尾部存在额外内容")
	}
	if d.Version != 1 || !contains([]string{"analyzed", "partial", "needs_material"}, d.Status) || strings.TrimSpace(d.Summary) == "" || len(d.Summary) > 12000 || d.Sources == nil || d.Endpoints == nil || d.Flows == nil || d.ValidationTasks == nil || d.MaterialRequests == nil || d.Limitations == nil {
		return d, errors.New("需要schema_version=1、有效status/summary以及sources/endpoints/data_flows/validation_tasks/material_requests/limitations数组")
	}
	sources := map[string]jsMaterialSource{}
	for _, source := range m.Sources {
		sources[source.ID] = source
	}
	seen := map[string]bool{}
	for _, source := range d.Sources {
		original, ok := sources[source.SourceID]
		if !ok || seen[source.SourceID] || source.SHA256 != original.SHA256 || source.Limitations == nil {
			return d, errors.New("sources必须完整且唯一引用清单source_id和sha256，并提供limitations数组")
		}
		seen[source.SourceID] = true
		if (original.CaptureTruncated || !original.Parsed || !original.IndexComplete) && d.Status == "analyzed" {
			return d, errors.New("输入截断/未解析/索引受限，status应为partial或needs_material并说明限制")
		}
		if (original.CaptureTruncated || !original.Parsed || !original.IndexComplete) && len(source.Limitations) == 0 {
			return d, errors.New("每个不完整来源必须记录具体limitations")
		}
	}
	if len(seen) != len(sources) {
		return d, errors.New("sources遗漏了交接材料")
	}
	if d.Status == "analyzed" {
		for _, relation := range m.Relations {
			if relation.State != "resolved" && relation.State != "external_or_unresolved" && relation.Kind != "chunk_candidate" {
				return d, errors.New("存在缺失或有歧义的模块/Source Map，需标记partial或needs_material并说明缺口")
			}
		}
	}
	anchor := func(id string, line int) bool {
		source, ok := sources[id]
		return ok && line >= 1 && line <= source.Lines
	}
	confidence := func(value string) bool { return value == "observed" || value == "inferred" }
	for _, endpoint := range d.Endpoints {
		if !anchor(endpoint.SourceID, endpoint.Line) || endpoint.Path == "" || len(endpoint.Path) > 2048 || endpoint.Basis == "" || !confidence(endpoint.Confidence) || !contains([]string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "UNKNOWN", "WS"}, endpoint.Method) {
			return d, errors.New("endpoints需要真实来源行号、path/method/basis以及observed或inferred置信度")
		}
	}
	for _, flow := range d.Flows {
		if !anchor(flow.SourceID, flow.Line) || flow.Source == "" || flow.Sink == "" || flow.Basis == "" || !confidence(flow.Confidence) {
			return d, errors.New("data_flows需要真实来源行号、source/sink/basis及置信度")
		}
	}
	ids := map[string]bool{}
	for _, task := range d.ValidationTasks {
		if task.ID == "" || ids[task.ID] || !anchor(task.SourceID, task.Line) || task.Hypothesis == "" || task.Entrypoint == "" || task.Prerequisites == nil || task.Baseline == "" || task.Vulnerable == "" || task.Safe == "" {
			return d, errors.New("验证工作包必须有唯一id、真实来源行号、假设、入口、前提数组、正常对照及支持/推翻假设的观察")
		}
		ids[task.ID] = true
	}
	for _, request := range d.MaterialRequests {
		if _, ok := sources[request.SourceID]; !ok || request.Reference == "" || request.Reason == "" {
			return d, errors.New("补材料需求必须有真实source_id、reference和reason")
		}
	}
	for _, relation := range m.Relations {
		if relation.State != "missing" && relation.State != "ambiguous" || relation.Kind == "chunk_candidate" {
			continue
		}
		found := false
		for _, request := range d.MaterialRequests {
			found = found || request.SourceID == relation.SourceID && request.Reference == relation.Reference
		}
		if !found {
			return d, errors.New("清单中缺失/有歧义的模块或Source Map必须逐项写入material_requests交回执行者")
		}
	}
	if d.Status == "needs_material" && len(d.MaterialRequests) == 0 {
		return d, errors.New("needs_material需列出具体补材料需求")
	}
	return d, nil
}

func (s *Server) validateJSAnalysisDelivery(ctx context.Context, job *db.AgentDelegation, finalize bool) error {
	m, _, e := s.jsManifest(job)
	if e != nil || m == nil {
		return e
	}
	root, e := os.OpenRoot(filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ChildConversationID)))
	if e != nil {
		return errors.New("JS子会话目录不可用")
	}
	defer root.Close()
	read := func(path string, limit int64) ([]byte, error) {
		f, err := root.Open(path)
		if err != nil {
			return nil, fmt.Errorf("缺少 %s", path)
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			return nil, errors.New("交付必须是普通文件")
		}
		body, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil || int64(len(body)) > limit {
			return nil, fmt.Errorf("%s超过限制", path)
		}
		return body, nil
	}
	body, e := read("js-analysis.json", 2<<20)
	if e != nil {
		return e
	}
	delivery, e := validateJSDelivery(body, m)
	if e != nil {
		return e
	}
	markdown, e := read("js-analysis.md", 2<<20)
	if e != nil {
		return e
	}
	if !utf8.Valid(markdown) || len(strings.TrimSpace(string(markdown))) < 24 {
		return errors.New("js-analysis.md需要真实分析摘要，至少24字节")
	}
	if !finalize {
		return nil
	}
	reads, e := s.m.pg.JSMaterialReads(ctx, job.ID)
	if e != nil {
		return e
	}
	coverage := []map[string]any{}
	for _, source := range m.Sources {
		progress := reads[source.ID]
		parsedBytes := 0
		if source.Parsed {
			parsedBytes = source.Bytes
		}
		ranges := progress.Ranges
		if ranges == nil {
			ranges = [][2]int{}
		}
		coverage = append(coverage, map[string]any{"source_id": source.ID, "sha256": source.SHA256, "source_bytes": source.Bytes, "parsed_bytes": parsedBytes, "index_complete": source.IndexComplete, "read_bytes": progress.ReadBytes, "read_ranges": ranges, "full_text_read": progress.Complete, "capture_complete": !source.CaptureTruncated})
	}
	value := map[string]any{}
	encoded, _ := json.Marshal(delivery)
	_ = json.Unmarshal(encoded, &value)
	value["computed_coverage"] = coverage
	encoded, e = json.MarshalIndent(value, "", "  ")
	if e != nil {
		return e
	}
	if len(encoded) > 2<<20 {
		return errors.New("JS结构化交付超出2 MiB，请精简并分批")
	}
	return root.WriteFile("js-analysis.json", encoded, 0600)
}

// tryRecoverJSDeliveryFromResult attempts a strict-contract recovery when a
// js_analyst child finished its turn without writing js-analysis.json directly,
// by extracting a valid lansu-js-analysis/v1 JSON object from its final text.
func (s *Server) tryRecoverJSDeliveryFromResult(job *db.AgentDelegation, resultText string) bool {
	if s == nil || job == nil || strings.TrimSpace(resultText) == "" {
		return false
	}
	m, _, err := s.jsManifest(job)
	if err != nil || m == nil {
		return false
	}
	childDir := filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ChildConversationID))
	root, err := os.OpenRoot(childDir)
	if err != nil {
		return false
	}
	defer root.Close()
	if _, err := root.Stat("js-analysis.json"); err == nil {
		return false // already written
	}
	candidates := extractJSONCandidatesFromText(resultText)
	for _, cand := range candidates {
		norm := normalizeJSDeliveryJSON([]byte(cand))
		delivery, err := validateJSDelivery(norm, m)
		if err != nil {
			continue
		}
		var pretty bytes.Buffer
		if json.Indent(&pretty, norm, "", "  ") != nil {
			continue
		}
		if err := root.WriteFile("js-analysis.json", pretty.Bytes(), 0600); err != nil {
			return false
		}
		if _, err := root.Stat("js-analysis.md"); err != nil {
			md := strings.TrimSpace(resultText)
			if len(md) < 24 {
				md = fmt.Sprintf("# JS 静态分析摘要\n\n%s\n", strings.TrimSpace(delivery.Summary))
			}
			if len(md) < 24 {
				md = "# JS 静态分析摘要\n\n已完成交接 JS 材料的结构化静态分析并生成契约交付。"
			}
			_ = root.WriteFile("js-analysis.md", []byte(md), 0600)
		}
		return true
	}
	return false
}

func extractJSONCandidatesFromText(text string) []string {
	var out []string
	// 1. Scan fenced ```json ... ``` or ``` ... ``` blocks first.
	rest := text
	for {
		start := strings.Index(rest, "```")
		if start < 0 {
			break
		}
		rest = rest[start+3:]
		nl := strings.IndexByte(rest, '\n')
		if nl < 0 {
			break
		}
		rest = rest[nl+1:]
		end := strings.Index(rest, "```")
		if end < 0 {
			break
		}
		block := strings.TrimSpace(rest[:end])
		if strings.HasPrefix(block, "{") && strings.HasSuffix(block, "}") {
			out = append(out, block)
		}
		rest = rest[end+3:]
	}
	// 2. Fallback: outermost { ... } slice if text embeds a raw JSON object.
	if first := strings.IndexByte(text, '{'); first >= 0 {
		if last := strings.LastIndexByte(text, '}'); last > first {
			cand := strings.TrimSpace(text[first : last+1])
			if strings.Contains(cand, `"schema_version"`) {
				out = append(out, cand)
			}
		}
	}
	return out
}
