package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/go-sourcemap/sourcemap"
	"lansu/db"
	"xbai/audit"
	actool "xbai/tool"
)

const jsAnalysisContract = "lansu-js-analysis/v1"
const jsAnalysisDeliveryInstruction = `JS交付契约 lansu-js-analysis/v1：先用 inspect_js_material(part=bundle)，单个小来源可一次取得完整清单、AST和原文，bundle_available=true时无需重复读取同一材料；false时再用part=manifest获取来源和索引，沿next_offset读全需要的页；part=inventory读取已生成AST索引，part=source按原始字节范围读取重点并保存可续读进度。已有文件也可Read，但它不计入平台记录的原文阅读覆盖。
输出 js-analysis.json，严格使用：{"schema_version":1,"status":"analyzed|partial|needs_material","summary":"非空中文摘要","sources":[{"source_id":"清单中的真实ID","sha256":"原始哈希","limitations":[]}],"endpoints":[{"source_id":"真实ID","line":1,"path":"实际接口路径","method":"GET或UNKNOWN","confidence":"observed|inferred","basis":"代码依据"}],"data_flows":[{"source_id":"真实ID","line":1,"source":"输入来源","sink":"消费者","basis":"数据流依据","confidence":"observed|inferred"}],"validation_tasks":[{"id":"稳定标识","source_id":"真实ID","line":1,"hypothesis":"具体假设","entrypoint":"入口参数","prerequisites":[],"baseline":"正常对照","expected_if_vulnerable":"成立观察","expected_if_safe":"推翻观察"}],"material_requests":[{"source_id":"真实ID","reference":"缺失Chunk/Source Map或材料","reason":"必要性"}],"limitations":[]}。
sources 必须逐项覆盖全部输入；空集合必须使用 JSON 数组 []（绝不用空字符串 ""），schema_version 与 line 必须为整数（如 1 而非 "1"），单条 basis/summary 保持简明（<=200字）以防输出截断，无候选不编造验证任务。analyzed 表示本次分析已交付，不代表逐字读完、全部模块可用或漏洞已确认。原始采集截断、解析失败或索引受限需用 partial/needs_material 并写明限制；缺失必需模块交回 pentest 补采集。JS与TS的AST、解析状态、跨文件引用和Source Map索引是静态事实线索。不要自行取网或执行输入代码。平台在交付时校验JSON、来源/行号和验证工作包，并添加 computed_coverage（解析字节和实际工具读取范围），不能伪造该字段。另写 js-analysis.md 汇总接口、调用链、风险前提、缺失材料和给渗透执行者的下一步。`

type jsMaterialChunk struct {
	Path   string `json:"path"`
	Start  int    `json:"start"`
	End    int    `json:"end"`
	SHA256 string `json:"sha256"`
}
type jsMaterialSource struct {
	ID               string              `json:"source_id"`
	Name             string              `json:"name"`
	Resource         string              `json:"resource"`
	Bytes            int                 `json:"bytes"`
	Lines            int                 `json:"lines"`
	SHA256           string              `json:"sha256"`
	CaptureTruncated bool                `json:"capture_truncated"`
	Chunks           []jsMaterialChunk   `json:"chunks"`
	Inventory        string              `json:"inventory_file"`
	InventorySHA256  string              `json:"inventory_sha256"`
	Parsed           bool                `json:"parsed"`
	IndexComplete    bool                `json:"index_complete"`
	ParseError       string              `json:"parse_error,omitempty"`
	References       []audit.JSReference `json:"references"`
}
type jsMaterialRelation struct {
	SourceID  string `json:"source_id"`
	Kind      string `json:"kind"`
	Reference string `json:"reference"`
	TargetID  string `json:"target_id,omitempty"`
	State     string `json:"state"`
}
type jsAnalysisManifest struct {
	Contract  string               `json:"contract"`
	TaskID    int64                `json:"task_id"`
	Sources   []jsMaterialSource   `json:"sources"`
	Relations []jsMaterialRelation `json:"relations"`
	Scope     string               `json:"scope"`
	Delivery  string               `json:"delivery_contract"`
}

func jsHash(body []byte) string { return fmt.Sprintf("%x", sha256.Sum256(body)) }
func jsResource(value string) string {
	u, e := url.Parse(value)
	if e != nil {
		return ""
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

type jsFileMaterial struct {
	ID, Name, Resource string
	Body               []byte
}

func (s *Server) prepareJSMaterials(ctx context.Context, taskID int64, parent, relative string, trafficIDs []string, recordIDs []int64, files ...jsFileMaterial) (jsAnalysisManifest, []string, error) {
	m := jsAnalysisManifest{Contract: jsAnalysisContract, TaskID: taskID, Sources: []jsMaterialSource{}, Relations: []jsMaterialRelation{}, Scope: "saved_material_only", Delivery: jsAnalysisDeliveryInstruction}
	root, e := os.OpenRoot(parent)
	if e != nil {
		return m, nil, e
	}
	defer root.Close()
	if e = root.MkdirAll(relative, 0700); e != nil {
		return m, nil, e
	}
	paths := []string{}
	total := 0
	write := func(name string, body []byte) (string, error) {
		total += len(body)
		if total > 36<<20 {
			return "", errors.New("JS材料批次超过36 MiB，请分批")
		}
		path := filepath.Join(relative, name)
		if e := root.WriteFile(path, body, 0600); e != nil {
			return "", e
		}
		path = filepath.ToSlash(path)
		paths = append(paths, path)
		return path, nil
	}
	var add func(string, string, string, []byte, bool, bool) error
	add = func(id, name, resource string, body []byte, truncated, script bool) error {
		type embeddedSource struct{ id, name, resource, body string }
		embedded := []embeddedSource{}
		if len(m.Sources) >= 64 || len(body) > 16<<20 {
			return errors.New("JS来源数量或单文件16 MiB限制超出，请分批")
		}
		if !utf8.Valid(body) {
			return errors.New("JS材料需为UTF-8文本")
		}
		item := jsMaterialSource{ID: id, Name: name, Resource: resource, Bytes: len(body), Lines: strings.Count(string(body), "\n") + 1, SHA256: jsHash(body), CaptureTruncated: truncated, Chunks: []jsMaterialChunk{}, References: []audit.JSReference{}}
		for start := 0; start < len(body); {
			end := min(start+(1<<20), len(body))
			for end < len(body) && !utf8.RuneStart(body[end]) {
				end--
			}
			path, e := write(fmt.Sprintf("source-%d-part-%d.txt", len(m.Sources)+1, len(item.Chunks)+1), body[start:end])
			if e != nil {
				return e
			}
			item.Chunks = append(item.Chunks, jsMaterialChunk{path, start, end, jsHash(body[start:end])})
			start = end
		}
		var inventory any
		if strings.HasSuffix(strings.ToLower(name), ".map") {
			var sm struct {
				Version        int       `json:"version"`
				Sources        []string  `json:"sources"`
				SourcesContent []*string `json:"sourcesContent"`
				SourceRoot     string    `json:"sourceRoot"`
			}
			_, mapErr := sourcemap.Parse("", body)
			if e := json.Unmarshal(body, &sm); e != nil || sm.Version != 3 || len(sm.Sources) > 64 || mapErr != nil {
				item.ParseError = "无效或过大的Source Map"
			} else {
				item.Parsed = true
				item.IndexComplete = true
				inventory = map[string]any{"kind": "source_map", "sources": sm.Sources, "source_root": sm.SourceRoot, "embedded_sources": len(sm.SourcesContent), "network_requests": false}
				for i, ref := range sm.Sources {
					if sm.SourceRoot != "" {
						ref = strings.TrimRight(sm.SourceRoot, "/") + "/" + ref
					}
					item.References = append(item.References, audit.JSReference{Kind: "source_map_original", Reference: ref, Line: 1})
					if i < len(sm.SourcesContent) && sm.SourcesContent[i] != nil {
						base, _ := url.Parse(resource)
						target, e := url.Parse(ref)
						if e == nil && base != nil {
							embedded = append(embedded, embeddedSource{id: fmt.Sprintf("%s#map:%d", id, i), name: filepath.Base(sm.Sources[i]), resource: jsResource(base.ResolveReference(target).String()), body: *sm.SourcesContent[i]})
						}
					}
				}
			}
		} else if script {
			index, e := audit.InspectJavaScript(ctx, name, body)
			inventory = index
			item.Parsed = index.Parsed
			item.IndexComplete = index.IndexComplete
			item.References = index.References
			if e != nil {
				item.ParseError = "AST解析未完成；读取原文核查并说明限制"
			}
		} else {
			item.ParseError = "研究记录需要按原文分析，未当作JavaScript执行或解析"
			inventory = map[string]any{"kind": "research_record", "parsed": false}
		}
		if inventory == nil {
			inventory = map[string]any{"parsed": false, "reason": item.ParseError}
		}
		encoded, e := json.MarshalIndent(inventory, "", "  ")
		if e != nil {
			return e
		}
		item.Inventory, e = write(fmt.Sprintf("source-%d-index.json", len(m.Sources)+1), encoded)
		if e != nil {
			return e
		}
		item.InventorySHA256 = jsHash(encoded)
		m.Sources = append(m.Sources, item)
		for _, original := range embedded {
			if e = add(original.id, original.name, original.resource, []byte(original.body), truncated, true); e != nil {
				return e
			}
		}
		return ctx.Err()
	}
	for _, id := range trafficIDs {
		if s.m.traffic == nil {
			return m, nil, errors.New("采集存储不可用")
		}
		body, meta, e := s.m.traffic.TaskResponseMaterialBounded(ctx, taskID, id, 16<<20)
		if e != nil {
			return m, nil, e
		}
		resource := jsResource(fmt.Sprint(meta["url"]))
		u, _ := url.Parse(resource)
		name := "response.js"
		if u != nil && filepath.Base(u.Path) != "." && u.Path != "" {
			name = filepath.Base(u.Path)
		}
		truncated, _ := meta["capture_truncated"].(bool)
		if e = add("traffic:"+id, name, resource, body, truncated, true); e != nil {
			return m, nil, e
		}
	}
	for _, id := range recordIDs {
		item, e := s.m.pg.ResearchItem(ctx, taskID, id)
		if e != nil {
			return m, nil, errors.New("研究记录不属于本任务")
		}
		body, _ := json.MarshalIndent(item, "", "  ")
		if e = add(fmt.Sprintf("record:%d", id), "record.json", "", body, false, false); e != nil {
			return m, nil, e
		}
	}
	for _, file := range files {
		if e := add(file.ID, file.Name, file.Resource, file.Body, false, true); e != nil {
			return m, nil, e
		}
	}
	for _, source := range m.Sources {
		for _, ref := range source.References {
			relation := jsMaterialRelation{SourceID: source.ID, Kind: ref.Kind, Reference: ref.Reference, State: "missing"}
			base, _ := url.Parse(source.Resource)
			target, _ := url.Parse(ref.Reference)
			if ref.Kind == "module" && target != nil && target.Scheme == "" && !strings.HasPrefix(ref.Reference, ".") && !strings.HasPrefix(ref.Reference, "/") {
				relation.State = "external_or_unresolved"
				m.Relations = append(m.Relations, relation)
				continue
			}
			if base != nil && target != nil {
				resolved := jsResource(base.ResolveReference(target).String())
				matches := []string{}
				for _, candidate := range m.Sources {
					if candidate.Resource == "" {
						continue
					}
					match := candidate.Resource == resolved
					if !match && ref.Kind == "module" && filepath.Ext(target.Path) == "" {
						for _, ext := range []string{".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"} {
							match = match || candidate.Resource == resolved+ext || candidate.Resource == strings.TrimRight(resolved, "/")+"/index"+ext
						}
					}
					if match {
						matches = append(matches, candidate.ID)
					}
				}
				if len(matches) == 1 {
					relation.TargetID = matches[0]
					relation.State = "resolved"
				} else if len(matches) > 1 {
					relation.State = "ambiguous"
				}
			}
			m.Relations = append(m.Relations, relation)
		}
	}
	return m, paths, nil
}

func (s *Server) jsManifest(job *db.AgentDelegation) (*jsAnalysisManifest, string, error) {
	if job.AgentKey != "js_analyst" || job.AnalysisTaskID == nil {
		return nil, "", nil
	}
	parent := filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ParentConversationID))
	root, e := os.OpenRoot(parent)
	if e != nil {
		return nil, "", e
	}
	defer root.Close()
	for _, path := range job.InputFiles {
		if filepath.Base(path) != "manifest.json" {
			continue
		}
		file, e := root.Open(path)
		if e != nil {
			return nil, "", e
		}
		body, e := io.ReadAll(io.LimitReader(file, (256<<10)+1))
		file.Close()
		if e != nil || len(body) > 256<<10 {
			return nil, "", errors.New("JS清单超出限制")
		}
		var m jsAnalysisManifest
		if json.Unmarshal(body, &m) != nil {
			return nil, "", errors.New("JS清单无效")
		}
		if m.Contract != jsAnalysisContract {
			return nil, "", nil
		}
		if m.TaskID != *job.AnalysisTaskID || len(m.Sources) == 0 {
			return nil, "", errors.New("JS来源归属无效")
		}
		return &m, parent, nil
	}
	return nil, "", nil
}

func (s *Server) inspectJSMaterialTool() actool.Tool {
	return roTool("inspect_js_material", "JS材料专员的离线读取：bundle将单个小来源的完整清单、AST和原文合为一次有大小限制的返回；不适合时按manifest/inventory/source分页。source读取持久保存覆盖范围。只读本委派绑定材料，不发请求；沿next_offset续读，程序解析覆盖不等于模型原文阅读覆盖。", objSchema(map[string]any{"part": map[string]any{"type": "string", "enum": []string{"bundle", "manifest", "inventory", "source"}}, "source_id": strParam("清单中的真实source_id"), "offset": map[string]any{"type": "integer", "minimum": 0}, "length": map[string]any{"type": "integer", "minimum": 4, "maximum": 8192}, "snapshot_sha256": strParam("分页时沿用首轮哈希")}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var req struct {
			Part     string `json:"part"`
			SourceID string `json:"source_id"`
			Offset   int    `json:"offset"`
			Length   int    `json:"length"`
			Snapshot string `json:"snapshot_sha256"`
		}
		if json.Unmarshal(raw, &req) != nil || req.Offset < 0 || req.Length < 0 || req.Length > 8192 || req.Length > 0 && req.Length < 4 {
			return actool.Errorf("JS分页参数无效"), nil
		}
		if req.Part == "" {
			req.Part = "manifest"
		}
		if req.Length == 0 {
			req.Length = 8192
		}
		frame, _ := ctx.Value(delegationContextKey{}).(*delegationContext)
		if frame == nil {
			return actool.Errorf("需要JS材料子会话"), nil
		}
		job, e := s.m.pg.DelegationForChild(frame.ConversationID)
		if e != nil || job == nil || job.AgentKey != "js_analyst" || job.State != "running" {
			return actool.Errorf("仅当前运行的JS材料子会话可读取"), nil
		}
		manifest, parent, e := s.jsManifest(job)
		if e != nil || manifest == nil {
			return actool.Errorf("本会话没有JS材料契约"), nil
		}
		reads, e := s.m.pg.JSMaterialReads(ctx, job.ID)
		if e != nil {
			return actool.Errorf("JS阅读进度不可用"), nil
		}
		root, e := os.OpenRoot(parent)
		if e != nil {
			return actool.Errorf("JS材料目录不可用"), nil
		}
		defer root.Close()
		if req.Part == "bundle" {
			if req.Offset != 0 || req.SourceID != "" || req.Snapshot != "" {
				return actool.Errorf("bundle读取整个小来源，不接收分页偏移或source_id；分页请用source/inventory"), nil
			}
			return s.jsMaterialBundle(ctx, job, manifest, root)
		}
		var body []byte
		var selected *jsMaterialSource
		if req.Part == "manifest" {
			body, _ = json.Marshal(manifest)
		} else {
			for i := range manifest.Sources {
				if manifest.Sources[i].ID == req.SourceID {
					selected = &manifest.Sources[i]
					break
				}
			}
			if selected == nil {
				return actool.Errorf("source_id不属于本委派"), nil
			}
			if req.Part == "inventory" {
				file, err := root.Open(selected.Inventory)
				if err != nil {
					return actool.Errorf("索引不存在"), nil
				}
				body, e = io.ReadAll(io.LimitReader(file, (5<<20)+1))
				file.Close()
				if e != nil || len(body) > 5<<20 || jsHash(body) != selected.InventorySHA256 {
					return actool.Errorf("索引无法读取"), nil
				}
			} else if req.Part == "source" {
				if req.Offset > selected.Bytes {
					return actool.Errorf("offset超出材料范围"), nil
				}
				body, e = readJSSourceRange(root, *selected, req.Offset, min(selected.Bytes, req.Offset+req.Length))
				if e != nil {
					return actool.Errorf(e.Error()), nil
				}
			} else {
				return actool.Errorf("part无效"), nil
			}
		}
		snapshot := jsHash(body)
		total := len(body)
		start := req.Offset
		end := min(total, start+req.Length)
		if req.Part == "source" {
			snapshot = selected.SHA256
			total = selected.Bytes
			start = 0
			end = len(body)
		}
		if req.Snapshot != "" && req.Snapshot != snapshot {
			return jsonResult(map[string]any{"changed": true, "snapshot_sha256": snapshot, "next_offset": 0, "complete": false})
		}
		if start > len(body) || start < len(body) && !utf8.RuneStart(body[start]) {
			return actool.Errorf("offset必须沿next_offset读取"), nil
		}
		for end < len(body) && end > start && !utf8.RuneStart(body[end]) {
			end--
		}
		for end > start && !utf8.Valid(body[start:end]) {
			end--
		}
		pageEnd := end
		if req.Part == "source" {
			pageEnd = req.Offset + end
			progress, err := s.m.pg.RecordJSMaterialRead(ctx, job.ID, selected.ID, selected.SHA256, req.Offset, pageEnd, selected.Bytes)
			if err != nil {
				return actool.Errorf("保存JS阅读进度失败"), nil
			}
			reads[selected.ID] = progress
		}
		return jsonResult(map[string]any{"part": req.Part, "source_id": req.SourceID, "content": string(body[start:end]), "offset": req.Offset, "next_offset": pageEnd, "total_bytes": total, "complete": pageEnd == total, "snapshot_sha256": snapshot, "source_read_progress": reads})
	})
}

func readJSSourceRange(root *os.Root, source jsMaterialSource, start, end int) ([]byte, error) {
	result := []byte{}
	for _, chunk := range source.Chunks {
		if chunk.End <= start || chunk.Start >= end {
			continue
		}
		f, e := root.Open(chunk.Path)
		if e != nil {
			return nil, e
		}
		body, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		f.Close()
		if e != nil || len(body) != chunk.End-chunk.Start || jsHash(body) != chunk.SHA256 {
			return nil, errors.New("JS材料分片哈希不一致")
		}
		result = append(result, body[max(0, start-chunk.Start):min(len(body), end-chunk.Start)]...)
	}
	if len(result) != end-start {
		return nil, errors.New("JS材料分片缺失")
	}
	return result, nil
}
