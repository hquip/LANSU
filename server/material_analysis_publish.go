package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	session "xbai/session"
	actool "xbai/tool"
)

// This is an optional faster write path for the existing two-file handoff. It
// keeps the same completion hooks, artifact hashes, ownership and dual receipts.
func (s *Server) publishMaterialAnalysisTool() actool.Tool {
	return wrTool("publish_material_analysis", "保存当前JS/组件材料分析的JSON和Markdown，一次校验并写入指定交付文件，返回真实路径和哈希。支持直接传analysis+markdown，或先用Write分步写入工作区相对文件后再传analysis_file/markdown_file校验交付（避免大材料单次输出触发max_tokens截断）；只保存，不替Auto收取，不确认漏洞。", objSchema(map[string]any{
		"analysis":      map[string]any{"type": "object", "description": "本次契约规定的完整JSON对象（与analysis_file二选一）；JS严格使用lansu-js-analysis/v1字段；组件含summary和features数组"},
		"markdown":      strParam("简洁报告，保留依据、未知和下一步；不重复整份JSON（与markdown_file二选一）"),
		"analysis_file": strParam("可选：已写入当前工作区的相对JSON文件路径（如 js-analysis.json），大报告先用Write落盘再经本参数校验交付"),
		"markdown_file": strParam("可选：已写入当前工作区的相对Markdown文件路径（如 js-analysis.md）"),
	}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		if len(raw) > 2<<20 {
			return actool.Errorf("交付超过2 MiB，请按功能分批"), nil
		}
		var input struct {
			Analysis     json.RawMessage `json:"analysis"`
			Markdown     string          `json:"markdown"`
			AnalysisFile string          `json:"analysis_file"`
			MarkdownFile string          `json:"markdown_file"`
		}
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&input) != nil || !json.Valid(raw) || !utf8.Valid(raw) {
			return actool.Errorf("参数格式无效：需要analysis(或analysis_file)和markdown(或markdown_file)"), nil
		}
		frame, _ := ctx.Value(delegationContextKey{}).(*delegationContext)
		if frame == nil || (ctx.Err() != nil && !session.InSettlement(ctx)) {
			return actool.Errorf("需要当前运行的材料子会话"), nil
		}
		job, err := s.m.pg.DelegationForChild(frame.ConversationID)
		if err != nil || job == nil || job.State != "running" || job.AnalysisTaskID == nil || (job.AgentKey != "js_analyst" && job.AgentKey != "component_analyst") {
			return actool.Errorf("仅当前运行的JS/组件材料子会话可保存"), nil
		}
		root, err := os.OpenRoot(filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ChildConversationID)))
		if err != nil {
			return actool.Errorf("当前交付目录不可用"), nil
		}
		defer root.Close()
		if len(bytes.TrimSpace(input.Analysis)) == 0 && strings.TrimSpace(input.AnalysisFile) != "" {
			rel := filepath.Clean(strings.TrimSpace(input.AnalysisFile))
			if !filepath.IsLocal(rel) {
				return actool.Errorf("analysis_file必须为当前工作区内的相对路径"), nil
			}
			data, rErr := root.ReadFile(rel)
			if rErr != nil {
				return actool.Errorf("读取analysis_file失败: " + rErr.Error()), nil
			}
			if len(data) > 2<<20 {
				return actool.Errorf("analysis_file超过2 MiB，请按功能分批"), nil
			}
			input.Analysis = json.RawMessage(data)
		}
		if strings.TrimSpace(input.Markdown) == "" && strings.TrimSpace(input.MarkdownFile) != "" {
			rel := filepath.Clean(strings.TrimSpace(input.MarkdownFile))
			if !filepath.IsLocal(rel) {
				return actool.Errorf("markdown_file必须为当前工作区内的相对路径"), nil
			}
			data, rErr := root.ReadFile(rel)
			if rErr != nil {
				return actool.Errorf("读取markdown_file失败: " + rErr.Error()), nil
			}
			if len(data) > 2<<20 {
				return actool.Errorf("markdown_file超过2 MiB"), nil
			}
			input.Markdown = string(data)
		}
		if len(bytes.TrimSpace(input.Analysis)) == 0 || len(strings.TrimSpace(input.Markdown)) < 24 {
			return actool.Errorf("需要analysis对象(或analysis_file)和至少24字节的markdown摘要(或markdown_file)"), nil
		}
		stem := "component-analysis"
		if job.AgentKey == "js_analyst" {
			stem = "js-analysis"
			manifest, _, e := s.jsManifest(job)
			if e != nil || manifest == nil {
				return actool.Errorf("JS材料契约不可用"), nil
			}
			input.Analysis = json.RawMessage(normalizeJSDeliveryJSON(input.Analysis))
			if _, e = validateJSDelivery(input.Analysis, manifest); e != nil {
				return actool.Errorf(e.Error()), nil
			}
		} else if e := validateCompactComponentAnalysis(input.Analysis); e != nil {
			return actool.Errorf(e.Error()), nil
		}
		if len(job.OutputFiles) != 2 || !contains(job.OutputFiles, stem+".json") || !contains(job.OutputFiles, stem+".md") {
			return actool.Errorf("交付文件契约不匹配"), nil
		}
		var pretty bytes.Buffer
		if json.Indent(&pretty, input.Analysis, "", "  ") != nil {
			return actool.Errorf("analysis必须为有效JSON对象"), nil
		}
		files := []map[string]any{}
		for _, file := range []struct {
			name string
			body []byte
		}{{stem + ".json", pretty.Bytes()}, {stem + ".md", []byte(input.Markdown)}} {
			if err = root.WriteFile(file.name, file.body, 0600); err != nil {
				return actool.Errorf("交付保存失败；核对后重试本工具"), nil
			}
			files = append(files, map[string]any{"path": file.name, "bytes": len(file.body), "sha256": jsHash(file.body)})
		}
		return jsonResult(map[string]any{"saved": true, "files": files, "next": "JSON已校验且文件已保存，无需再用Shell/Read重复校验；给出简短结论即可。最终完整性及阅读覆盖仍由平台结算，Auto与执行者各自收取。"})
	})
}

func validateCompactComponentAnalysis(raw []byte) error {
	var value struct {
		Summary  string                       `json:"summary"`
		Features []map[string]json.RawMessage `json:"features"`
	}
	if json.Unmarshal(raw, &value) != nil || strings.TrimSpace(value.Summary) == "" || len(value.Features) == 0 {
		return fmt.Errorf("组件analysis需要非空summary和features数组；材料不足也需记录实际功能与未知")
	}
	for i, feature := range value.Features {
		var purpose string
		if json.Unmarshal(feature["purpose"], &purpose) != nil || strings.TrimSpace(purpose) == "" {
			return fmt.Errorf("features[%d]需要purpose", i)
		}
		for _, field := range []string{"entrypoints", "components", "data_flow", "risks", "validation_tasks"} {
			var items []json.RawMessage
			if json.Unmarshal(feature[field], &items) != nil || items == nil {
				return fmt.Errorf("features[%d].%s需要数组；无依据项使用[]", i, field)
			}
		}
	}
	return nil
}
