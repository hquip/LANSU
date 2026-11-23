package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"lansu/agent"
	"lansu/db"
	"lansu/llmrec"
	"lansu/mobile"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	actool "xbai/tool"
)

var androidActions = map[string]string{
	"android_inspect":        "inspect",
	"android_list_classes":   "list",
	"android_get_class":      "class",
	"android_find_refs":      "refs",
	"android_export_sources": "dump",
}

func (s *Server) androidTools() []actool.Tool {
	descriptions := map[string]string{
		"android_inspect":        "使用内置 Go 引擎读取当前工作区 APK/DEX 的包名、版本、Manifest、权限、组件与类数量。path 为当前任务/会话内文件，例如 uploads/app.apk；结果含输入哈希和报告路径。不操作手机。",
		"android_list_classes":   "分页列出当前工作区 APK/DEX 的类。path 指向已上传文件，query 可过滤类名，offset/limit 分页。返回真实总数与本地报告。",
		"android_get_class":      "使用内置 Go 引擎将指定 APK/DEX 类反编译为 Java。path 与 class 必填；完整源码自动保存为当前工作区的 class.java，内联预览可能截断。反编译结果不是原始源码或漏洞证明。",
		"android_find_refs":      "检索当前工作区 APK/DEX 中字符串、类型、方法或字段的引用。kind=string/type/method/field，query 为检索内容，class 可限定被引用成员所属类。返回实际 DEX、调用类/方法及匹配内容，支持分页。",
		"android_export_sources": "将当前工作区 APK/DEX 反编译导出为 sources.zip。默认仅应用自身包，query 可过滤类，all=true 才包含第三方库；产物归属当前任务/会话。不会覆盖输入或已有导出。",
	}
	out := []actool.Tool{}
	for _, name := range []string{"android_inspect", "android_list_classes", "android_get_class", "android_find_refs", "android_export_sources"} {
		name := name
		properties := map[string]any{"path": strParam("当前任务/会话工作区内 APK/DEX 路径，例如 uploads/app.apk")}
		required := []string{"path"}
		if name == "android_list_classes" || name == "android_find_refs" {
			properties["offset"] = map[string]any{"type": "integer", "minimum": 0}
			properties["limit"] = map[string]any{"type": "integer", "minimum": 1, "maximum": 1000}
		}
		if name == "android_list_classes" || name == "android_find_refs" || name == "android_export_sources" {
			properties["query"] = strParam("类名过滤或引用检索内容")
		}
		if name == "android_get_class" || name == "android_find_refs" {
			properties["class"] = strParam("完整类名或 DEX 描述符")
		}
		if name == "android_get_class" {
			required = append(required, "class")
		}
		if name == "android_find_refs" {
			properties["kind"] = map[string]any{"type": "string", "enum": []string{"string", "type", "method", "field"}}
			required = append(required, "kind")
		}
		if name == "android_export_sources" {
			properties["all"] = map[string]any{"type": "boolean", "description": "包含第三方库；默认 false"}
		}
		schema := objSchema(properties, required...)
		schema["additionalProperties"] = false
		out = append(out, wrTool(name, descriptions[name], schema, func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var req mobile.Request
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf("invalid Android analysis input"), nil
			}
			req.Action = androidActions[name]
			report, err := s.runAndroidAnalysis(ctx, req)
			if err != nil {
				result, marshalErr := jsonResult(map[string]any{"error": err.Error(), "report": report})
				result.IsError = true
				return result, marshalErr
			}
			return jsonResult(report)
		}))
	}
	return out
}

// Workspace identity comes exclusively from the current run, never tool input.
func (s *Server) runAndroidAnalysis(ctx context.Context, req mobile.Request) (mobile.Report, error) {
	var zero mobile.Report
	if s.m == nil {
		return zero, errors.New("workspace unavailable")
	}
	taskID := agent.RunInfoFrom(ctx).TaskID
	if taskID <= 0 {
		taskID, _ = strconv.ParseInt(llmrec.TaskIDFrom(ctx), 10, 64)
	}
	var workspace string
	if taskID > 0 {
		if err := s.captureTaskWritable(taskID); err != nil {
			return zero, err
		}
		id := strconv.FormatInt(taskID, 10)
		if s.engine == nil || !s.engine.beginTaskOperation(id) {
			return zero, errors.New("task is being deleted")
		}
		defer s.engine.decInflight(id)
		workspace = filepath.Join(s.m.dir, "tasks", id)
	} else {
		sessionID := agent.RunInfoFrom(ctx).SessionID
		if !safeChatID.MatchString(sessionID) {
			return zero, errors.New("requires current task or conversation context")
		}
		workspace = filepath.Join(s.m.dir, "sessions", sessionID)
	}
	if err := os.MkdirAll(workspace, 0700); err != nil {
		return zero, err
	}
	return s.androidAnalyzer.Analyze(ctx, workspace, req)
}

// SeedAndroidTools registers the 5 embedded Android analysis tools without
// forcing the android-analysis skill onto general Web/API agents at startup.
// Users who want Android analysis guidance can opt in via /system/skills or
// run `-configure-android`.
func SeedAndroidTools(pg *db.DB) error {
	bindings := json.RawMessage(`["worker","planner","mainagent","pentest"]`)
	for _, definition := range (&Server{}).androidTools() {
		schema, err := json.Marshal(definition.Spec().Parameters)
		if err != nil {
			return err
		}
		if err = pg.SeedTool(definition.Spec().Name, definition.Spec().Description, schema, bindings); err != nil {
			return err
		}
	}
	return nil
}

// ConfigureAndroidTools registers the embedded Android tools and explicitly
// enables the android-analysis skill for execution roles (worker, pentest).
func ConfigureAndroidTools(pg *db.DB) error {
	if err := SeedAndroidTools(pg); err != nil {
		return err
	}
	for _, key := range []string{"worker", "pentest"} {
		a, err := pg.GetAgentByKey(key)
		if err != nil {
			return err
		}
		if a == nil {
			continue
		}
		if err := pg.ToggleSkillVisibility(a.ID, "android-analysis", true); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) androidAnalyze(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	var req mobile.Request
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&req); err != nil {
		writeErr(w, 400, "invalid Android analysis request")
		return
	}
	ctx := llmrec.WithTaskID(r.Context(), fmt.Sprint(taskID))
	report, err := s.runAndroidAnalysis(ctx, req)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error(), "report": report})
		return
	}
	writeJSON(w, 200, report)
}
