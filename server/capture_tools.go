package server

import (
	"context"
	"encoding/json"
	"fmt"
	"lansu/agent"
	"lansu/llmrec"
	"maps"
	"strconv"
	"xbai/permission"
	"xbai/tool"
)

// Agent runs carry native RunInfo. Older service callers still attach the
// recording context; never accept a model-supplied task_id as ownership.
func captureAgentTaskID(ctx context.Context) int64 {
	if id := agent.TaskEvidenceReviewID(ctx); id > 0 {
		return id
	}
	if id := agent.RunInfoFrom(ctx).TaskID; id > 0 {
		return id
	}
	id, _ := strconv.ParseInt(llmrec.TaskIDFrom(ctx), 10, 64)
	return id
}

func (s *Server) captureStatusTool() tool.Tool {
	return roTool("capture_status", "检查采集开关、记录代理是否就绪及已保存的流量条数；无包或采集报错时先调用此工具。返回的 proxy 是宿主地址，隔离命令需使用其自身 HTTP(S)_PROXY 环境变量，不复制宿主地址或证书路径。只查询状态，不读取平台配置、源码或凭据，不访问目标。",
		objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (tool.Result, error) {
			status := map[string]any{"enabled": false, "ready": false, "proxy": "", "count": int64(0)}
			if s.m == nil || s.m.traffic == nil {
				status["issue"] = "采集存储不可用；向操作者报告阻塞，不要检查平台数据库或源码"
			} else {
				if taskID := captureAgentTaskID(ctx); taskID > 0 {
					if bindings, err := s.m.traffic.CaptureBindings(taskID); err == nil && len(bindings) > 0 {
						count, err := s.agentTaskTrafficCount(taskID)
						if err != nil {
							return tool.Errorf("读取任务流量失败"), nil
						}
						status["enabled"], status["scope"], status["task_id"], status["count"] = true, "task", taskID, count
						for _, binding := range bindings {
							if binding.State == "active" {
								status["ready"], status["proxy"] = true, binding.Address
								break
							}
						}
						if status["ready"] == false {
							status["issue"] = "任务采集通道已封存，历史流量仍可读取"
						}
						return jsonResult(status)
					}
				}
				enabled, proxy := s.m.TrafficEnabled(), s.m.ProxyAddr()
				core, err := s.m.traffic.CaptureService()
				if err != nil {
					return tool.Errorf(fmt.Sprintf("采集运行时不可用：%v", err)), nil
				}
				running, _ := core.ProxyStatus()
				ready := enabled && running && proxy != ""
				status["enabled"], status["ready"] = enabled, ready
				if ready {
					status["proxy"] = proxy
				}
				count, err := s.m.traffic.Count()
				if err != nil {
					return tool.Errorf(fmt.Sprintf("读取流量计数失败：%v", err)), nil
				}
				status["count"] = count
				if !enabled {
					status["issue"] = "采集开关已关闭；需要留痕时请操作者开启"
				} else if !ready {
					status["issue"] = "采集已开启但记录代理未就绪；报告阻塞，不要自行查找其他本机代理端口或改为直连"
				} else if count == 0 {
					status["issue"] = "代理已就绪，尚无已保存的请求；后续目标交互使用此记录代理"
				}
			}
			body, err := json.Marshal(status)
			return tool.Text(string(body)), err
		})
}

func (s *Server) captureLinkageTools() []tool.Tool {
	schema := map[string]any{"type": "object", "properties": map[string]any{"binding_id": map[string]any{"type": "string"}, "action_id": map[string]any{"type": "string"}, "kind": map[string]any{"type": "string"}, "error": map[string]any{"type": "string"}}, "required": []string{"binding_id"}}
	out := []tool.Tool{s.captureStatusTool()}
	for _, name := range []string{"capture_task_bindings", "capture_task_records", "capture_action_begin", "capture_action_finish"} {
		name := name
		toolSchema := maps.Clone(schema)
		if name == "capture_task_bindings" {
			toolSchema = map[string]any{"type": "object", "properties": map[string]any{}}
		}
		if name == "capture_action_begin" {
			toolSchema["required"] = []string{"binding_id", "kind"}
		}
		if name == "capture_action_finish" {
			toolSchema["required"] = []string{"binding_id", "action_id"}
		}
		descriptions := map[string]string{
			"capture_task_bindings": "列出当前任务的设备采集通道，返回 binding_id、代理地址和状态。先用此工具选择通道。设备/App 标签由操作者声明。",
			"capture_task_records":  "读取当前任务指定通道的 HTTP、Hook 原始记录元数据和操作关联；时间候选不代表操作因果或漏洞成立。",
			"capture_action_begin":  "在当前任务的采集通道记录操作开始。kind 填操作名称，返回 action ID；随后操作设备，结束后调用 capture_action_finish。此工具只写本地操作账本，不操作设备。",
			"capture_action_finish": "结束当前任务通道的一次操作记录。action_id 来自 capture_action_begin；可提供 error。时间窗口内请求仅标为候选，不能宣称归因、App 身份或漏洞已确认。",
		}
		read := name == "capture_task_records" || name == "capture_task_bindings"
		out = append(out, tool.Define(tool.Definition{Name: name, Description: descriptions[name], Schema: toolSchema, ReadOnly: func(json.RawMessage) bool { return read }, Concurrent: func(json.RawMessage) bool { return read }, Inspect: func(context.Context, json.RawMessage, permission.PolicyContext) permission.CheckResult {
			return permission.Permit()
		}, Execute: func(ctx context.Context, raw json.RawMessage, execution *tool.ExecutionContext) (tool.Result, error) {
			var input struct {
				BindingID   string `json:"binding_id"`
				ActionID    string `json:"action_id"`
				Kind, Error string
			}
			if err := json.Unmarshal(raw, &input); err != nil {
				return tool.Result{}, err
			}
			if s.m == nil || s.m.traffic == nil {
				return tool.Errorf("capture store unavailable"), nil
			}
			taskID := captureAgentTaskID(ctx)
			if taskID <= 0 {
				return tool.Errorf("需要当前任务的执行上下文"), nil
			}
			if name == "capture_task_bindings" {
				values, err := s.m.traffic.CaptureBindings(taskID)
				if err != nil {
					return tool.Result{}, err
				}
				data, err := json.Marshal(values)
				return tool.Text(string(data)), err
			}
			binding, err := s.m.traffic.CaptureBinding(input.BindingID)
			if err != nil {
				return tool.Errorf("capture binding not found"), nil
			}
			if taskID != binding.TaskID {
				return tool.Errorf("采集绑定不属于当前任务；平台对话请使用对应任务的执行上下文"), nil
			}
			var value any
			switch name {
			case "capture_task_records":
				records, e := s.m.traffic.CaptureLinks(binding.ID)
				if e != nil {
					return tool.Result{}, e
				}
				hooks, e := s.m.traffic.CaptureHookRecords(binding.ID)
				if e != nil {
					return tool.Result{}, e
				}
				actions, e := s.m.traffic.CaptureActions(binding.ID)
				if e != nil {
					return tool.Result{}, e
				}
				value = map[string]any{"binding": binding, "traffic": records, "hooks": hooks, "actions": actions, "label_basis": "operator_declared"}
			case "capture_action_begin":
				callID := ""
				if execution != nil {
					callID = execution.ToolUseID
				}
				value, err = s.m.traffic.BeginCaptureAction(binding.ID, input.Kind, callID)
			case "capture_action_finish":
				action, e := s.m.traffic.CaptureAction(input.ActionID)
				if e != nil || action.BindingID != binding.ID {
					return tool.Errorf("action not found in this task capture binding"), nil
				}
				value, err = s.m.traffic.FinishCaptureAction(input.ActionID, input.Error)
			}
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			body, err := json.Marshal(value)
			if err != nil {
				return tool.Result{}, fmt.Errorf("capture response: %w", err)
			}
			return tool.Text(string(body)), nil
		}}))
	}
	return append(out, s.captureWorkflowTools()...)
}
