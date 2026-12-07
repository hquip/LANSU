package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"lansu/capture"
	"lansu/db"
	"lansu/intercept"
	"lansu/traffic"
	"net/http"
	"strconv"
	"strings"
	"time"
	"xbai/permission"
	"xbai/tool"
)

func captureStepName(raw json.RawMessage) string {
	var input struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(raw, &input)
	return input.Name
}

func wxQARead(name string) bool {
	return name == "capx_wxdesk_screenshot" || name == "capx_wxdesk_snapshot"
}

func wxQAWrite(name string) bool {
	return name == "capx_wxdesk_tap" || name == "capx_wxdesk_input" || name == "capx_wxdesk_click"
}

func (s *Server) approveWXQAStep(ctx context.Context, taskID int64, raw json.RawMessage) bool {
	if s.m.interceptor == nil || ctx.Err() != nil {
		return false
	}
	const name = "capture_device_step"
	convID := intercept.ConvIDFromContext(ctx)
	agentKey, _ := ctx.Value(toolAgentKey{}).(string)
	if agentKey == "" && convID != 0 && s.m.pg != nil {
		if c, err := s.m.pg.GetConversation(convID); err == nil && c != nil {
			agentKey = c.AgentKey
		}
	}
	ctx = intercept.WithTaskContextFallback(ctx, strconv.FormatInt(taskID, 10), agentKey)
	ctx = intercept.WithCall(ctx, name, raw)
	return s.m.interceptor.HandleAsk(ctx, convID, intercept.Decision{
		Action: "ask", Source: "rule", RuleName: "miniapp_qa_manual", Message: "确认对当前任务绑定的小程序窗口执行这一次 QA 操作",
		TimeoutEnabled: true, TimeoutSeconds: 300, TimeoutAction: "deny",
	}, name, raw) && ctx.Err() == nil
}

func (s *Server) captureTaskWritable(taskID int64) error {
	if s.m == nil || s.m.pg == nil {
		return errors.New("task store unavailable")
	}
	task, err := s.m.pg.GetTask(taskID)
	if err != nil {
		return err
	}
	if task == nil {
		return errors.New("task not found")
	}
	archive, err := s.m.pg.GetTaskArchiveByTask(taskID)
	if err != nil {
		return err
	}
	if archive != nil && archive.State != db.ArchiveFailed {
		return errors.New("task is archived or archiving")
	}
	return nil
}
func (s *Server) captureBindingForAgent(ctx context.Context, id string) (traffic.CaptureBinding, error) {
	var zero traffic.CaptureBinding
	taskID := captureAgentTaskID(ctx)
	if taskID <= 0 {
		return zero, errors.New("requires current task context")
	}
	b, err := s.m.traffic.CaptureBinding(id)
	if err != nil {
		return b, err
	}
	if b.TaskID != taskID {
		return zero, errors.New("capture binding is outside current task")
	}
	return b, s.captureTaskWritable(taskID)
}
func (s *Server) captureWorkflowTools() []tool.Tool {
	names := map[string]string{
		"capture_task_exchange":     "读取当前任务通道中指定 HTTP 记录的请求、响应头及正文预览。输入 binding_id、traffic_id、offset、limit；二进制保留 Base64，预览哈希不是完整证据哈希。",
		"capture_task_hook":         "分页读取当前任务通道的原始 Hook 字节。输入 binding_id、event_id、offset、limit。返回真实截断状态；不得把缺片当成完整 HTTP。",
		"capture_devices":           "列出可选择的 Android 设备、iOS 准备状态或微信进程。先读取候选，再为当前任务明确指定 serial/PID；不自动操作或登录个人微信。",
		"capture_prepare":           "为当前任务准备或恢复采集通道；输入 platform、device、app、pid。返回 binding_id。只创建本地通道，不修改设备网络。",
		"capture_device_start":      "启动当前任务通道的 Android ADB、指定 PID 的微信或 iOS 专用 VPN 采集。输入 binding_id、options；主动操作必须由操作者开启。",
		"capture_device_step":       "执行当前任务的一次设备操作并自动记录起止、等待异步流量、重组已捕获的 Hook 数据，返回操作结果和候选流量。输入 binding_id、name（capx_mobile_* 或所选窗口 capx_wxdesk_*）、args、settle_ms。不会自动确认漏洞。",
		"capture_device_stop":       "停止当前任务通道及其拥有的设备采集，恢复本次 Android 代理修改，保留历史记录。",
		"capture_stream_reassemble": "按当前任务的真实 Hook stream ID 和字节偏移重组 HTTP/1 或 HTTP/2。输入 binding_id、stream_id、scheme。缺片或截断保留原始记录。",
	}
	out := []tool.Tool{}
	for _, name := range []string{"capture_task_exchange", "capture_task_hook", "capture_devices", "capture_prepare", "capture_device_start", "capture_device_step", "capture_device_stop", "capture_stream_reassemble"} {
		description := names[name]
		name := name
		properties := map[string]any{"binding_id": map[string]any{"type": "string"}}
		required := []string{"binding_id"}
		switch name {
		case "capture_task_exchange", "capture_task_hook":
			field := "traffic_id"
			if name == "capture_task_hook" {
				field = "event_id"
			}
			properties[field] = map[string]any{"type": "string"}
			required = append(required, field)
			properties["offset"] = map[string]any{"type": "integer", "minimum": 0}
			properties["limit"] = map[string]any{"type": "integer", "minimum": 1, "maximum": 8192}
		case "capture_devices":
			properties = map[string]any{"platform": map[string]any{"type": "string", "enum": []string{"android", "ios", "wechat"}}}
			required = []string{"platform"}
		case "capture_prepare":
			properties = map[string]any{"platform": map[string]any{"type": "string", "enum": []string{"browser", "android", "ios", "wechat", "generic"}}, "device": map[string]any{"type": "string"}, "app": map[string]any{"type": "string"}, "pid": map[string]any{"type": "integer"}}
			required = []string{"platform"}
		case "capture_device_start":
			properties["options"] = map[string]any{"type": "object", "properties": map[string]any{
				"install_ca":   map[string]any{"type": "boolean", "description": "Android: push CA installation entry; phone confirmation still required"},
				"pids":         map[string]any{"type": "array", "items": map[string]any{"type": "integer", "minimum": 1}, "maxItems": 16, "description": "WeChat PIDs explicitly chosen for this task"},
				"attach_tls":   map[string]any{"type": "boolean", "description": "Host-process TLS Hook; requires an explicit host PID"},
				"wda_endpoint": map[string]any{"type": "string", "description": "iOS WDA loopback forward, e.g. http://127.0.0.1:8100"},
				"wda_session":  map[string]any{"type": "string"},
				"vpn":          map[string]any{"type": "object", "properties": map[string]any{"listen_addr": map[string]any{"type": "string"}, "endpoint": map[string]any{"type": "string"}, "routes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "http_ports": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}}, "required": []string{"listen_addr", "endpoint", "routes"}},
			}}
		case "capture_device_step":
			properties["name"] = map[string]any{"type": "string", "enum": []string{"capx_mobile_snapshot", "capx_mobile_screenshot", "capx_mobile_status", "capx_mobile_tap", "capx_mobile_input", "capx_mobile_swipe", "capx_mobile_key", "capx_mobile_back", "capx_mobile_home", "capx_mobile_launch", "capx_wxdesk_screenshot", "capx_wxdesk_snapshot", "capx_wxdesk_tap", "capx_wxdesk_input", "capx_wxdesk_click", "capx_wxhook_net_events"}}
			properties["args"] = map[string]any{"type": "object", "additionalProperties": true, "description": "微信 QA：提供已绑定 window_id；tap 填 x/y/width/height（截图像素）；click 填 snapshot 返回的 element_id（元素 id）和 observation；input 填 value。每次写操作需人工审批。iOS taps use UIKit points."}
			properties["settle_ms"] = map[string]any{"type": "integer", "minimum": 0, "maximum": 5000}
			required = append(required, "name")
		case "capture_stream_reassemble":
			properties["stream_id"] = map[string]any{"type": "string"}
			properties["scheme"] = map[string]any{"type": "string", "enum": []string{"http", "https"}}
			required = append(required, "stream_id", "scheme")
		}
		out = append(out, tool.Define(tool.Definition{Name: name, Description: description, Schema: map[string]any{"type": "object", "properties": properties, "required": required}, ReadOnly: func(raw json.RawMessage) bool {
			return name == "capture_devices" || name == "capture_task_exchange" || name == "capture_task_hook" ||
				(name == "capture_device_step" && wxQARead(captureStepName(raw)))
		}, Concurrent: func(json.RawMessage) bool {
			return name == "capture_devices" || name == "capture_task_exchange" || name == "capture_task_hook"
		}, Inspect: func(_ context.Context, raw json.RawMessage, _ permission.PolicyContext) permission.CheckResult {
			if name == "capture_device_step" && wxQARead(captureStepName(raw)) {
				return permission.Permit()
			}
			if name == "capture_device_start" || name == "capture_device_step" {
				return permission.ConfirmAction("task device capture operation")
			}
			return permission.Permit()
		}, Execute: func(ctx context.Context, raw json.RawMessage, execution *tool.ExecutionContext) (tool.Result, error) {
			if s.m == nil || s.m.traffic == nil {
				return tool.Errorf("capture store unavailable"), nil
			}
			var input struct {
				BindingID                           string
				Platform, Device, App, Name, Scheme string
				PID                                 uint32
				StreamID                            string
				Args                                json.RawMessage
				Options                             traffic.DeviceCaptureOptions
				SettleMS                            *int
			}
			// JSON uses normal API names; keep the shared workflow independent of model-supplied task IDs.
			var fields map[string]json.RawMessage
			var recordID, eventID string
			var offset, limit int
			if err := json.Unmarshal(raw, &fields); err != nil {
				return tool.Result{}, err
			}
			for key, target := range map[string]any{"binding_id": &input.BindingID, "platform": &input.Platform, "device": &input.Device, "app": &input.App, "pid": &input.PID, "name": &input.Name, "scheme": &input.Scheme, "stream_id": &input.StreamID, "args": &input.Args, "options": &input.Options, "settle_ms": &input.SettleMS, "traffic_id": &recordID, "event_id": &eventID, "offset": &offset, "limit": &limit} {
				if value, ok := fields[key]; ok {
					if err := json.Unmarshal(value, target); err != nil {
						return tool.Result{}, err
					}
				}
			}
			var value any
			var err error
			if name == "capture_devices" {
				taskID := captureAgentTaskID(ctx)
				if taskID <= 0 {
					return tool.Errorf("requires current task context"), nil
				}
				if err = s.captureTaskWritable(taskID); err != nil {
					return tool.Errorf(err.Error()), nil
				}
				core, e := s.m.traffic.CaptureService()
				if e != nil {
					return tool.Result{}, e
				}
				apiName := ""
				args := json.RawMessage("{}")
				switch input.Platform {
				case "android":
					apiName = "capx_mobile_devices"
					args = json.RawMessage("{\"platform\":\"android\"}")
				case "ios":
					apiName = "capx_mobile_ios_setup"
				case "wechat":
					procs, pErr := core.CallTool(ctx, "capx_wxhook_procs", args)
					if pErr != nil {
						return tool.Errorf(pErr.Error()), nil
					}
					windows, _ := core.CallTool(ctx, "capx_wxdesk_windows", args)
					mpInstances, _ := core.CallTool(ctx, "capx_mp_instances", args)
					return jsonResult(map[string]any{
						"platform":            "wechat",
						"wechat_processes":    procs,
						"self_hosted_windows": windows,
						"mp_instances":        mpInstances,
					})
				default:
					return tool.Errorf("choose android/ios/wechat"), nil
				}
				result, e := core.CallTool(ctx, apiName, args)
				if e != nil {
					return tool.Errorf(e.Error()), nil
				}
				return capture.ToolResult(result)
			} else if name == "capture_prepare" {
				taskID := captureAgentTaskID(ctx)
				if taskID <= 0 {
					return tool.Errorf("requires current task context"), nil
				}
				if err = s.captureTaskWritable(taskID); err != nil {
					return tool.Errorf(err.Error()), nil
				}
				bindings, e := s.m.traffic.CaptureBindings(taskID)
				if e != nil {
					return tool.Result{}, e
				}
				var chosen traffic.CaptureBinding
				for _, b := range bindings {
					if b.Platform == input.Platform && b.Device == input.Device && b.App == input.App && b.PID == input.PID {
						chosen = b
						break
					}
				}
				if chosen.ID != "" {
					value, err = s.m.traffic.ResumeCaptureBinding(chosen.ID)
				} else {
					value, err = s.m.traffic.CreateCaptureBinding(traffic.CaptureBinding{TaskID: taskID, Platform: input.Platform, Device: input.Device, App: input.App, PID: input.PID})
				}
				if err == nil {
					if prepared, ok := value.(traffic.CaptureBinding); ok && prepared.ID != "" && prepared.State == "active" && s.m != nil && s.m.pg != nil {
						if row, rowErr := s.m.pg.AgentTaskRun(taskID); rowErr == nil && row != nil && row.CaptureRequired {
							needSync := row.CaptureBindingID == ""
							if !needSync && row.CaptureBindingID != prepared.ID {
								if current, curErr := s.m.traffic.CaptureBinding(row.CaptureBindingID); curErr != nil || current.State != "active" {
									needSync = true
								}
							}
							if needSync {
								if _, syncErr := s.m.pg.Exec(`UPDATE agent_task_runs SET capture_binding_id=$2,updated_at=now() WHERE task_id=$1`, taskID, prepared.ID); syncErr != nil {
									err = syncErr
								}
							}
						}
					}
				}
				if err == nil {
					err = s.m.SetTrafficEnabled(true)
				}
			} else {
				b, e := s.captureBindingForAgent(ctx, input.BindingID)
				if e != nil {
					return tool.Errorf(e.Error()), nil
				}
				switch name {
				case "capture_task_exchange":
					value, err = s.m.traffic.ReadCaptureExchange(ctx, b.ID, recordID, offset, limit)
				case "capture_task_hook":
					value, err = s.m.traffic.ReadCaptureHook(b.ID, eventID, offset, limit)
				case "capture_device_start":
					value, err = s.m.traffic.StartCaptureDevice(b.ID, input.Options)
				case "capture_device_stop":
					err = s.m.traffic.StopCaptureBinding(b.ID)
					value = map[string]any{"state": "stopped"}
				case "capture_stream_reassemble":
					value, err = s.m.traffic.ReassembleCaptureStream(b.ID, input.StreamID, input.Scheme)
				case "capture_device_step":
					if wxQAWrite(input.Name) {
						if b.Platform != "wechat" || b.State != "active" {
							return tool.Errorf("需要当前任务的活动微信通道"), nil
						}
						if !s.approveWXQAStep(ctx, b.TaskID, raw) {
							return tool.Errorf("小程序 QA 操作未获人工批准，未执行"), nil
						}
						if _, err := s.captureBindingForAgent(ctx, b.ID); err != nil {
							return tool.Errorf(err.Error()), nil
						}
					}
					settle := 1000
					if input.SettleMS != nil {
						settle = *input.SettleMS
					}
					if len(input.Args) == 0 {
						input.Args = json.RawMessage("{}")
					}
					callID := ""
					if execution != nil {
						callID = execution.ToolUseID
					}
					step, e := s.m.traffic.RunCaptureDeviceStep(ctx, b.ID, input.Name, input.Args, callID, time.Duration(settle)*time.Millisecond)
					value = step
					err = e
					if e == nil && step.ToolResult != nil {
						result, convertErr := capture.ToolResult(step.ToolResult)
						if convertErr != nil {
							return tool.Result{}, convertErr
						}
						metadata, _ := json.Marshal(map[string]any{"action": step.Action, "traffic": step.Traffic, "streams": step.Streams})
						result.Output += "\nTask capture linkage: " + string(metadata)
						return result, nil
					}
				}
			}
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			return jsonResult(value)
		}}))
	}
	return out
}

func (s *Server) captureCatalog(w http.ResponseWriter, r *http.Request) {
	out := []map[string]any{}
	for _, spec := range capture.Catalog() {
		if spec.Name == "capx_runtime_shutdown" || spec.Name == "capx_api" {
			continue
		}
		out = append(out, map[string]any{"name": spec.Name, "description": spec.Description, "method": spec.Method, "path": spec.Path, "schema": spec.Schema, "active": spec.Active})
	}
	writeJSON(w, 200, out)
}
func (s *Server) captureNativeCall(w http.ResponseWriter, r *http.Request) {
	store := s.captureBindingStore(w)
	if store == nil {
		return
	}
	var input struct {
		Name string
		Args json.RawMessage
	}
	if decode(r, &input) != nil {
		writeErr(w, 400, "invalid capture tool invocation")
		return
	}
	if input.Name == "capx_runtime_shutdown" || input.Name == "capx_api" {
		writeErr(w, 403, "runtime manager operations are not part of the embedded workbench")
		return
	}
	exists := false
	for _, spec := range capture.Catalog() {
		if spec.Name == input.Name {
			exists = true
			break
		}
	}
	if !exists {
		writeErr(w, 404, "unknown capture feature")
		return
	}
	core, err := store.CaptureService()
	if err != nil {
		writeErr(w, 503, err.Error())
		return
	}
	if len(input.Args) == 0 {
		input.Args = json.RawMessage("{}")
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	value, err := core.CallTool(ctx, input.Name, input.Args)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if s.m.pg != nil && (input.Name == "capx_proxy_start" || input.Name == "capx_proxy_stop" || input.Name == "capx_setup_prepare") {
		running, _ := core.ProxyStatus()
		if err = s.m.SetTrafficEnabled(running || store.HasActiveChannels()); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, value)
}
func (s *Server) captureRuntime(w http.ResponseWriter, r *http.Request) {
	store := s.captureBindingStore(w)
	if store == nil {
		return
	}
	core, err := store.CaptureService()
	if err != nil {
		writeErr(w, 503, err.Error())
		return
	}
	if r.Method == "POST" {
		if err = core.RecoverDevices(); err != nil {
			writeErr(w, 409, err.Error())
			return
		}
	}
	writeJSON(w, 200, core.RuntimeInfo(r.URL.Query().Get("probe") == "1"))
}
func (s *Server) captureDeviceStart(w http.ResponseWriter, r *http.Request) {
	store := s.captureBindingStore(w)
	if store == nil {
		return
	}
	var options traffic.DeviceCaptureOptions
	if decode(r, &options) != nil {
		writeErr(w, 400, "invalid device capture options")
		return
	}
	binding, err := store.CaptureBinding(r.PathValue("binding"))
	if err != nil {
		writeErr(w, 404, "capture binding not found")
		return
	}
	if err = s.captureTaskWritable(binding.TaskID); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	value, err := store.StartCaptureDevice(binding.ID, options)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, value)
}
func (s *Server) captureBindingResume(w http.ResponseWriter, r *http.Request) {
	store := s.captureBindingStore(w)
	if store == nil {
		return
	}
	b, err := store.CaptureBinding(r.PathValue("binding"))
	if err != nil {
		writeErr(w, 404, "capture binding not found")
		return
	}
	if err = s.captureTaskWritable(b.TaskID); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	b, err = store.ResumeCaptureBinding(b.ID)
	if err == nil {
		err = s.m.SetTrafficEnabled(true)
	}
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, b)
}
func (s *Server) captureReassemble(w http.ResponseWriter, r *http.Request) {
	store := s.captureWritableBinding(w, r)
	if store == nil {
		return
	}
	var input struct{ StreamID, Scheme string }
	var fields map[string]string
	if decode(r, &fields) != nil {
		writeErr(w, 400, "invalid Hook stream")
		return
	}
	input.StreamID = fields["stream_id"]
	input.Scheme = fields["scheme"]
	value, err := store.ReassembleCaptureStream(r.PathValue("binding"), input.StreamID, input.Scheme)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, value)
}
func (s *Server) captureVPNConfig(w http.ResponseWriter, r *http.Request) {
	store := s.captureBindingStore(w)
	if store == nil {
		return
	}
	b, err := store.CaptureBinding(r.PathValue("binding"))
	if err != nil || b.Platform != "ios" {
		writeErr(w, 404, "iOS capture binding not found")
		return
	}
	core, err := store.CaptureService()
	if err != nil {
		writeErr(w, 503, err.Error())
		return
	}
	config, err := core.LinkedVPNConfig(b.ID)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"lansu-%s.conf\"", strings.ToLower(b.ID[:8])))
	w.Write([]byte(config))
}

func (s *Server) captureDeviceStep(w http.ResponseWriter, r *http.Request) {
	store := s.captureBindingStore(w)
	if store == nil {
		return
	}
	var input struct {
		Name     string
		Args     json.RawMessage
		SettleMS *int `json:"settle_ms"`
	}
	if decode(r, &input) != nil {
		writeErr(w, 400, "invalid device action")
		return
	}
	b, err := store.CaptureBinding(r.PathValue("binding"))
	if err != nil {
		writeErr(w, 404, "capture binding not found")
		return
	}
	if err = s.captureTaskWritable(b.TaskID); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	settle := 1000
	if input.SettleMS != nil {
		settle = *input.SettleMS
	}
	if len(input.Args) == 0 {
		input.Args = json.RawMessage("{}")
	}
	result, err := store.RunCaptureDeviceStep(r.Context(), b.ID, input.Name, input.Args, "", time.Duration(settle)*time.Millisecond)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

func (s *Server) captureExchange(w http.ResponseWriter, r *http.Request) {
	store := s.captureBindingStore(w)
	if store == nil {
		return
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	value, err := store.ReadCaptureExchange(r.Context(), r.PathValue("binding"), r.PathValue("traffic_id"), offset, limit)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, value)
}

func (s *Server) captureWritableBinding(w http.ResponseWriter, r *http.Request) *traffic.Traffic {
	store := s.captureBindingStore(w)
	if store == nil {
		return nil
	}
	binding, err := store.CaptureBinding(r.PathValue("binding"))
	if err != nil {
		writeErr(w, 404, "capture binding not found")
		return nil
	}
	if err = s.captureTaskWritable(binding.TaskID); err != nil {
		writeErr(w, 409, err.Error())
		return nil
	}
	return store
}
