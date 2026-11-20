package server

import (
	"encoding/json"
	"lansu/db"
	"lansu/traffic"
	"net/http"
	"strconv"
	"strings"
)

func (s *Server) captureBindingStore(w http.ResponseWriter) *traffic.Traffic {
	if s.m == nil || s.m.traffic == nil {
		writeErr(w, 503, "capture store unavailable")
		return nil
	}
	return s.m.traffic
}
func (s *Server) captureBindings(w http.ResponseWriter, r *http.Request) {
	store := s.captureBindingStore(w)
	if store == nil {
		return
	}
	if r.Method == "GET" {
		task, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
		items, err := store.CaptureBindings(task)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, items)
		return
	}
	var input traffic.CaptureBinding
	if decode(r, &input) != nil {
		writeErr(w, 400, "invalid capture binding")
		return
	}
	task, err := s.m.pg.GetTask(input.TaskID)
	if err != nil || task == nil {
		writeErr(w, 400, "任务不存在或已归档/删除")
		return
	}
	archive, err := s.m.pg.GetTaskArchiveByTask(input.TaskID)
	if err != nil {
		writeErr(w, 500, "无法读取任务归档状态")
		return
	}
	if archive != nil && archive.State != db.ArchiveFailed {
		writeErr(w, 409, "任务正在归档或已归档，不能建立新采集通道")
		return
	}
	binding, err := store.CreateCaptureBinding(input)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if err = s.m.SetTrafficEnabled(true); err != nil {
		_ = store.StopCaptureBinding(binding.ID)
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, binding)
}
func (s *Server) captureBindingData(w http.ResponseWriter, r *http.Request) {
	store := s.captureBindingStore(w)
	if store == nil {
		return
	}
	id := r.PathValue("binding")
	binding, err := store.CaptureBinding(id)
	if err != nil {
		writeErr(w, 404, "capture binding not found")
		return
	}
	records, err := store.CaptureLinks(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	hooks, err := store.CaptureHookRecords(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	actions, err := store.CaptureActions(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	options, err := store.CaptureDeviceOptions(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"device_config": options, "binding": binding, "traffic": records, "hooks": hooks, "actions": actions, "label_basis": "operator_declared", "traffic_basis": "server_capture_channel"})
}
func (s *Server) captureBindingStop(w http.ResponseWriter, r *http.Request) {
	store := s.captureBindingStore(w)
	if store == nil {
		return
	}
	if err := store.StopCaptureBinding(r.PathValue("binding")); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"state": "stopped"})
}
func (s *Server) captureActionStart(w http.ResponseWriter, r *http.Request) {
	store := s.captureWritableBinding(w, r)
	if store == nil {
		return
	}
	var input struct{ Kind string }
	if decode(r, &input) != nil {
		writeErr(w, 400, "invalid action")
		return
	}
	action, err := store.BeginCaptureAction(r.PathValue("binding"), input.Kind, "")
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 201, action)
}
func (s *Server) captureActionUpdate(w http.ResponseWriter, r *http.Request) {
	store := s.captureWritableBinding(w, r)
	if store == nil {
		return
	}
	actionID := r.PathValue("action")
	action, err := store.CaptureAction(actionID)
	if err != nil || action.BindingID != r.PathValue("binding") {
		writeErr(w, 404, "action not found in this capture binding")
		return
	}
	if strings.HasSuffix(r.URL.Path, "/confirm") {
		var input struct {
			TrafficIDs []string `json:"traffic_ids"`
		}
		if decode(r, &input) != nil {
			writeErr(w, 400, "invalid confirmation")
			return
		}
		if err = store.ConfirmCaptureAction(actionID, input.TrafficIDs); err != nil {
			writeErr(w, 409, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"relation": "operator_confirmed"})
		return
	}
	var input struct{ Error string }
	if decode(r, &input) != nil {
		writeErr(w, 400, "invalid action result")
		return
	}
	action, err = store.FinishCaptureAction(actionID, input.Error)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, action)
}
func (s *Server) captureHookData(w http.ResponseWriter, r *http.Request) {
	store := s.captureBindingStore(w)
	if store == nil {
		return
	}
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	value, err := store.ReadCaptureHook(r.PathValue("binding"), r.PathValue("event"), offset, 8192)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, value)
}
func (s *Server) capturePromoteHook(w http.ResponseWriter, r *http.Request) {
	store := s.captureWritableBinding(w, r)
	if store == nil {
		return
	}
	var input struct {
		Scheme     string `json:"scheme"`
		RequestID  string `json:"request_id"`
		ResponseID string `json:"response_id"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&input) != nil {
		writeErr(w, 400, "invalid hook pair")
		return
	}
	id, err := store.PromoteHookHTTP(r.PathValue("binding"), input.RequestID, input.ResponseID, input.Scheme)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 201, map[string]any{"traffic_id": id, "relation": "operator_confirmed_pair"})
}

func (s *Server) captureAssignRecords(w http.ResponseWriter, r *http.Request) {
	store := s.captureWritableBinding(w, r)
	if store == nil {
		return
	}
	var input struct {
		TrafficIDs []string `json:"traffic_ids"`
	}
	if decode(r, &input) != nil {
		writeErr(w, 400, "invalid capture selection")
		return
	}
	if err := store.AssignCaptureRecords(r.PathValue("binding"), input.TrafficIDs); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"relation": "operator_assigned"})
}
func (s *Server) captureUnassigned(w http.ResponseWriter, r *http.Request) {
	store := s.captureBindingStore(w)
	if store == nil {
		return
	}
	items, err := store.UnassignedCaptureRecords()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, items)
}

func (s *Server) captureAndroidStart(w http.ResponseWriter, r *http.Request) {
	store := s.captureBindingStore(w)
	if store == nil {
		return
	}
	var input struct {
		InstallCA bool `json:"install_ca"`
	}
	if decode(r, &input) != nil {
		writeErr(w, 400, "invalid Android capture request")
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
	info, err := store.StartCaptureAndroid(binding.ID, input.InstallCA)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, info)
}
