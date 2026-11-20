package server

import (
	"fmt"
	"net/http"
	"strconv"
)

func (s *Server) taskWorkflowAPI(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "任务ID无效")
		return
	}
	row, err := s.m.pg.AgentTaskRun(id)
	task := s.m.ResolveTask(fmt.Sprint(id))
	if err != nil || row == nil || task == nil {
		writeErr(w, 404, "任务流程不存在")
		return
	}
	view, err := s.taskWorkflowStatusView(r.Context(), row, task)
	if err != nil {
		writeErr(w, 500, "流程读取失败")
		return
	}
	if r.PathValue("action") == "summary" {
		if !row.WorkflowEnabled {
			writeErr(w, 409, "此任务未启用流程交付")
			return
		}
		body, e := s.renderTaskSummary(r.Context(), row, task, view)
		if e != nil {
			writeErr(w, 500, "任务总结生成失败")
			return
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=task-%d-summary.md", id))
		w.Write(body)
		return
	}
	writeJSON(w, 200, view)
}

func (s *Server) controlTaskWorkflowAPI(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	stepID, e := strconv.ParseInt(r.PathValue("step"), 10, 64)
	if err != nil || e != nil || id <= 0 || stepID <= 0 {
		writeErr(w, 400, "任务或步骤ID无效")
		return
	}
	var req struct {
		RequestKey string `json:"request_key"`
	}
	if !decodeConversationRequest(w, r, &req) {
		return
	}
	step, err := s.controlTaskStep(r.Context(), id, stepID, r.PathValue("action"), req.RequestKey)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"step": step, "original_task_resumed": false})
}

func (s *Server) taskWorkflowPreflightAPI(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "任务ID无效")
		return
	}
	row, err := s.m.pg.AgentTaskRun(id)
	if err != nil || row == nil || !row.WorkflowEnabled {
		writeErr(w, 409, "此任务未启用完整流程")
		return
	}
	started := s.startWorkflowPreflight()
	writeJSON(w, 202, map[string]any{"started": started, "state": "checking", "target_requests": false})
}
