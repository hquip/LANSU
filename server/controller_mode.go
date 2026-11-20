package server

import (
	"encoding/json"
	"net/http"

	"lansu/db"
)

func controllerTaskMode(c *db.Conversation) string {
	if c != nil && c.TaskMode == "single" {
		return "single"
	}
	return "collaborative"
}

func (s *Server) setConversationTaskMode(w http.ResponseWriter, r *http.Request) {
	pg, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	permission, permissionErr := pg.GetTool("delegate_agent")
	if permissionErr != nil || permission == nil || !permission.Enabled || !contains(permission.Agents, c.AgentKey) {
		writeErr(w, 400, "只有总控会话可选择后续任务的执行模式")
		return
	}
	s.chatMu.Lock()
	defer s.chatMu.Unlock()
	if s.chatBusy[s.convBusyKey(c.ID)] {
		writeErr(w, 409, "当前会话正在执行，模式选择留到本轮结束后")
		return
	}
	var input struct {
		Mode    string `json:"mode"`
		Workers *int   `json:"workers"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048)).Decode(&input) != nil || input.Mode != "collaborative" && input.Mode != "single" {
		writeErr(w, 400, "请选择协作或单体执行")
		return
	}
	workers := c.TaskWorkers
	if input.Workers != nil {
		workers = *input.Workers
	} else if input.Mode == "single" {
		workers = 0
	}
	if workers < 0 || workers > db.MaxTaskWorkerCount || input.Mode == "single" && workers > 1 {
		writeErr(w, 400, "执行并发需为0到50；单体模式最多1个执行槽")
		return
	}
	if _, err := pg.Exec("UPDATE conversations SET task_mode=$2,task_workers=$3 WHERE id=$1", c.ID, input.Mode, workers); err != nil {
		writeErr(w, 500, "执行模式保存失败")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "task_mode": input.Mode, "task_workers": workers})
}
