package server

import (
	"net/http"

	"lansu/db"
)

// listSourceSinkChains returns the read-only graybox closure view for a task:
// each static source sink, the scope-enforced validation intents dispatched from
// it, and the findings those intents reached. Read-only; dispatch happens via the
// planner's dispatch_source_sink_probes tool through the unchanged asset gates,
// and verdicts are written back by pentest/retester via record_source_sink_result.
func (s *Server) listSourceSinkChains(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "无效任务 ID")
		return
	}
	var exists bool
	if err := s.m.pg.QueryRowContext(r.Context(), `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, id).Scan(&exists); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !exists {
		writeErr(w, 404, "任务不存在")
		return
	}
	chains, err := s.m.pg.AssembleSourceSinkChains(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"items": chains, "enabled": s.m.pg.GetBool(db.SettingTaskIntelligence, false)})
}
