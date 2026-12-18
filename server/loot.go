package server

import (
	"errors"
	"net/http"
	"strconv"

	"lansu/db"
)

func lootError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrLootInvalid):
		writeErr(w, 400, err.Error())
	case errors.Is(err, db.ErrLootNotFound):
		writeErr(w, 404, "战利品不存在或不属于当前范围")
	default:
		writeErr(w, 500, err.Error())
	}
}

func (s *Server) lootFilter(w http.ResponseWriter, r *http.Request) (db.LootFilter, bool) {
	f := db.LootFilter{}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "无效任务 ID")
		return f, false
	}
	f.TaskID = id
	var exists bool
	if err := s.m.pg.QueryRowContext(r.Context(), `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, id).Scan(&exists); err != nil {
		lootError(w, err)
		return f, false
	}
	if !exists {
		writeErr(w, 404, "任务不存在")
		return f, false
	}
	q := r.URL.Query()
	f.LootType = q.Get("loot_type")
	if f.LootType == "" {
		f.LootType = q.Get("type")
	}
	f.Status = q.Get("status")
	f.Query = q.Get("q")
	f.Limit, _ = strconv.Atoi(q.Get("limit"))
	f.Offset, _ = strconv.Atoi(q.Get("offset"))
	if len(f.Query) > 500 {
		writeErr(w, 400, "搜索关键词过长")
		return f, false
	}
	return f, true
}

func (s *Server) listLoot(w http.ResponseWriter, r *http.Request) {
	f, ok := s.lootFilter(w, r)
	if !ok {
		return
	}
	page, err := s.m.pg.ListLoot(r.Context(), f)
	if err != nil {
		lootError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, page)
}

func (s *Server) createLoot(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "无效任务 ID")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	var req db.LootInput
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "无效请求体")
		return
	}
	if req.Confidence == "" {
		req.Confidence = "observed"
	}
	item, err := s.m.pg.RecordLoot(r.Context(), taskID, 0, "desktop", req)
	if err != nil {
		lootError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 201, item)
}

func (s *Server) getLoot(w http.ResponseWriter, r *http.Request) {
	f, ok := s.lootFilter(w, r)
	if !ok {
		return
	}
	id, ok := pathInt(r, "lootID")
	if !ok {
		writeErr(w, 400, "无效战利品 ID")
		return
	}
	item, err := s.m.pg.GetLoot(r.Context(), id)
	if err != nil {
		lootError(w, err)
		return
	}
	var allowed bool
	err = s.m.pg.QueryRowContext(r.Context(), `SELECT $1::bigint=$2::bigint OR EXISTS(SELECT 1 FROM task_relations WHERE task_id=$1 AND source_task_id=$2)`, f.TaskID, item.TaskID).Scan(&allowed)
	if err != nil {
		lootError(w, err)
		return
	}
	if !allowed {
		lootError(w, db.ErrLootNotFound)
		return
	}
	item.Inherited = item.TaskID != f.TaskID
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, item)
}

func (s *Server) updateLoot(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "无效任务 ID")
		return
	}
	id, ok := pathInt(r, "lootID")
	if !ok {
		writeErr(w, 400, "无效战利品 ID")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var req struct {
		Status string `json:"status"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "无效请求")
		return
	}
	if err := s.m.pg.UpdateLootStatus(r.Context(), taskID, id, req.Status); err != nil {
		lootError(w, err)
		return
	}
	writeJSON(w, 200, map[string]bool{"updated": true})
}

// listLootPivots returns the read-only pivot-candidate graph for a task: which
// of the task's already-authorized assets each stored secret could be reused
// against. It derives only — no network activity, no dispatch — and never
// widens scope (candidates come strictly from the task's own authorized assets).
func (s *Server) listLootPivots(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "无效任务 ID")
		return
	}
	var exists bool
	if err := s.m.pg.QueryRowContext(r.Context(), `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, id).Scan(&exists); err != nil {
		lootError(w, err)
		return
	}
	if !exists {
		writeErr(w, 404, "任务不存在")
		return
	}
	items, err := s.m.pg.DerivePivotCandidates(r.Context(), id)
	if err != nil {
		lootError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"items": items, "enabled": s.m.pg.GetBool(db.SettingTaskIntelligence, false)})
}

// listLootChains returns the read-only attack-chain view for a task: each
// stored secret, the scope-enforced pivot intents dispatched from it, and the
// findings those intents reached. Read-only; dispatch happens via the planner's
// dispatch_loot_pivots tool, which goes through the unchanged asset gates.
func (s *Server) listLootChains(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "无效任务 ID")
		return
	}
	var exists bool
	if err := s.m.pg.QueryRowContext(r.Context(), `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, id).Scan(&exists); err != nil {
		lootError(w, err)
		return
	}
	if !exists {
		writeErr(w, 404, "任务不存在")
		return
	}
	chains, err := s.m.pg.AssembleLootChains(r.Context(), id)
	if err != nil {
		lootError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"items": chains, "enabled": s.m.pg.GetBool(db.SettingTaskIntelligence, false)})
}
