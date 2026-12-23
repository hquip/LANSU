package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"time"

	"lansu/db"
)

const (
	settingSwarmQuotaV1     = "swarm.quota.v1"
	defaultSwarmReconcileS  = 10
	minSwarmReconcileS      = 5
	maxSwarmReconcileS      = 120
	maxSwarmGlobalWorkers   = 128
	defaultSwarmMinPerTask  = 1
)

// SwarmQuotaConfig controls cross-task dynamic worker quota allocation
// ("双层蜂群调度"):
//   - Layer 1 (per-task swarm): 1 Planner + N Workers pulling from the task's
//     exploration frontier.
//   - Layer 2 (global scheduler): every ReconcileSeconds (default 10s), splits
//     GlobalMaxWorkers across all actively running tasks according to each
//     task's intent backlog (open + running) plus a MinPerTask floor. Paused,
//     queued, settling, and terminal tasks hold 0 slots.
//   - GlobalMaxWorkers == 0 disables global capping (legacy per-task behavior).
type SwarmQuotaConfig struct {
	GlobalMaxWorkers int `json:"global_max_workers"`
	MinPerTask       int `json:"min_per_task"`
	MaxPerTask       int `json:"max_per_task"`
	ReconcileSeconds int `json:"reconcile_seconds"`
}

// SwarmTaskDemand is one active task's demand input to the quota allocator.
type SwarmTaskDemand struct {
	TaskID         string
	TaskName       string
	OpenIntents    int
	RunningIntents int
	RunningWorkers int
	StaticWorkers  int
}

// SwarmTaskAllocation reports the live quota allocation for one active task.
type SwarmTaskAllocation struct {
	TaskID           string `json:"task_id"`
	TaskName         string `json:"task_name"`
	OpenIntents      int    `json:"open_intents"`
	RunningIntents   int    `json:"running_intents"`
	Backlog          int    `json:"backlog"`
	StaticWorkers    int    `json:"static_workers"`
	RunningWorkers   int    `json:"running_workers"`
	AllocatedWorkers int    `json:"allocated_workers"`
}

// SwarmQuotaSnapshot captures the most recent reconciliation outcome for UI inspection.
type SwarmQuotaSnapshot struct {
	Enabled        bool                  `json:"enabled"`
	GlobalMax      int                   `json:"global_max_workers"`
	ActiveTasks    int                   `json:"active_tasks"`
	TotalAllocated int                   `json:"total_allocated"`
	TotalRunning   int                   `json:"total_running"`
	ReconciledAt   string                `json:"reconciled_at"`
	Tasks          []SwarmTaskAllocation `json:"tasks"`
}

func defaultSwarmQuotaConfig() SwarmQuotaConfig {
	return SwarmQuotaConfig{
		GlobalMaxWorkers: 0,
		MinPerTask:       defaultSwarmMinPerTask,
		MaxPerTask:       0,
		ReconcileSeconds: defaultSwarmReconcileS,
	}
}

func normalizeSwarmQuotaConfig(cfg SwarmQuotaConfig) SwarmQuotaConfig {
	if cfg.GlobalMaxWorkers < 0 {
		cfg.GlobalMaxWorkers = 0
	}
	if cfg.GlobalMaxWorkers > maxSwarmGlobalWorkers {
		cfg.GlobalMaxWorkers = maxSwarmGlobalWorkers
	}
	if cfg.MinPerTask < 0 {
		cfg.MinPerTask = 0
	}
	if cfg.MinPerTask > db.MaxTaskWorkerCount {
		cfg.MinPerTask = db.MaxTaskWorkerCount
	}
	if cfg.MaxPerTask < 0 {
		cfg.MaxPerTask = 0
	}
	if cfg.MaxPerTask > db.MaxTaskWorkerCount {
		cfg.MaxPerTask = db.MaxTaskWorkerCount
	}
	if cfg.MaxPerTask > 0 && cfg.MinPerTask > cfg.MaxPerTask {
		cfg.MinPerTask = cfg.MaxPerTask
	}
	if cfg.ReconcileSeconds <= 0 {
		cfg.ReconcileSeconds = defaultSwarmReconcileS
	}
	if cfg.ReconcileSeconds < minSwarmReconcileS {
		cfg.ReconcileSeconds = minSwarmReconcileS
	}
	if cfg.ReconcileSeconds > maxSwarmReconcileS {
		cfg.ReconcileSeconds = maxSwarmReconcileS
	}
	return cfg
}

// AllocateSwarmWorkerQuotas computes deterministic per-task worker quotas
// given GlobalMaxWorkers, per-task floor/ceiling, and each active task's
// backlog (open + running intents).
func AllocateSwarmWorkerQuotas(cfg SwarmQuotaConfig, demands []SwarmTaskDemand) []SwarmTaskAllocation {
	cfg = normalizeSwarmQuotaConfig(cfg)
	out := make([]SwarmTaskAllocation, len(demands))
	for i, d := range demands {
		out[i] = SwarmTaskAllocation{
			TaskID:         d.TaskID,
			TaskName:       d.TaskName,
			OpenIntents:    max(0, d.OpenIntents),
			RunningIntents: max(0, d.RunningIntents),
			Backlog:        max(0, d.OpenIntents) + max(0, d.RunningIntents),
			StaticWorkers:  max(1, d.StaticWorkers),
			RunningWorkers: max(0, d.RunningWorkers),
		}
	}
	if len(out) == 0 {
		return out
	}
	// GlobalMaxWorkers == 0 → unlimited legacy behavior (each task uses its static worker count).
	if cfg.GlobalMaxWorkers <= 0 {
		for i := range out {
			out[i].AllocatedWorkers = out[i].StaticWorkers
		}
		return out
	}

	// Deterministic priority order: higher backlog first, then task ID ascending.
	order := make([]int, len(out))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(a, b int) bool {
		ia, ib := order[a], order[b]
		if out[ia].Backlog != out[ib].Backlog {
			return out[ia].Backlog > out[ib].Backlog
		}
		return out[ia].TaskID < out[ib].TaskID
	})

	capFor := func(a SwarmTaskAllocation) int {
		c := db.MaxTaskWorkerCount
		if cfg.MaxPerTask > 0 && cfg.MaxPerTask < c {
			c = cfg.MaxPerTask
		}
		if cfg.GlobalMaxWorkers < c {
			c = cfg.GlobalMaxWorkers
		}
		if c < 1 {
			c = 1
		}
		return c
	}

	remaining := cfg.GlobalMaxWorkers

	// Phase 1: Per-task floor guarantee (highest-backlog tasks first if global cap is tight).
	if cfg.MinPerTask > 0 {
		for round := 0; round < cfg.MinPerTask && remaining > 0; round++ {
			for _, idx := range order {
				if remaining <= 0 {
					break
				}
				if out[idx].AllocatedWorkers < capFor(out[idx]) {
					out[idx].AllocatedWorkers++
					remaining--
				}
			}
		}
	}

	// Phase 2: Distribute remaining slots proportionally to unmet backlog (largest remainder).
	if remaining > 0 {
		type share struct {
			idx     int
			need    int
			remPart int
		}
		totalNeed := 0
		var eligible []share
		for _, idx := range order {
			c := capFor(out[idx])
			room := c - out[idx].AllocatedWorkers
			if room <= 0 {
				continue
			}
			// Desired extra slots driven by open+running backlog above current floor.
			need := out[idx].Backlog - out[idx].AllocatedWorkers
			if need <= 0 {
				continue
			}
			if need > room {
				need = room
			}
			totalNeed += need
			eligible = append(eligible, share{idx: idx, need: need})
		}

		if totalNeed > 0 {
			budget := remaining
			for i := range eligible {
				idx := eligible[i].idx
				add := (budget * eligible[i].need) / totalNeed
				room := capFor(out[idx]) - out[idx].AllocatedWorkers
				if add > room {
					add = room
				}
				if add > remaining {
					add = remaining
				}
				out[idx].AllocatedWorkers += add
				remaining -= add
				eligible[i].remPart = (budget * eligible[i].need) % totalNeed
			}
			// Distribute rounding remainders to highest fractional remainder, then highest backlog.
			sort.Slice(eligible, func(a, b int) bool {
				if eligible[a].remPart != eligible[b].remPart {
					return eligible[a].remPart > eligible[b].remPart
				}
				ia, ib := eligible[a].idx, eligible[b].idx
				if out[ia].Backlog != out[ib].Backlog {
					return out[ia].Backlog > out[ib].Backlog
				}
				return out[ia].TaskID < out[ib].TaskID
			})
			for remaining > 0 {
				progressed := false
				for _, sh := range eligible {
					if remaining <= 0 {
						break
					}
					idx := sh.idx
					if out[idx].AllocatedWorkers < capFor(out[idx]) && out[idx].AllocatedWorkers < out[idx].Backlog {
						out[idx].AllocatedWorkers++
						remaining--
						progressed = true
					}
				}
				if !progressed {
					break
				}
			}
		}
	}

	// Phase 3: If global quota still has spare capacity AND some active tasks have
	// backlog == 0 (e.g. planner about to emit intents), keep them at floor; if
	// tasks still have backlog > alloc, top them up round-robin up to their cap.
	for remaining > 0 {
		progressed := false
		for _, idx := range order {
			if remaining <= 0 {
				break
			}
			if out[idx].Backlog > out[idx].AllocatedWorkers && out[idx].AllocatedWorkers < capFor(out[idx]) {
				out[idx].AllocatedWorkers++
				remaining--
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}

	return out
}

// swarmQuotaState stores the server's runtime swarm scheduler cache & wake channel.
type swarmQuotaState struct {
	mu          sync.RWMutex
	snapshot    SwarmQuotaSnapshot
	reconcileCh chan struct{}
}

func (s *Server) swarmState() *swarmQuotaState {
	if s == nil {
		return nil
	}
	s.swarmInitOnce.Do(func() {
		s.swarm = &swarmQuotaState{
			reconcileCh: make(chan struct{}, 1),
		}
	})
	return s.swarm
}

func (s *Server) getSwarmQuotaConfigValue() SwarmQuotaConfig {
	cfg := defaultSwarmQuotaConfig()
	if s == nil || s.m == nil || s.m.pg == nil {
		return cfg
	}
	raw, ok, err := s.m.pg.GetSetting(settingSwarmQuotaV1)
	if err != nil || !ok || raw == "" {
		return cfg
	}
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return defaultSwarmQuotaConfig()
	}
	return normalizeSwarmQuotaConfig(cfg)
}

func (s *Server) saveSwarmQuotaConfigValue(cfg SwarmQuotaConfig) (SwarmQuotaConfig, error) {
	cfg = normalizeSwarmQuotaConfig(cfg)
	if s == nil || s.m == nil || s.m.pg == nil {
		return cfg, fmt.Errorf("database unavailable")
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return cfg, err
	}
	if err := s.m.pg.SetSetting(settingSwarmQuotaV1, string(raw)); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// startSwarmQuotaLoop runs the Layer-2 global swarm reconciler every
// cfg.ReconcileSeconds (default 10s) and wakes immediately on config saves.
func (s *Server) startSwarmQuotaLoop() {
	if s == nil || s.ctx == nil {
		return
	}
	st := s.swarmState()
	go func() {
		// Brief startup settle before first reconcile.
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
		for {
			cfg := s.getSwarmQuotaConfigValue()
			s.reconcileSwarmQuotasOnce()
			timer := time.NewTimer(time.Duration(cfg.ReconcileSeconds) * time.Second)
			select {
			case <-s.ctx.Done():
				timer.Stop()
				return
			case <-st.reconcileCh:
				timer.Stop()
			case <-timer.C:
			}
		}
	}()
}

// reconcileSwarmQuotasOnce computes current global worker quotas across all
// actively running tasks and applies them to Engine immediately.
func (s *Server) reconcileSwarmQuotasOnce() SwarmQuotaSnapshot {
	cfg := s.getSwarmQuotaConfigValue()
	snap := SwarmQuotaSnapshot{
		Enabled:      cfg.GlobalMaxWorkers > 0,
		GlobalMax:    cfg.GlobalMaxWorkers,
		ReconciledAt: time.Now().Format(time.RFC3339),
		Tasks:        []SwarmTaskAllocation{},
	}
	if s == nil || s.m == nil || s.engine == nil {
		return snap
	}

	tasks := s.m.List()
	var demands []SwarmTaskDemand
	activeTaskMap := make(map[string]*Task)
	for _, t := range tasks {
		if t == nil || t.Store == nil {
			continue
		}
		ls := t.lifecycleSnapshot()
		if ls.Status != "running" || ls.Paused || ls.Queued {
			s.engine.ClearSwarmQuota(t.ID)
			continue
		}
		if s.engine.IsPaused(t.ID) || s.engine.IsDeleting(t.ID) || s.engine.isSettling(t.ID) {
			s.engine.ClearSwarmQuota(t.ID)
			continue
		}
		openCnt, runCnt := queryTaskIntentBacklog(s.m.pg, t.ExpID)
		staticCnt := workerCountForTask(t, s.m.Workers())
		if staticCnt <= 0 {
			staticCnt = 1
		}
		demands = append(demands, SwarmTaskDemand{
			TaskID:         t.ID,
			TaskName:       ls.Name,
			OpenIntents:    openCnt,
			RunningIntents: runCnt,
			RunningWorkers: s.engine.RunningWorkers(t.ID),
			StaticWorkers:  staticCnt,
		})
		activeTaskMap[t.ID] = t
	}

	allocs := AllocateSwarmWorkerQuotas(cfg, demands)
	totalAlloc, totalRun := 0, 0
	for _, a := range allocs {
		totalAlloc += a.AllocatedWorkers
		totalRun += a.RunningWorkers
		if cfg.GlobalMaxWorkers <= 0 {
			s.engine.ClearSwarmQuota(a.TaskID)
		} else {
			s.engine.ApplySwarmQuota(activeTaskMap[a.TaskID], a.AllocatedWorkers)
		}
	}
	snap.ActiveTasks = len(allocs)
	snap.TotalAllocated = totalAlloc
	snap.TotalRunning = totalRun
	snap.Tasks = allocs

	if st := s.swarmState(); st != nil {
		st.mu.Lock()
		st.snapshot = snap
		st.mu.Unlock()
	}
	return snap
}

func queryTaskIntentBacklog(pg *db.DB, expID int64) (openCnt, runningCnt int) {
	if pg == nil || expID <= 0 {
		return 0, 0
	}
	_ = pg.QueryRow(`
		SELECT
			COALESCE(COUNT(*) FILTER (WHERE state = 'open'), 0),
			COALESCE(COUNT(*) FILTER (WHERE state = 'running'), 0)
		FROM exploration_nodes
		WHERE exploration_id = $1 AND kind = 'intent'
	`, expID).Scan(&openCnt, &runningCnt)
	return openCnt, runningCnt
}

// ClearSwarmQuota resets a task back to legacy unlimited/static worker scheduling.
func (e *Engine) ClearSwarmQuota(taskID string) {
	if e == nil || taskID == "" {
		return
	}
	e.swarmQuota.Delete(taskID)
}

// SwarmQuotaFor returns the active dynamic worker cap for taskID (<=0 = unlimited/legacy).
func (e *Engine) SwarmQuotaFor(taskID string) int {
	if e == nil || taskID == "" {
		return 0
	}
	if v, ok := e.swarmQuota.Load(taskID); ok {
		if q, ok := v.(int); ok {
			return q
		}
	}
	return 0
}

// ApplySwarmQuota sets a task's dynamic worker limit and spawns extra burst
// worker goroutines if its allocated quota exceeds its current pool size.
func (e *Engine) ApplySwarmQuota(t *Task, quota int) {
	if e == nil || t == nil {
		return
	}
	if quota < 0 {
		quota = 0
	}
	e.swarmQuota.Store(t.ID, quota)
	if quota <= 0 {
		return
	}

	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	e.runtimeMu.Lock()
	rt := e.runtimes[t.ID]
	if rt == nil {
		e.runtimeMu.Unlock()
		e.deleteMu.RUnlock()
		return
	}
	baseSlots := 0
	if v, ok := e.slotPlans.Load(t.ID); ok {
		if plan, ok := v.(map[string]int64); ok {
			baseSlots = len(plan)
		}
	}
	extra := 0
	if v, ok := e.swarmExtraSlots.Load(t.ID); ok {
		if n, ok := v.(int); ok {
			extra = n
		}
	}
	current := baseSlots + extra
	target := quota
	if target > db.MaxTaskWorkerCount {
		target = db.MaxTaskWorkerCount
	}
	if target <= current {
		e.runtimeMu.Unlock()
		e.deleteMu.RUnlock()
		return
	}
	toSpawn := target - current
	rt.wg.Add(toSpawn)
	e.swarmExtraSlots.Store(t.ID, extra+toSpawn)
	e.runtimeMu.Unlock()
	e.deleteMu.RUnlock()

	for i := 1; i <= toSpawn; i++ {
		idx := current + i
		slot := WorkerSlot{Name: fmt.Sprintf("work#%d", idx)}
		runTaskRoutine(rt, func(loopCtx context.Context) { e.workerLoop(loopCtx, t, slot) })
	}
	log.Printf("[swarm] task %s dynamically scaled worker slots %d -> %d (quota=%d)", t.ID, current, target, quota)
}

func (s *Server) getSwarmQuota(w http.ResponseWriter, _ *http.Request) {
	cfg := s.getSwarmQuotaConfigValue()
	snap := s.reconcileSwarmQuotasOnce()
	writeJSON(w, 200, map[string]any{
		"config":   cfg,
		"snapshot": snap,
	})
}

func (s *Server) putSwarmQuota(w http.ResponseWriter, r *http.Request) {
	var in SwarmQuotaConfig
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid swarm quota payload: "+err.Error())
		return
	}
	saved, err := s.saveSwarmQuotaConfigValue(in)
	if err != nil {
		writeErr(w, 500, "save swarm quota failed: "+err.Error())
		return
	}
	snap := s.reconcileSwarmQuotasOnce()
	if st := s.swarmState(); st != nil {
		select {
		case st.reconcileCh <- struct{}{}:
		default:
		}
	}
	log.Printf("[swarm] updated quota config: global_max=%d min_per_task=%d max_per_task=%d reconcile=%ds (active_tasks=%d allocated=%d)",
		saved.GlobalMaxWorkers, saved.MinPerTask, saved.MaxPerTask, saved.ReconcileSeconds, snap.ActiveTasks, snap.TotalAllocated)
	writeJSON(w, 200, map[string]any{
		"config":   saved,
		"snapshot": snap,
	})
}

func parseTaskIDInt(taskID string) int64 {
	id, _ := strconv.ParseInt(taskID, 10, 64)
	return id
}
