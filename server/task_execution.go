package server

import (
	"context"
	"fmt"
	"sort"
	"strconv"

	"lansu/db"
)

func managedTaskWorkerCount(c *db.Conversation, args startAgentTaskArgs) (int, error) {
	count := c.TaskWorkers
	if args.WorkerCount != nil {
		count = *args.WorkerCount
		if count < 1 || count > db.MaxTaskWorkerCount {
			return 0, fmt.Errorf("worker_count需为1到%d", db.MaxTaskWorkerCount)
		}
	}
	if controllerTaskMode(c) == "single" || args.ExecutionAgent == "js_analyst" || args.ExecutionAgent == "component_analyst" {
		if args.WorkerCount != nil && count > 1 {
			return 0, fmt.Errorf("单体模式和专门分析任务仅支持1个执行槽")
		}
		return 1, nil
	}
	isMultiSlotRole := args.ExecutionAgent == "worker" || args.ExecutionAgent == "auth_logic_tester" || args.ExecutionAgent == "injection_tester" || args.ExecutionAgent == "client_xss_tester"
	if count == 0 && !isMultiSlotRole {
		count = 1
	}
	return count, nil
}
func managedTaskSeedFirst(role string, count int) bool {
	isMultiSlotRole := role == "worker" || role == "auth_logic_tester" || role == "injection_tester" || role == "client_xss_tester"
	return !isMultiSlotRole && count == 1
}

type taskExecutionSlot struct {
	Name     string `json:"name"`
	State    string `json:"state"`
	IntentID *int64 `json:"intent_id,omitempty"`
}
type taskExecutionView struct {
	TaskID              string              `json:"task_id"`
	AgentKey            string              `json:"agent_key"`
	Status              string              `json:"status"`
	Configured          int                 `json:"configured"`
	Running             int                 `json:"running"`
	Pending             int                 `json:"pending"`
	WaitingDependencies int                 `json:"waiting_dependencies"`
	Slots               []taskExecutionSlot `json:"slots"`
}

// Persisted ownership cannot prove an execution is still live after a restart.
func (s *Server) taskExecutionSnapshot(ctx context.Context, row *db.AgentTaskRun, task *Task) (*taskExecutionView, error) {
	scheduling, err := task.Store.IntentScheduling(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.m.pg.QueryContext(ctx, `SELECT id,COALESCE(owner,'') FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='running' ORDER BY id`, task.ExpID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type runningIntent struct {
		id    int64
		owner string
	}
	var running []runningIntent
	for rows.Next() {
		var item runningIntent
		if err = rows.Scan(&item.id, &item.owner); err != nil {
			return nil, err
		}
		running = append(running, item)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	active := map[string]int64{}
	if len(running) > 0 {
		s.engine.workMu.Lock()
		for _, item := range running {
			if s.engine.work[item.id] != nil {
				active[item.owner] = item.id
			}
		}
		s.engine.workMu.Unlock()
	}
	return s.buildTaskExecutionView(row, task, s.m.WorkerPools(), s.m.Workers(), scheduling, active)
}

func (s *Server) buildTaskExecutionView(row *db.AgentTaskRun, task *Task, pools []WorkerPool, workers int, scheduling db.IntentSchedulingCounts, active map[string]int64) (*taskExecutionView, error) {
	state := task.lifecycleSnapshot()
	slots, err := workerSlotsForTask(task, pools, workers)
	if err != nil {
		return nil, err
	}
	if value, ok := s.engine.slotPlans.Load(task.ID); ok {
		slots = nil
		for name, profile := range value.(map[string]int64) {
			slots = append(slots, WorkerSlot{Name: name, ProfileID: profile})
		}
		sort.Slice(slots, func(i, j int) bool { return slots[i].Name < slots[j].Name })
	}
	view := &taskExecutionView{
		TaskID:              task.ID,
		AgentKey:            row.ExecutionAgent,
		Status:              s.resolvedTaskStatus(task),
		Configured:          len(slots),
		Pending:             scheduling.Ready,
		WaitingDependencies: scheduling.Waiting,
		Slots:               []taskExecutionSlot{},
	}
	matched := make(map[string]bool, len(active))
	for _, slot := range slots {
		status := "idle"
		if state.Queued {
			status = "queued"
		} else if state.Paused || s.engine.IsPaused(task.ID) {
			status = "paused"
		} else if isTerminalStatus(state.Status) {
			status = "stopped"
		} else if _, started := s.engine.started.Load(task.ID); !started {
			status = "preparing"
		}
		if availability, ok := s.engine.slotState.Load(task.ID + "/" + slot.Name); ok && !availability.(slotAvailability).available && status == "idle" {
			status = "unavailable"
		}
		item := taskExecutionSlot{Name: slot.Name, State: status}
		if id, ok := active[slot.Name]; ok {
			id := id
			item.IntentID = &id
			item.State = "running"
			if status == "paused" || status == "stopped" {
				item.State = "stopping"
			}
			view.Running++
			matched[slot.Name] = true
		}
		view.Slots = append(view.Slots, item)
	}
	if len(active) > len(matched) {
		extras := make([]string, 0, len(active)-len(matched))
		for owner := range active {
			if !matched[owner] {
				extras = append(extras, owner)
			}
		}
		sort.Strings(extras)
		for _, owner := range extras {
			id := active[owner]
			view.Slots = append(view.Slots, taskExecutionSlot{Name: owner, State: "running", IntentID: &id})
			view.Running++
		}
	}
	return view, nil
}

// Batched queries supply left-rail execution entries for controller chats
// without issuing N+1 queries per task during sidebar polling.
func (s *Server) conversationExecutions(ctx context.Context) (map[int64][]*taskExecutionView, error) {
	rows, err := s.m.pg.QueryContext(ctx, `SELECT conversation_id,task_id,execution_agent FROM agent_task_runs WHERE conversation_id IS NOT NULL ORDER BY task_id DESC`)
	if err != nil {
		return nil, err
	}
	type ref struct {
		owner, task int64
		role        string
	}
	refs := []ref{}
	for rows.Next() {
		var r ref
		if err = rows.Scan(&r.owner, &r.task, &r.role); err != nil {
			rows.Close()
			return nil, err
		}
		refs = append(refs, r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	type entry struct {
		owner int64
		row   db.AgentTaskRun
		task  *Task
	}
	entries := make([]entry, 0, len(refs))
	perOwner := make(map[int64]int)
	seenExp := make(map[int64]bool)
	expIDs := make([]int64, 0, len(refs))
	for _, r := range refs {
		if perOwner[r.owner] >= 3 {
			continue
		}
		task := s.m.ResolveTask(strconv.FormatInt(r.task, 10))
		if task == nil {
			continue
		}
		perOwner[r.owner]++
		entries = append(entries, entry{
			owner: r.owner,
			row:   db.AgentTaskRun{TaskID: r.task, ExecutionAgent: r.role},
			task:  task,
		})
		if !seenExp[task.ExpID] {
			seenExp[task.ExpID] = true
			expIDs = append(expIDs, task.ExpID)
		}
	}
	result := map[int64][]*taskExecutionView{}
	if len(entries) == 0 {
		return result, nil
	}
	schedulingByExp, err := s.m.pg.IntentSchedulingBatch(ctx, expIDs)
	if err != nil {
		return nil, err
	}
	runRows, err := s.m.pg.QueryContext(ctx, `SELECT exploration_id,id,COALESCE(owner,'') FROM exploration_nodes WHERE exploration_id=ANY($1::bigint[]) AND kind='intent' AND state='running' ORDER BY exploration_id,id`, expIDs)
	if err != nil {
		return nil, err
	}
	type runningIntent struct {
		expID int64
		id    int64
		owner string
	}
	var running []runningIntent
	for runRows.Next() {
		var item runningIntent
		if err = runRows.Scan(&item.expID, &item.id, &item.owner); err != nil {
			runRows.Close()
			return nil, err
		}
		running = append(running, item)
	}
	err = runRows.Err()
	runRows.Close()
	if err != nil {
		return nil, err
	}
	activeByExp := make(map[int64]map[string]int64)
	if len(running) > 0 {
		s.engine.workMu.Lock()
		for _, item := range running {
			if s.engine.work[item.id] != nil {
				m := activeByExp[item.expID]
				if m == nil {
					m = map[string]int64{}
					activeByExp[item.expID] = m
				}
				m[item.owner] = item.id
			}
		}
		s.engine.workMu.Unlock()
	}
	pools := s.m.WorkerPools()
	workers := s.m.Workers()
	for _, e := range entries {
		view, err := s.buildTaskExecutionView(&e.row, e.task, pools, workers, schedulingByExp[e.task.ExpID], activeByExp[e.task.ExpID])
		if err != nil {
			return nil, err
		}
		result[e.owner] = append(result[e.owner], view)
	}
	return result, nil
}
