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
	if count == 0 && args.ExecutionAgent != "worker" {
		count = 1
	}
	return count, nil
}
func managedTaskSeedFirst(role string, count int) bool { return role != "worker" && count == 1 }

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
	state := task.lifecycleSnapshot()
	slots, err := workerSlotsForTask(task, s.m.WorkerPools(), s.m.Workers())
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
	view := &taskExecutionView{TaskID: task.ID, AgentKey: row.ExecutionAgent, Status: s.resolvedTaskStatus(task), Configured: len(slots), Slots: []taskExecutionSlot{}}
	scheduling, err := task.Store.IntentScheduling(ctx)
	if err != nil {
		return nil, err
	}
	view.Pending = scheduling.Ready
	view.WaitingDependencies = scheduling.Waiting
	rows, err := s.m.pg.QueryContext(ctx, `SELECT id,state,COALESCE(owner,'') FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state IN('open','running') ORDER BY id`, task.ExpID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	active := map[string]int64{}
	for rows.Next() {
		var id int64
		var status, owner string
		if err = rows.Scan(&id, &status, &owner); err != nil {
			return nil, err
		}
		if status == "open" {
			continue
		}
		s.engine.workMu.Lock()
		live := s.engine.work[id] != nil
		s.engine.workMu.Unlock()
		if live {
			active[owner] = id
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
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
			delete(active, slot.Name)
		}
		view.Slots = append(view.Slots, item)
	}
	for owner, id := range active {
		id := id
		view.Slots = append(view.Slots, taskExecutionSlot{Name: owner, State: "running", IntentID: &id})
		view.Running++
	}
	return view, nil
}

// One relation query supplies left-rail execution entries for controller chats.
func (s *Server) conversationExecutions(ctx context.Context) (map[int64][]*taskExecutionView, error) {
	rows, err := s.m.pg.QueryContext(ctx, `SELECT conversation_id,task_id,execution_agent FROM agent_task_runs ORDER BY task_id DESC`)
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
	result := map[int64][]*taskExecutionView{}
	for _, r := range refs {
		if len(result[r.owner]) >= 3 {
			continue
		}
		task := s.m.ResolveTask(strconv.FormatInt(r.task, 10))
		if task == nil {
			continue
		}
		view, e := s.taskExecutionSnapshot(ctx, &db.AgentTaskRun{TaskID: r.task, ExecutionAgent: r.role}, task)
		if e != nil {
			return nil, e
		}
		result[r.owner] = append(result[r.owner], view)
	}
	return result, nil
}
