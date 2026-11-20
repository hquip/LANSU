package server

import (
	"strconv"
	"strings"

	"lansu/db"
)

// The original user goal remains on the task and in review context. Formal
// execution plans are derived from the declared executable acceptance criteria;
// controller-owned delivery and final review never become worker prerequisites.
func (e *Engine) executionGoal(task *Task) string {
	if task == nil {
		return ""
	}
	if e.m == nil || e.m.pg == nil {
		return task.Goal
	}
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		return task.Goal
	}
	row, err := e.m.pg.AgentTaskRun(id)
	if err != nil || row == nil || !row.WorkflowEnabled {
		return task.Goal
	}
	criteria := db.ExecutionAcceptance(row.Acceptance)
	if len(criteria) == 0 {
		return task.Goal
	}
	return "本次执行阶段仅完成以下已声明成果，按原任务授权范围执行：\n- " + strings.Join(criteria, "\n- ") + "\n报告、DOCX导出和独立任务验收由Auto专用流程负责，原始用户目标仍需由Auto和验收助手核对。"
}
