package agent

import "lansu/db"

const workflowExecutionBoundary = `

【协作任务的执行归属】
执行图只登记执行器能够完成的工作成果，set_goals 提交时 owner=executor。
Auto 总控负责独立任务验收、request_agent_task_review、最终 phase=accepted 和最终会话答复。这些状态在执行停止后才产生，不登记为执行器前置目标或新意图。
专用报告/DOCX 交由 Auto 的 start_agent_task_step(report) 调度时，总控负责跟踪版本和交付，执行器不重复生成同一份报告。任务内已经交付的报告、分析和真实证据可用于核验实际成果。
原始要求保留在任务契约中。规划者核对执行图内的具体目标和未结研究事项，执行成果齐全后正常结束，再由 Auto 发起独立任务验收。
`

func workflowExecutionSystem(system string, store *db.ExplorationStore) string {
	if store != nil {
		if enabled, err := store.WorkflowGoalOwnership(); err == nil && enabled {
			return system + workflowExecutionBoundary
		}
	}
	return system
}
