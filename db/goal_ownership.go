package db

import (
	"regexp"
	"strings"
)

var controllerTaskReference = regexp.MustCompile(`\b(?:this|current|the managed|the agent|the platform)\s+task\b|(?:当前|本|平台|正式|该)任务`)
var taskCompletionState = regexp.MustCompile(`\btask\s+(?:status|phase)\b|任务(?:状态|阶段|最终|的)?\s*(?:phase|status|状态|阶段|最终)`)

// ControllerCompletionGoal identifies platform supervision of this task. Code
// and business tests may legitimately use the same status names.
func ControllerCompletionGoal(text string) bool {
	// Evaluate each clause independently: a source-reading prohibition cannot
	// hide a later controller requirement, and a business API's phase does not
	// identify the platform task. Explicit owner=controller is handled by callers.
	for _, value := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return strings.ContainsRune(";；。\n\r", r)
	}) {
		for _, term := range []string{"request_agent_task_review", "record_agent_task_review", "独立验收助手", "独立任务验收", "任务独立验收", "independent task review", "update_finding_report", "export_finding_docx"} {
			if strings.Contains(value, term) {
				return true
			}
		}
		if strings.Contains(strings.ReplaceAll(value, " ", ""), "report步骤") || strings.Contains(value, "start_agent_task_step") && strings.Contains(value, "report") {
			return true
		}
		businessExportTest := false
		for _, term := range []string{"接口", "功能", "业务", " api ", " feature", "business", "unit test", "单元测试", "代码修复", "修改代码", "代码中的"} {
			businessExportTest = businessExportTest || strings.Contains(value, term)
		}
		if !businessExportTest && strings.Contains(value, "docx") && (strings.Contains(value, "报告") || strings.Contains(value, "report")) {
			return true
		}
		if !businessExportTest {
			for _, term := range []string{"生成漏洞报告", "撰写漏洞报告", "编写漏洞报告", "核对报告文件", "核验报告文件", "保存漏洞报告"} {
				if strings.Contains(value, term) {
					return true
				}
			}
		}
		if !strings.Contains(value, "accepted") {
			continue
		}
		if controllerTaskReference.MatchString(value) && (strings.Contains(value, "phase") || strings.Contains(value, "status") || strings.Contains(value, "状态") || strings.Contains(value, "验收")) {
			return true
		}
		codeGoal := false
		for _, term := range []string{"代码修复", "修复代码", "修改代码", "代码分支", "单元测试", "unit test"} {
			codeGoal = codeGoal || strings.Contains(value, term)
		}
		if !codeGoal && taskCompletionState.MatchString(value) {
			return true
		}
	}
	return false
}

func ExecutionAcceptance(criteria []string) []string {
	result := make([]string, 0, len(criteria))
	for _, item := range criteria {
		if strings.TrimSpace(item) != "" && !ControllerCompletionGoal(item) {
			result = append(result, item)
		}
	}
	return result
}

func (s *ExplorationStore) WorkflowGoalOwnership() (bool, error) {
	var enabled bool
	err := s.db.QueryRow(`SELECT COALESCE(bool_or(r.workflow_enabled),false) FROM tasks t LEFT JOIN agent_task_runs r ON r.task_id=t.id WHERE t.exploration_id=$1`, s.expID).Scan(&enabled)
	return enabled, err
}
