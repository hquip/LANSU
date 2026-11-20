package server

import (
	"encoding/json"
	"strings"
	"testing"

	"lansu/db"
)

func TestExecutionGoalKeepsOriginalContractAndPlansOnlyExecutionCriteria(t *testing.T) {
	s, _, row, task, _, _ := workflowFixture(t)
	original := "演示原始完整目标：实际分析与复现，生成漏洞报告和DOCX，最终独立任务验收"
	task.Goal = original
	criteria := []string{"保存真实JS和组件分析产物", "本任务的复现终态已由原执行者读取", "report步骤生成DOCX", "独立任务验收通过后phase=accepted"}
	body, _ := json.Marshal(criteria)
	if _, err := s.m.pg.Exec(`UPDATE agent_task_runs SET acceptance=$2 WHERE task_id=$1`, row.TaskID, string(body)); err != nil {
		t.Fatal(err)
	}
	goal := s.engine.executionGoal(task)
	if !strings.Contains(goal, criteria[0]) || !strings.Contains(goal, criteria[1]) || strings.Contains(goal, criteria[2]) || strings.Contains(goal, criteria[3]) || task.Goal != original {
		t.Fatal("execution planning changed the original contract or retained controller prerequisites")
	}
	if _, err := s.m.pg.Exec(`UPDATE agent_task_runs SET workflow_enabled=false WHERE task_id=$1`, row.TaskID); err != nil {
		t.Fatal(err)
	}
	if s.engine.executionGoal(task) != original {
		t.Fatal("legacy execution goal was rewritten")
	}
}

func TestControllerReportOwnershipDistinguishesDeliverablesFromBusinessExportTests(t *testing.T) {
	for _, tc := range []struct {
		text       string
		controller bool
	}{
		{"对已生成DOCX报告核对路径、哈希和格式", true},
		{"工作区内存在可打开的.docx报告文件", true},
		{"生成漏洞报告并保存到任务文件", true},
		{"Test the order API DOCX report export feature", false},
		{"验证业务导出接口产生的DOCX报告是否允许越权读取", false},
		{"单元测试DOCX报告导出功能的错误处理", false},
	} {
		if got := db.ControllerCompletionGoal(tc.text); got != tc.controller {
			t.Fatal("report ownership mismatch", tc.text, got)
		}
	}
}
