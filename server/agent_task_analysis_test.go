package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"lansu/db"
	"xbai/scope"
)

func TestManagedTaskAnalysisHandoffPreservesFullFeatureAndCase(t *testing.T) {
	s, _, ctx := managedTaskFixture(t)
	row, err := s.startAgentTask(ctx, startAgentTaskArgs{RequestKey: "analysis-handoff", Description: "Owned feature analysis", Goal: "Map supplied functions to component consumers and grounded validation work", Scope: "Provided static fixture only", ExecutionAgent: "component_analyst", Acceptance: []string{"Feature consumers, hypotheses and explicit unknowns retained"}})
	if err != nil {
		t.Fatal(err)
	}
	feature, err := s.m.pg.SaveResearchItem(ctx, row.TaskID, "feature", "remote-import", 0, db.ResearchPayload{Title: "远程文档导入", State: "open", Purpose: "把用户提供的远程文档转成预览", NormalFlow: []string{"source_url → 后台 HTTP 客户端（具体库 unknown） → 文档解析器 → 预览消费者"}, Sources: []string{"provided-flow.md:12"}, Unknowns: []string{"实际 HTTP 库与出站策略待核实"}})
	if err != nil {
		t.Fatal(err)
	}
	longObserved := strings.Repeat("已观察功能输入与后台消费者；身份、配置和可达性仍须核对。", 120)
	risk, err := s.m.pg.SaveResearchItem(ctx, row.TaskID, "case", "remote-import-egress", 0, db.ResearchPayload{Title: "远程导入 URL 出站边界假设", State: "open", FeatureID: feature.ID, Hypothesis: "若后台客户端接收可控 URL 且缺少出站约束，可能越过网络边界", Expected: "只允许当前业务需要且已授权的远程资源", Observed: longObserved, Unknowns: []string{"未动态验证，不是已确认 SSRF"}, NextAction: "由 Auto 交给 pentest：在已授权自控目标核实真实消费者、正常对照与网络访问归属"})
	if err != nil {
		t.Fatal(err)
	}
	call := func(input map[string]any) (map[string]json.RawMessage, error) {
		input["task_id"] = fmt.Sprint(row.TaskID)
		body, _ := json.Marshal(input)
		text, e := s.agentTaskAnalysisTool().Call(ctx, string(body), scope.Scope{})
		if e != nil {
			return nil, e
		}
		var result map[string]json.RawMessage
		e = json.Unmarshal([]byte(text), &result)
		return result, e
	}
	first, err := call(map[string]any{"limit": 1})
	if err != nil {
		t.Fatal(err)
	}
	var total, next int
	var items []map[string]any
	json.Unmarshal(first["total"], &total)
	json.Unmarshal(first["next_offset"], &next)
	json.Unmarshal(first["items"], &items)
	if total != 2 || next != 1 || len(items) != 1 {
		t.Fatal("analysis index hid an unread page")
	}
	if _, err = call(map[string]any{"offset": next, "limit": 1}); err != nil {
		t.Fatal(err)
	}

	var joined strings.Builder
	var digest string
	offset := 0
	for pages := 0; pages < 100; pages++ {
		part, err := call(map[string]any{"record_id": risk.ID, "offset": offset, "length": 257})
		if err != nil {
			t.Fatal(err)
		}
		var content, hash string
		var complete bool
		json.Unmarshal(part["content"], &content)
		json.Unmarshal(part["sha256"], &hash)
		json.Unmarshal(part["next_offset"], &next)
		json.Unmarshal(part["complete"], &complete)
		if !utf8.ValidString(content) || len(content) > 257 || next <= offset {
			t.Fatal("analysis page lost UTF-8 boundaries or stopped advancing")
		}
		if digest != "" && digest != hash {
			t.Fatal("unchanged analysis changed digest across pages")
		}
		digest = hash
		joined.WriteString(content)
		offset = next
		if complete {
			break
		}
		if pages == 99 {
			t.Fatal("analysis paging did not terminate")
		}
	}
	var stored db.ResearchItem
	if err = json.Unmarshal([]byte(joined.String()), &stored); err != nil {
		t.Fatal(err)
	}
	if stored.ID != risk.ID || stored.Payload.FeatureID != feature.ID || stored.Payload.Observed != longObserved || stored.Payload.NextAction != risk.Payload.NextAction {
		t.Fatal("feature/consumer/validation work was lost in handoff")
	}
	if digest != fmt.Sprintf("%x", sha256.Sum256([]byte(joined.String()))) {
		t.Fatal("analysis body digest mismatch")
	}
	if _, err = call(map[string]any{"record_id": risk.ID, "length": 8193}); err == nil {
		t.Fatal("oversized analysis response allowed")
	}

	result, err := s.agentTaskResult(row, false)
	if err != nil || result.IsError {
		t.Fatal("managed analysis result unavailable")
	}
	encoded, _ := json.Marshal(result)
	if !strings.Contains(string(encoded), "get_agent_task_analysis") {
		t.Fatal("controller was not directed to the full analysis reader")
	}
}

func TestManagedTaskAnalysisHandoffRejectsOtherOwnersAndRecords(t *testing.T) {
	s, _, ctx := managedTaskFixture(t)
	owned, err := s.startAgentTask(ctx, startAgentTaskArgs{RequestKey: "owner-analysis", Description: "Owned", Goal: "Read supplied analysis", Scope: "Local fixture", ExecutionAgent: "component_analyst", Acceptance: []string{"Owned analysis only"}})
	if err != nil {
		t.Fatal(err)
	}
	other, err := s.m.pg.CreateTask("Foreign analysis", "Do not read", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := s.m.pg.SaveResearchItem(ctx, other.ID, "feature", "private-feature", 0, db.ResearchPayload{Title: "Other task data", State: "open", Purpose: "foreign fixture", NormalFlow: []string{"not available to this controller"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		ctx    context.Context
		task   string
		record int64
	}{
		{ctx, fmt.Sprint(other.ID), 0},
		{ctx, fmt.Sprint(owned.TaskID), foreign.ID},
		{context.Background(), fmt.Sprint(owned.TaskID), 0},
	} {
		body, _ := json.Marshal(map[string]any{"task_id": test.task, "record_id": test.record})
		if _, err := s.agentTaskAnalysisTool().Call(test.ctx, string(body), scope.Scope{}); err == nil {
			t.Fatal("analysis reader crossed task/conversation ownership")
		}
	}
}
