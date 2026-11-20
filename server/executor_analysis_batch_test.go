package server

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"lansu/db"
)

func TestExecutorAnalysisBatchOwnsWholeBatchAndKeepsIndependentReceipts(t *testing.T) {
	s, c, _, _, _, ctx, item := executorAnalysisFixture(t)
	jobs := []db.AgentDelegation{}
	ids := []int64{}
	for _, role := range []string{"js_analyst", "component_analyst"} {
		out, err := executorTool(t, s, "request_task_analysis", ctx, map[string]any{"agent_key": role, "instruction": "Analyze local saved input", "record_ids": []int64{item.ID}})
		if err != nil {
			t.Fatal(err)
		}
		var job db.AgentDelegation
		if json.Unmarshal([]byte(out), &job) != nil {
			t.Fatal("invalid delegation")
		}
		dir := filepath.Join(s.m.dir, "sessions", s.convBusyKey(c.ID), "delegations", fmt.Sprint(job.ID))
		if err = os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
		for _, name := range job.OutputFiles {
			if err = os.WriteFile(filepath.Join(dir, name), []byte(`{"summary":"actual batch material"}`), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err = s.m.pg.FinishAgentDelegation(job.ID, "completed", "batch fixture complete", "", nil); err != nil {
			t.Fatal(err)
		}
		s.notifyExecutorAnalysis(&job, "completed")
		jobs = append(jobs, job)
		ids = append(ids, job.ID)
	}
	if _, err := executorTool(t, s, "get_task_analysis_results", ctx, map[string]any{"delegation_ids": []int64{ids[0], 999999}, "wait_seconds": 0}); err == nil {
		t.Fatal("foreign/nonexistent member accepted")
	}
	stored, _ := s.m.pg.AgentDelegation(ids[0])
	if stored.ExecutorCollected {
		t.Fatal("invalid batch partially acknowledged first member")
	}
	if _, err := executorTool(t, s, "get_task_analysis_results", ctx, map[string]any{"delegation_ids": []int64{ids[0], ids[0]}}); err == nil {
		t.Fatal("duplicate job accepted")
	}
	out, err := executorTool(t, s, "get_task_analysis_results", ctx, map[string]any{"delegation_ids": ids, "wait_seconds": 0})
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Results []struct {
			Files     []map[string]any `json:"artifacts"`
			Collected bool             `json:"executor_collected"`
			Auto      bool             `json:"auto_collected"`
		} `json:"results"`
	}
	if json.Unmarshal([]byte(out), &result) != nil || len(result.Results) != 2 {
		t.Fatal("batch results missing")
	}
	for _, r := range result.Results {
		if !r.Collected || r.Auto || len(r.Files) != 2 {
			t.Fatal("batch lost outputs or falsely collected for Auto")
		}
	}
	for _, job := range jobs {
		stored, _ := s.m.pg.AgentDelegation(job.ID)
		if !stored.ExecutorCollected || stored.Delivered {
			t.Fatal("independent receipts were corrupted")
		}
	}
}

func TestExecutorAnalysisBatchWaitIsSharedAndDoesNotAcknowledgeRunningJobs(t *testing.T) {
	s, _, _, _, _, ctx, item := executorAnalysisFixture(t)
	ids := []int64{}
	for _, role := range []string{"js_analyst", "component_analyst"} {
		out, err := executorTool(t, s, "request_task_analysis", ctx, map[string]any{"agent_key": role, "instruction": "Wait for local material", "record_ids": []int64{item.ID}})
		if err != nil {
			t.Fatal(err)
		}
		var job db.AgentDelegation
		_ = json.Unmarshal([]byte(out), &job)
		ids = append(ids, job.ID)
	}
	started := time.Now()
	if _, err := executorTool(t, s, "get_task_analysis_results", ctx, map[string]any{"delegation_ids": ids, "wait_seconds": 2}); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed > 3500*time.Millisecond {
		t.Fatal("waiting was applied separately per member", elapsed)
	}
	for _, id := range ids {
		job, _ := s.m.pg.AgentDelegation(id)
		if job.ExecutorCollected {
			t.Fatal("running batch member was acknowledged")
		}
	}
}
