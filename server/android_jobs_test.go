package server

import (
	"context"
	"encoding/json"
	"lansu/mobileengine/embedded"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestAndroidAsyncJobsProgressCancelAndHistory(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, finding, request := trafficEvidenceServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.ctx = ctx
	f, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	id := strconv.FormatInt(*f.TaskID, 10)
	dir := filepath.Join(s.m.dir, "tasks", id, "uploads")
	os.MkdirAll(dir, 0700)
	input, err := os.ReadFile("../mobile/engine/testdata/Test.dex")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "sample.dex"), input, 0600)
	s.androidAnalyzer.Execute = func(ctx context.Context, req embedded.Request) (embedded.Result, error) {
		return embedded.Execute(ctx, req, nil)
	}
	prefix := "/api/tasks/" + id + "/android"
	response := request("POST", prefix+"/jobs", `{"action":"inspect","path":"uploads/sample.dex"}`)
	if response.Code != 202 {
		t.Fatal(response.Code, response.Body.String())
	}
	var job androidJob
	json.Unmarshal(response.Body.Bytes(), &job)
	for i := 0; i < 100; i++ {
		response = request("GET", prefix+"/jobs/"+job.ID, "")
		json.Unmarshal(response.Body.Bytes(), &job)
		if job.State == "complete" || job.State == "partial" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if job.Report == nil || job.Report.InputSHA256 == "" {
		t.Fatal("background job did not complete", job)
	}
	response = request("GET", prefix+"/reports", "")
	var history []map[string]any
	json.Unmarshal(response.Body.Bytes(), &history)
	if len(history) < 1 {
		t.Fatal("completed report missing from history")
	}
	started := make(chan struct{})
	s.androidAnalyzer.Execute = func(ctx context.Context, req embedded.Request) (embedded.Result, error) {
		close(started)
		<-ctx.Done()
		return embedded.Result{}, ctx.Err()
	}
	response = request("POST", prefix+"/jobs", `{"action":"inspect","path":"uploads/sample.dex"}`)
	job = androidJob{}
	json.Unmarshal(response.Body.Bytes(), &job)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("worker not started")
	}
	response = request("POST", prefix+"/jobs/"+job.ID+"/cancel", "")
	if response.Code != 200 {
		t.Fatal("cancel rejected")
	}
	for i := 0; i < 100; i++ {
		response = request("GET", prefix+"/jobs/"+job.ID, "")
		json.Unmarshal(response.Body.Bytes(), &job)
		if job.State == "cancelled" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("background analysis did not stop")
}
