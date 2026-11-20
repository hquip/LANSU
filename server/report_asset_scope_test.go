package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lansu/db"
)

func TestTaskReportAndFallbackCountOnlyTaskAssets(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	var tasks []*Task
	for _, name := range []string{"first", "second", "empty"} {
		task, err := m.CreateTask("report "+name, "local fixture", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		tasks = append(tasks, task)
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	}
	stamp := time.Now().UnixNano()
	for i, owner := range []int64{mustTaskID(t, tasks[0].ID), mustTaskID(t, tasks[1].ID), mustTaskID(t, tasks[1].ID), 0} {
		id, err := m.Assets().UpsertRootDomain(db.UpsertRootDomainReq{
			Domain: fmt.Sprintf("report-%d-%d.example", stamp, i), TaskID: owner,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.pg.Exec("DELETE FROM assets WHERE id=$1", id) })
	}
	s := &Server{m: m}
	for i, want := range []int{1, 2, 0} {
		t.Run(tasks[i].Description, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/api/report?task="+tasks[i].ID, nil)
			s.getReport(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			expected := "- 资产：\n"
			if want > 0 {
				expected = fmt.Sprintf("- 资产：root_domain %d\n", want)
			}
			if !strings.Contains(rec.Body.String(), expected) {
				t.Fatalf("report included another task's assets: %s", rec.Body.String())
			}
			reply := s.fallbackChat(tasks[i], "status")
			if !strings.Contains(reply, fmt.Sprintf("资产 %d，", want)) {
				t.Fatalf("wrong fallback count: %s", reply)
			}
		})
	}
}
