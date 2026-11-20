package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"lansu/llmrec"
	"lansu/mobile"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type androidJob struct {
	ID        string          `json:"id"`
	TaskID    int64           `json:"task_id"`
	State     string          `json:"state"`
	Progress  mobile.Progress `json:"progress"`
	Request   mobile.Request  `json:"request"`
	Report    *mobile.Report  `json:"report,omitempty"`
	Error     string          `json:"error,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	cancel    context.CancelFunc
}
type androidJobStore struct {
	sync.Mutex
	jobs map[string]*androidJob
}

func (s *Server) androidJobAPI(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task")
		return
	}
	if err = s.captureTaskWritable(taskID); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	if strings.HasSuffix(r.URL.Path, "/reports") {
		reports, err := mobile.History(filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10)))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, reports)
		return
	}
	store := &s.androidJobStore
	store.Lock()
	if store.jobs == nil {
		store.jobs = map[string]*androidJob{}
	}
	store.Unlock()
	id := r.PathValue("job")
	if r.Method == "POST" && id == "" {
		var req mobile.Request
		r.Body = http.MaxBytesReader(w, r.Body, 65536)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if decoder.Decode(&req) != nil {
			writeErr(w, 400, "invalid request")
			return
		}
		ctx, cancel := context.WithCancel(s.ctx)
		job := &androidJob{ID: strings.ToLower(rand.Text()), TaskID: taskID, State: "queued", Request: req, CreatedAt: time.Now().UTC(), cancel: cancel}
		store.Lock()
		for key, old := range store.jobs {
			if old.State != "queued" && old.State != "running" && time.Since(old.CreatedAt) > time.Hour {
				delete(store.jobs, key)
			}
		}
		if len(store.jobs) >= 256 {
			store.Unlock()
			cancel()
			writeErr(w, 429, "analysis queue is full")
			return
		}
		store.jobs[job.ID] = job
		view := *job
		store.Unlock()
		go func() {
			defer cancel()
			ctx = llmrec.WithTaskID(ctx, strconv.FormatInt(taskID, 10))
			ctx = mobile.WithProgress(ctx, func(p mobile.Progress) {
				store.Lock()
				job.Progress = p
				if p.Phase != "queued" {
					job.State = "running"
				}
				store.Unlock()
			})
			report, err := s.runAndroidAnalysis(ctx, req)
			store.Lock()
			defer store.Unlock()
			job.Report = &report
			job.State = report.Status
			if err != nil {
				job.State = "failed"
				job.Error = err.Error()
				if errors.Is(err, context.Canceled) {
					job.State = "cancelled"
				}
			}
			if job.State == "" {
				job.State = "failed"
			}
		}()
		writeJSON(w, 202, view)
		return
	}
	store.Lock()
	defer store.Unlock()
	if id != "" {
		job := store.jobs[id]
		if job == nil || job.TaskID != taskID {
			writeErr(w, 404, "analysis job not found")
			return
		}
		if r.Method == "POST" {
			job.cancel()
		}
		writeJSON(w, 200, job)
		return
	}
	jobs := []androidJob{}
	for _, job := range store.jobs {
		if job.TaskID == taskID {
			view := *job
			view.Report = nil
			jobs = append(jobs, view)
		}
	}
	writeJSON(w, 200, jobs)
}
