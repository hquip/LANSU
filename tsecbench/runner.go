package tsecbench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// Agent adapts the existing LANSU task engine. A local completion is never
// treated as proof that a challenge was accepted by the platform.
type Agent interface {
	Start(context.Context, Challenge, time.Duration) (string, error)
	Stopped(context.Context, string) (bool, error)
	Stop(context.Context, string) error
}

// ContinuingAgent preserves local history and the existing target when the
// model stops before the platform confirms its answer. It must not restart the
// platform container or replay previous submissions.
type ContinuingAgent interface {
	Continue(context.Context, string, Challenge, time.Duration) (string, error)
}

type Result struct {
	Code           string  `json:"unique_code"`
	TaskID         string  `json:"task_id,omitempty"`
	State          string  `json:"state"`
	CorrectFlags   int     `json:"correct_flag_count"`
	FlagCount      int     `json:"flag_count"`
	Score          float64 `json:"cumulative_score"`
	AgentRuns      int     `json:"agent_runs"`
	LastStopReason string  `json:"last_stop_reason,omitempty"`
}

type Summary struct {
	State     string     `json:"state"`
	StartedAt time.Time  `json:"started_at"`
	EndedAt   *time.Time `json:"ended_at,omitempty"`
	Completed int        `json:"completed"`
	Total     int        `json:"total"`
	Results   []Result   `json:"results"`
}

type slot struct {
	code, taskID string
	started      time.Time
	closing      bool
	restarts     int
	retryAt      time.Time
}

type Runner struct {
	Client    *Client
	Agent     Agent
	Config    Config
	Logf      func(string, ...any)
	results   map[string]Result
	slots     map[string]*slot
	attempted map[string]bool
	summary   Summary
}

func complete(c Challenge) bool {
	return c.Completed || (c.FlagCount > 0 && c.CorrectFlags == c.FlagCount)
}

func (r *Runner) log(format string, args ...any) {
	if r.Logf != nil {
		r.Logf(format, args...)
	} else {
		log.Printf("[tsecbench] "+format, args...)
	}
}

func (r *Runner) save() error {
	r.summary.Results = nil
	r.summary.Completed = 0
	for _, result := range r.results {
		r.summary.Results = append(r.summary.Results, result)
		if result.State == "confirmed" {
			r.summary.Completed++
		}
	}
	sort.Slice(r.summary.Results, func(i, j int) bool { return r.summary.Results[i].Code < r.summary.Results[j].Code })
	if r.Config.SummaryPath == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(r.Config.SummaryPath), 0700); err != nil {
		return err
	}
	body, err := json.MarshalIndent(r.summary, "", "  ")
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(filepath.Dir(r.Config.SummaryPath), ".tsecbench-summary-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if err = file.Chmod(0600); err == nil {
		_, err = file.Write(body)
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), r.Config.SummaryPath)
}

// release stops the local worker before closing its target. A close with an
// unknown result continues occupying a slot until a later list confirms it.
func (r *Runner) release(ctx context.Context, s *slot, reason string) error {
	if s.closing {
		return errors.New("target close result is still unknown")
	}
	if !s.closing {
		if s.taskID != "" {
			if err := r.Agent.Stop(ctx, s.taskID); err != nil {
				return errors.New("could not stop local benchmark task")
			}
		}
		s.closing = true
		value := r.results[s.code]
		if value.State != "confirmed" && value.State != "blocked" && value.State != "continuation_failed" {
			value.State = reason
		}
		r.results[s.code] = value
		r.log("challenge=%s state=%s", s.code, value.State)
	}
	if err := r.Client.Close(ctx, s.code); err != nil {
		return err
	}
	delete(r.slots, s.code)
	return nil
}

func (r *Runner) tick(ctx context.Context, rows []Challenge) (bool, error) {
	r.summary.Total = len(rows)
	byCode := map[string]Challenge{}
	for _, c := range rows {
		byCode[c.Code] = c
		value := r.results[c.Code]
		value.Code = c.Code
		value.CorrectFlags = c.CorrectFlags
		value.FlagCount = c.FlagCount
		if c.Score > value.Score {
			value.Score = c.Score
		}
		if complete(c) {
			value.State = "confirmed"
		} else if value.State == "" {
			value.State = "pending"
		}
		r.results[c.Code] = value
		if complete(c) && (c.Status == "available" || c.Status == "pending") && r.slots[c.Code] == nil && !r.attempted[c.Code] {
			// Reclaim an already-completed target after a lost process/close, so
			// it cannot occupy all platform slots and prevent further admission.
			r.slots[c.Code] = &slot{code: c.Code, started: time.Now()}
			r.attempted[c.Code] = true
		}
	}
	for code, s := range r.slots {
		c, exists := byCode[code]
		if !exists {
			return false, errors.New("an active challenge disappeared from the platform list")
		}
		if s.closing {
			if c.Status == "stopped" || c.Status == "" {
				delete(r.slots, code)
				continue
			}
			// Reconcile the first close instead of replaying an uncertain POST.
			if time.Since(s.started) > r.Config.ChallengeTimeout+r.Config.StartTimeout {
				return false, errors.New("target close remained unconfirmed")
			}
			continue
		}
		reason := ""
		switch {
		case complete(c):
			reason = "confirmed"
		case time.Since(s.started) >= r.Config.ChallengeTimeout:
			reason = "timed_out"
		case s.taskID == "" && time.Since(s.started) >= r.Config.StartTimeout:
			reason = "start_failed"
		case s.taskID != "" && (c.Status == "stopped" || c.Status == "stop_pending"):
			reason = "target_stopped"
		}
		if reason == "" && s.taskID != "" {
			stopped, err := r.Agent.Stopped(ctx, s.taskID)
			if err != nil {
				return false, err
			}
			if stopped {
				if continuing, ok := r.Agent.(ContinuingAgent); ok {
					value := r.results[code]
					value.LastStopReason = "local_agent_stopped_without_platform_confirmation"
					value.State = "continuing"
					r.results[code] = value
					if r.Config.MaxAgentRestarts > 0 && s.restarts >= r.Config.MaxAgentRestarts {
						value.State = "blocked"
						r.results[code] = value
						return false, errors.New("agent continuation limit reached without a platform-confirmed answer")
					}
					if s.retryAt.IsZero() {
						s.retryAt = time.Now().Add(r.Config.PollInterval)
						r.log("challenge=%s local task stopped; accepted=%d/%d; continuing with saved history", code, c.CorrectFlags, c.FlagCount)
						continue
					}
					if time.Now().Before(s.retryAt) {
						continue
					}
					remaining := r.Config.ChallengeTimeout - time.Since(s.started)
					if deadline, ok := ctx.Deadline(); ok {
						remaining = min(remaining, time.Until(deadline))
					}
					if remaining <= 0 {
						continue
					}
					id, err := continuing.Continue(ctx, s.taskID, c, remaining)
					if err != nil {
						value.State = "continuation_failed"
						r.results[code] = value
						return false, fmt.Errorf("could not continue unanswered challenge: %w", err)
					}
					if id == "" {
						return false, errors.New("agent continuation returned no task")
					}
					s.taskID, s.retryAt = id, time.Time{}
					s.restarts++
					value.TaskID, value.State, value.AgentRuns = id, "running", s.restarts+1
					r.results[code] = value
					r.log("challenge=%s task=%s continuation=%d remaining_seconds=%d", code, id, s.restarts, int(remaining.Seconds()))
					continue
				}
				// Older adapters remain supported, but never count a local end as
				// an accepted platform answer.
				reason = "agent_stopped"
			}
		}
		if reason != "" {
			if err := r.release(ctx, s, reason); err != nil {
				if Terminal(err) {
					return false, err
				}
				r.log("challenge=%s close pending reconciliation", code)
			}
			continue
		}
		if s.taskID == "" && c.Status == "available" && len(c.Addresses) > 0 {
			budget := r.Config.ChallengeTimeout - time.Since(s.started)
			id, err := r.Agent.Start(ctx, c, budget)
			if err != nil {
				return false, errors.New("could not create local benchmark task")
			}
			s.taskID = id
			value := r.results[code]
			value.TaskID = id
			value.State = "running"
			value.AgentRuns = 1
			r.results[code] = value
			r.log("challenge=%s task=%s state=running", code, id)
		}
	}
	// Adopt active containers first after an interrupted platform start. The
	// platform's own active count also bounds admission, including unknown slots.
	active := 0
	for _, c := range rows {
		if c.Status == "pending" || c.Status == "available" || c.Status == "stop_pending" {
			active++
		}
	}
	ordered := append([]Challenge(nil), rows...)
	sort.SliceStable(ordered, func(i, j int) bool {
		a := ordered[i].Status == "available" || ordered[i].Status == "pending"
		b := ordered[j].Status == "available" || ordered[j].Status == "pending"
		return a && !b
	})
	for _, c := range ordered {
		if len(r.slots) >= r.Config.Parallel {
			break
		}
		if complete(c) || r.attempted[c.Code] || c.Status == "stop_pending" {
			continue
		}
		alreadyActive := c.Status == "available" || c.Status == "pending"
		if !alreadyActive && active >= 3 {
			continue
		}
		s := &slot{code: c.Code, started: time.Now()}
		r.slots[c.Code] = s
		r.attempted[c.Code] = true
		if !alreadyActive {
			active++
			if err := r.Client.Start(ctx, c.Code); err != nil {
				if Terminal(err) {
					return false, err
				}
				// Never replay a failed start; list reconciles its possible effect.
				r.log("challenge=%s start pending reconciliation", c.Code)
			}
		}
	}
	if len(r.slots) > 0 {
		return false, nil
	}
	for _, c := range rows {
		if !complete(c) && !r.attempted[c.Code] {
			return false, nil
		}
	}
	return true, nil
}

func (r *Runner) Run(parent context.Context) (err error) {
	c := r.Config
	if r.Client == nil || r.Agent == nil || c.Parallel < 1 || c.Parallel > 3 || c.MaxAgentRestarts < 0 || c.Duration <= 0 || c.ChallengeTimeout <= 0 || c.StartTimeout <= 0 || c.PollInterval <= 0 {
		return errors.New("invalid benchmark runner configuration")
	}
	ctx, cancel := context.WithTimeout(parent, c.Duration)
	defer cancel()
	r.results = map[string]Result{}
	r.slots = map[string]*slot{}
	r.attempted = map[string]bool{}
	r.summary = Summary{State: "running", StartedAt: time.Now().UTC()}
	defer func() {
		cleanup, done := context.WithTimeout(context.Background(), 20*time.Second)
		defer done()
		for _, s := range r.slots {
			if e := r.release(cleanup, s, "interrupted"); e != nil {
				r.log("challenge=%s cleanup could not confirm target close", s.code)
				if err == nil && !(Ended(e) && (r.summary.State == "platform_ended" || r.summary.State == "time_limit")) {
					err = e
				}
			}
		}
		now := time.Now().UTC()
		r.summary.EndedAt = &now
		if err != nil && r.summary.State != "interrupted" && r.summary.State != "time_limit" {
			r.summary.State = "failed"
		}
		if e := r.save(); e != nil && err == nil {
			err = e
		}
		r.log("state=%s confirmed=%d/%d", r.summary.State, r.summary.Completed, r.summary.Total)
	}()
	if c.VPNURL != "" {
		check, done := context.WithTimeout(ctx, 10*time.Second)
		err = r.Client.CheckVPN(check, c.VPNURL)
		done()
		if err != nil {
			return err
		}
	}
	errorsInARow := 0
	for {
		if ctx.Err() != nil {
			if parent.Err() != nil {
				r.summary.State = "interrupted"
				return parent.Err()
			}
			r.summary.State = "time_limit"
			return nil
		}
		rows, e := r.Client.List(ctx)
		if e != nil {
			if Ended(e) {
				r.summary.State = "platform_ended"
				return nil
			}
			errorsInARow++
			if Terminal(e) || errorsInARow >= 3 {
				return e
			}
			r.log("progress read failed; retrying the read only")
		} else {
			errorsInARow = 0
			finished, e := r.tick(ctx, rows)
			if e != nil {
				if ctx.Err() != nil {
					continue // classify cancellation/deadline at the top of the loop
				}
				if Ended(e) {
					r.summary.State = "platform_ended"
					return nil
				}
				return e
			}
			if e = r.save(); e != nil {
				return fmt.Errorf("save benchmark progress: %w", e)
			}
			if finished {
				r.summary.State = "exhausted"
				if r.summary.Completed == r.summary.Total {
					r.summary.State = "completed"
				}
				return nil
			}
		}
		timer := time.NewTimer(c.PollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}
