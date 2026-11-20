package dispatch

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
	"xbai/acceptance"
	"xbai/llm"
	"xbai/operation"
	"xbai/permission"
	"xbai/transcript"
)

type Record struct {
	GraphID       string            `json:"graph_id,omitempty"`
	TaskID        string            `json:"task_id,omitempty"`
	RetryOf       string            `json:"retry_of,omitempty"`
	ModifiedFiles []string          `json:"modified_files,omitempty"`
	Verified      bool              `json:"verified"`
	Tracked       bool              `json:"tracked"`
	Output        string            `json:"output,omitempty"`
	Acceptance    acceptance.Result `json:"acceptance"`
	DependsOn     []string          `json:"depends_on,omitempty"`
	ID            string            `json:"id"`
	ParentID      string            `json:"parent_id,omitempty"`
	RootID        string            `json:"root_id"`
	Name          string            `json:"name,omitempty"`
	Role          string            `json:"role,omitempty"`
	Workspace     string            `json:"workspace,omitempty"`
	State         string            `json:"state"`
	Phase         string            `json:"phase"`
	LastTool      string            `json:"last_tool,omitempty"`
	ModelCalls    int               `json:"model_calls"`
	Usage         llm.TokenUsage    `json:"usage"`
	SideEffects   int               `json:"side_effects"`
	CostUSD       *float64          `json:"cost_usd,omitempty"`
	CostEstimated bool              `json:"cost_estimated,omitempty"`
	Error         string            `json:"error,omitempty"`
	Generation    string            `json:"generation"`
	Created       time.Time         `json:"created"`
	Updated       time.Time         `json:"updated"`
	Finished      time.Time         `json:"finished,omitempty"`
}
type Registry struct {
	Root    string
	mu      sync.Mutex
	records map[string]Record
	cancels map[string]context.CancelFunc
	leases  map[string]func()
	err     error
}

func (r *Registry) path(id string) (string, error) {
	if !transcript.IsSafeName(id) {
		return "", fmt.Errorf("invalid agent ID")
	}
	return filepath.Join(r.Root, id+".json"), nil
}
func (r *Registry) register(v Record, cancel context.CancelFunc) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.records == nil {
		r.records = map[string]Record{}
		r.cancels = map[string]context.CancelFunc{}
	}
	if _, ok := r.cancels[v.ID]; ok {
		return fmt.Errorf("agent ID already running")
	}
	if r.Root != "" {
		release, e := transcript.NewStore(filepath.Join(r.Root, ".locks")).Acquire(v.ID)
		if e != nil {
			return fmt.Errorf("agent already active: %w", e)
		}
		if r.leases == nil {
			r.leases = map[string]func(){}
		}
		r.leases[v.ID] = release
	}

	if old, ok := r.records[v.ID]; ok && old.Generation != "" && !old.Tracked && (old.State == "queued" || old.State == "cancelled") {
		v.Generation = old.Generation
		v.DependsOn = append([]string(nil), old.DependsOn...)
		v.GraphID = old.GraphID
		v.TaskID = old.TaskID
		v.RetryOf = old.RetryOf
	} else {
		v.Generation = transcript.NewID()
	}
	v.Tracked = true
	r.records[v.ID] = v
	r.cancels[v.ID] = cancel
	if e := r.saveLocked(v); e != nil {
		if release := r.leases[v.ID]; release != nil {
			release()
			delete(r.leases, v.ID)
		}
		delete(r.cancels, v.ID)
		delete(r.records, v.ID)
		return e
	}
	return nil
}
func (r *Registry) saveLocked(v Record) error {
	if r.Root == "" {
		return nil
	}
	path, e := r.path(v.ID)
	if e != nil {
		return e
	}
	return operation.AtomicJSON(path, v)
}
func (r *Registry) Update(id string, fn func(*Record)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.records[id]
	if !ok {
		return
	}
	fn(&v)
	v.Updated = time.Now().UTC()
	r.records[id] = v
	if e := r.saveLocked(v); e != nil {
		r.err = e
		if cancel := r.cancels[id]; cancel != nil {
			cancel()
		}
	}
}
func (r *Registry) Err() error { r.mu.Lock(); defer r.mu.Unlock(); return r.err }
func (r *Registry) removeCancel(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.cancels, id)
	if release := r.leases[id]; release != nil {
		release()
		delete(r.leases, id)
	}
}
func (r *Registry) Get(id string) (Record, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if v, ok := r.records[id]; ok {
		v.ModifiedFiles = append([]string(nil), v.ModifiedFiles...)
		if v.CostUSD != nil {
			x := *v.CostUSD
			v.CostUSD = &x
		}
		return v, nil
	}
	path, e := r.path(id)
	if e != nil {
		return Record{}, e
	}
	var v Record
	e = operation.ReadJSON(path, &v)
	if e == nil && v.ID != id {
		e = fmt.Errorf("agent identity mismatch")
	}
	return v, e
}
func (r *Registry) List(root string) ([]Record, error) {
	r.mu.Lock()
	records := map[string]Record{}
	for id, v := range r.records {
		v.ModifiedFiles = append([]string(nil), v.ModifiedFiles...)
		if v.CostUSD != nil {
			x := *v.CostUSD
			v.CostUSD = &x
		}
		records[id] = v
	}
	r.mu.Unlock()
	if r.Root != "" {
		paths, e := filepath.Glob(filepath.Join(r.Root, "*.json"))
		if e != nil {
			return nil, e
		}
		if len(paths) > 10000 {
			return nil, fmt.Errorf("agent record limit exceeded")
		}
		for _, p := range paths {
			id := filepath.Base(p)
			id = id[:len(id)-5]
			if _, ok := records[id]; ok {
				continue
			}
			var v Record
			if e = operation.ReadJSON(p, &v); e != nil {
				return nil, e
			}
			records[id] = v
		}
	}
	var out []Record
	for _, v := range records {
		if root == "" || v.RootID == root {
			v.ModifiedFiles = append([]string(nil), v.ModifiedFiles...)
			if v.CostUSD != nil {
				x := *v.CostUSD
				v.CostUSD = &x
			}
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.Before(out[j].Created) })
	return out, nil
}
func (r *Registry) Descendant(id, ancestor string) bool {
	for depth := 0; depth < 128; depth++ {
		v, e := r.Get(id)
		if e != nil {
			return false
		}
		if v.ParentID == ancestor {
			return true
		}
		if v.ParentID == "" {
			return false
		}
		id = v.ParentID
	}
	return false
}
func (r *Registry) Cancel(id string) error { return r.CancelGeneration(id, "") }
func (r *Registry) CancelGeneration(id, generation string) error {
	v, e := r.Get(id)
	if e != nil {
		return e
	}
	if generation != "" && v.Generation != generation {
		return fmt.Errorf("agent generation changed")
	}
	if v.State == "finished_unverified" || v.State == "skipped" || v.State == "completed" || v.State == "failed" || v.State == "cancelled" || v.State == "needs_review" {
		return fmt.Errorf("agent has already stopped")
	}
	if r.Root != "" {
		path, e := r.path(id)
		if e != nil {
			return e
		}
		if e = operation.AtomicJSON(path+".cancel", map[string]any{"id": id, "generation": v.Generation, "requested": time.Now().UTC()}); e != nil {
			return e
		}
	}
	r.mu.Lock()
	current, exists := r.records[id]
	if exists && current.Generation != v.Generation {
		r.mu.Unlock()
		return fmt.Errorf("agent generation changed")
	}
	cancel := r.cancels[id]
	r.mu.Unlock()
	if cancel == nil && v.State == "queued" {
		r.Update(id, func(v *Record) { v.State = "cancelled"; v.Phase = "cancelled"; v.Finished = time.Now().UTC() })
	}
	if cancel != nil {
		cancel()
	}
	return nil
}
func (r *Registry) cancelRequested(id string) bool {
	if r.Root == "" {
		return false
	}
	path, e := r.path(id)
	if e != nil {
		return true
	}
	var marker struct {
		Generation string `json:"generation"`
	}
	e = operation.ReadJSON(path+".cancel", &marker)
	if os.IsNotExist(e) {
		return false
	}
	if e != nil {
		return true
	}
	v, e := r.Get(id)
	return e != nil || marker.Generation == v.Generation
}

func (r *Registry) Queue(v Record) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.records == nil {
		r.records = map[string]Record{}
		r.cancels = map[string]context.CancelFunc{}
	}
	if _, ok := r.records[v.ID]; ok {
		return fmt.Errorf("agent ID already exists")
	}
	v.Generation = transcript.NewID()
	v.Created = time.Now().UTC()
	v.State = "queued"
	v.Phase = "dependency_wait"
	r.records[v.ID] = v
	return r.saveLocked(v)
}
func (r *Registry) Finish(id, output string, result acceptance.Result) {
	r.Update(id, func(v *Record) {
		v.Output = llm.ClampText(permission.RedactText(output), 32768)
		v.Acceptance = result
		v.Verified = result.Declared && result.Passed
	})
}

func (r *Registry) Cancelled(id string) bool {
	v, e := r.Get(id)
	return e != nil || v.State == "cancelled" || r.cancelRequested(id)
}

func (r *Registry) Memory() []Record {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Record, 0, len(r.records))
	for _, v := range r.records {
		if v.CostUSD != nil {
			x := *v.CostUSD
			v.CostUSD = &x
		}
		v.ModifiedFiles = append([]string(nil), v.ModifiedFiles...)
		out = append(out, v)
	}
	return out
}
