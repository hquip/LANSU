package agentcore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	agentloop "xbai/harness"
	"xbai/llm"
	models "xbai/scope"
)

var fileWatchers = &watcherRegistry{items: map[string]*fileWatcher{}}

type watcherRegistry struct {
	mu    sync.Mutex
	items map[string]*fileWatcher
}

type fileWatcher struct {
	ID       string
	Root     string
	Path     string
	Glob     string
	Started  time.Time
	LastScan time.Time
	cancel   context.CancelFunc
	changes  []watchChange
	seen     map[string]fileStamp
	mu       sync.Mutex
}

type fileStamp struct {
	Mod    time.Time
	Size   int64
	SHA256 string
}

type watchChange struct {
	Path    string     `json:"path"`
	Kind    string     `json:"kind"`
	At      time.Time  `json:"at"`
	OldSize *int64     `json:"old_size,omitempty"`
	NewSize *int64     `json:"new_size,omitempty"`
	OldMod  *time.Time `json:"old_mod,omitempty"`
	NewMod  *time.Time `json:"new_mod,omitempty"`
	OldHash string     `json:"old_sha256,omitempty"`
	NewHash string     `json:"new_sha256,omitempty"`
}

func RegisterFileWatcherTools(reg *agentloop.Registry, root string) {
	base := workspaceTool{Root: root}
	reg.Register(&FileWatchStartTool{workspaceTool: base})
	reg.Register(&FileWatchReadTool{})
	reg.Register(&FileWatchSnapshotTool{})
	reg.Register(&FileWatchCheckTool{})
	reg.Register(&FileWatchStopTool{})
	reg.Register(&FileWatchListTool{})
}

type FileWatchStartTool struct{ workspaceTool }
type FileWatchReadTool struct{}
type FileWatchSnapshotTool struct{}
type FileWatchCheckTool struct{}
type FileWatchStopTool struct{}
type FileWatchListTool struct{}

func (t *FileWatchStartTool) Active() bool { return false }
func (t *FileWatchReadTool) Active() bool  { return false }
func (t *FileWatchSnapshotTool) Active() bool {
	return false
}
func (t *FileWatchCheckTool) Active() bool { return false }
func (t *FileWatchStopTool) Active() bool  { return false }
func (t *FileWatchListTool) Active() bool  { return false }

func (t *FileWatchStartTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "file_watch_start", Description: "Start polling a workspace path for file create/modify/delete events.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"path": map[string]any{"type": "string"}, "glob": map[string]any{"type": "string"}}}}
}

func (t *FileWatchStartTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path string `json:"path"`
		Glob string `json:"glob"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	base, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	wctx, cancel := context.WithCancel(context.Background())
	now := time.Now().UTC()
	w := &fileWatcher{ID: "watch-" + now.Format("20060102-150405.000000000"), Root: t.Root, Path: base, Glob: a.Glob, Started: now, LastScan: now, cancel: cancel, seen: map[string]fileStamp{}}
	w.seen = snapshotFiles(t.Root, base, a.Glob)
	fileWatchers.mu.Lock()
	fileWatchers.items[w.ID] = w
	fileWatchers.mu.Unlock()
	go w.loop(wctx)
	return jsonTool(map[string]any{"id": w.ID, "path": filepath.ToSlash(base), "glob": a.Glob}, 4000)
}

func (w *fileWatcher) loop(ctx context.Context) {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			w.scanOnce()
		}
	}
}

func (w *fileWatcher) scanOnce() []watchChange {
	next := snapshotFiles(w.Root, w.Path, w.Glob)
	now := time.Now().UTC()
	w.mu.Lock()
	defer w.mu.Unlock()
	var changes []watchChange
	for p, st := range next {
		old, ok := w.seen[p]
		if !ok {
			changes = append(changes, watchChange{Path: p, Kind: "created", At: now, NewSize: ptrInt64(st.Size), NewMod: &st.Mod, NewHash: st.SHA256})
		} else if !old.Mod.Equal(st.Mod) || old.Size != st.Size || old.SHA256 != st.SHA256 {
			changes = append(changes, watchChange{Path: p, Kind: "modified", At: now, OldSize: ptrInt64(old.Size), NewSize: ptrInt64(st.Size), OldMod: &old.Mod, NewMod: &st.Mod, OldHash: old.SHA256, NewHash: st.SHA256})
		}
	}
	for p := range w.seen {
		if _, ok := next[p]; !ok {
			old := w.seen[p]
			changes = append(changes, watchChange{Path: p, Kind: "deleted", At: now, OldSize: ptrInt64(old.Size), OldMod: &old.Mod, OldHash: old.SHA256})
		}
	}
	if len(changes) > 0 {
		w.changes = append(w.changes, changes...)
		if len(w.changes) > 1000 {
			w.changes = w.changes[len(w.changes)-1000:]
		}
		w.seen = next
	}
	w.LastScan = now
	return append([]watchChange{}, changes...)
}

func snapshotFiles(root, base, glob string) map[string]fileStamp {
	out := map[string]fileStamp{}
	_ = filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != base && skipDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		rel = filepath.ToSlash(rel)
		if ok, _ := pathMatch(firstNonEmpty(glob, "**/*"), rel); !ok {
			return nil
		}
		info, err := d.Info()
		if err == nil {
			out[rel] = fileStamp{Mod: info.ModTime(), Size: info.Size(), SHA256: smallFileSHA256(path, info.Size())}
		}
		return nil
	})
	return out
}

func smallFileSHA256(path string, size int64) string {
	if size < 0 || size > 2<<20 {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func ptrInt64(v int64) *int64 { return &v }

func (t *FileWatchReadTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "file_watch_read", Description: "Read pending file changes for a watcher. Defaults to old behavior: return changes and clear them. Use clear=false to preview without clearing, summary=true for counts and latest paths.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}, "clear": map[string]any{"type": "boolean"}, "max_changes": map[string]any{"type": "integer"}, "summary": map[string]any{"type": "boolean"}}, "required": []string{"id"}}}
}

func (t *FileWatchReadTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID         string `json:"id"`
		Clear      *bool  `json:"clear"`
		MaxChanges int    `json:"max_changes"`
		Summary    bool   `json:"summary"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	w, err := getWatcher(a.ID)
	if err != nil {
		return "", err
	}
	w.mu.Lock()
	changes := append([]watchChange{}, w.changes...)
	if a.MaxChanges > 0 && len(changes) > a.MaxChanges {
		changes = changes[len(changes)-a.MaxChanges:]
	}
	clear := true
	if a.Clear != nil {
		clear = *a.Clear
	}
	if clear {
		w.changes = nil
	}
	started := w.Started
	lastScan := w.LastScan
	w.mu.Unlock()
	if a.Summary {
		return jsonTool(watchReadSummary(a.ID, changes, started, lastScan), 16000)
	}
	return jsonTool(changes, 16000)
}

func (t *FileWatchSnapshotTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "file_watch_snapshot", Description: "Force an immediate watcher scan before editing files, append newly detected changes, and return a risk summary without clearing pending changes.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}, "max_changes": map[string]any{"type": "integer"}}, "required": []string{"id"}}}
}

func (t *FileWatchSnapshotTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID         string `json:"id"`
		MaxChanges int    `json:"max_changes"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	w, err := getWatcher(a.ID)
	if err != nil {
		return "", err
	}
	newChanges := w.scanOnce()
	w.mu.Lock()
	pending := append([]watchChange{}, w.changes...)
	started := w.Started
	lastScan := w.LastScan
	w.mu.Unlock()
	if a.MaxChanges > 0 && len(pending) > a.MaxChanges {
		pending = pending[len(pending)-a.MaxChanges:]
	}
	out := watchReadSummary(a.ID, pending, started, lastScan)
	out["new_change_count"] = len(newChanges)
	out["new_changes"] = newChanges
	return jsonTool(out, 16000)
}

func (t *FileWatchCheckTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "file_watch_check", Description: "Check whether specific paths have pending watcher changes before editing or patching. Forces a scan, does not clear changes, and returns safe_to_overwrite=false when any target path was created/modified/deleted.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string", "description": "Optional watcher id. If omitted, checks all active watchers."}, "paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "path": map[string]any{"type": "string"}, "max_changes": map[string]any{"type": "integer"}}, "required": []string{}}}
}

func (t *FileWatchCheckTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID         string   `json:"id"`
		Paths      []string `json:"paths"`
		Path       string   `json:"path"`
		MaxChanges int      `json:"max_changes"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	if strings.TrimSpace(a.Path) != "" {
		a.Paths = append(a.Paths, a.Path)
	}
	a.Paths = uniqueWatchTargets(a.Paths)
	if len(a.Paths) == 0 {
		return "", errors.New("path or paths required")
	}
	out, err := checkWatcherTargets(a.ID, a.Paths, a.MaxChanges)
	if err != nil {
		return "", err
	}
	return jsonTool(out, 16000)
}

func checkWatcherTargets(id string, paths []string, maxChanges int) (map[string]any, error) {
	watchers, err := selectWatchers(id)
	if err != nil {
		return nil, err
	}
	if maxChanges <= 0 || maxChanges > 500 {
		maxChanges = 100
	}
	var matches []map[string]any
	checked := map[string]bool{}
	totalPending := 0
	for _, w := range watchers {
		w.scanOnce()
		w.mu.Lock()
		pending := append([]watchChange{}, w.changes...)
		w.mu.Unlock()
		totalPending += len(pending)
		for _, target := range paths {
			rel := normalizeWatchTarget(w.Root, target)
			checked[rel] = true
			for _, ch := range pending {
				if !watchChangeAffectsTarget(ch.Path, rel) {
					continue
				}
				matches = append(matches, map[string]any{"watcher_id": w.ID, "target": rel, "change": ch})
				if len(matches) >= maxChanges {
					break
				}
			}
			if len(matches) >= maxChanges {
				break
			}
		}
		if len(matches) >= maxChanges {
			break
		}
	}
	targets := make([]string, 0, len(checked))
	for p := range checked {
		targets = append(targets, p)
	}
	sort.Strings(targets)
	return map[string]any{
		"safe_to_overwrite": len(matches) == 0,
		"overwrite_risk":    watchCheckRisk(matches),
		"targets":           targets,
		"watchers_checked":  len(watchers),
		"pending_changes":   totalPending,
		"matched_changes":   matches,
	}, nil
}

func watcherPolicyCheck(id, policy string, paths []string) (map[string]any, error) {
	policy = strings.ToLower(strings.TrimSpace(policy))
	if policy == "" || policy == "ignore" {
		return nil, nil
	}
	if policy != "warn" && policy != "block" {
		return nil, fmt.Errorf("unknown watcher_policy %q", policy)
	}
	paths = uniqueWatchTargets(paths)
	if len(paths) == 0 {
		return nil, nil
	}
	out, err := checkWatcherTargets(id, paths, 100)
	if err != nil {
		if strings.Contains(err.Error(), "no active file watchers") && policy == "warn" {
			return map[string]any{"safe_to_overwrite": true, "warning": "no active file watchers"}, nil
		}
		if strings.Contains(err.Error(), "no active file watchers") {
			return map[string]any{"safe_to_overwrite": true, "warning": "no active file watchers"}, nil
		}
		return nil, err
	}
	if policy == "block" && out["safe_to_overwrite"] == false {
		b, _ := json.Marshal(out)
		return out, fmt.Errorf("watcher_policy block refused overwrite: %s", string(b))
	}
	return out, nil
}

func (t *FileWatchStopTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "file_watch_stop", Description: "Stop a file watcher.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}}, "required": []string{"id"}}}
}

func (t *FileWatchStopTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	fileWatchers.mu.Lock()
	w := fileWatchers.items[strings.TrimSpace(a.ID)]
	delete(fileWatchers.items, strings.TrimSpace(a.ID))
	fileWatchers.mu.Unlock()
	if w == nil {
		return "", errors.New("file watcher not found")
	}
	w.cancel()
	return jsonTool(map[string]any{"stopped": a.ID}, 4000)
}

func (t *FileWatchListTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "file_watch_list", Description: "List active file watchers.", Parameters: map[string]any{"type": "object", "properties": map[string]any{}}}
}

func (t *FileWatchListTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	fileWatchers.mu.Lock()
	defer fileWatchers.mu.Unlock()
	var out []map[string]any
	for _, w := range fileWatchers.items {
		w.mu.Lock()
		pending := len(w.changes)
		started := w.Started
		lastScan := w.LastScan
		w.mu.Unlock()
		out = append(out, map[string]any{"id": w.ID, "path": filepath.ToSlash(w.Path), "glob": w.Glob, "pending": pending, "started_at": started, "last_scan": lastScan})
	}
	return jsonTool(out, 12000)
}

func watchReadSummary(id string, changes []watchChange, started, lastScan time.Time) map[string]any {
	counts := map[string]int{}
	latest := map[string]watchChange{}
	for _, ch := range changes {
		counts[ch.Kind]++
		latest[ch.Path] = ch
	}
	paths := make([]string, 0, len(latest))
	for p := range latest {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	if len(paths) > 100 {
		paths = paths[:100]
	}
	risk := fileWatchRisk(counts, paths)
	return map[string]any{
		"id":                id,
		"started_at":        started,
		"last_scan":         lastScan,
		"change_count":      len(changes),
		"counts_by_kind":    counts,
		"paths":             paths,
		"overwrite_risk":    risk["level"],
		"risk_reason":       risk["reason"],
		"risk_paths":        risk["paths"],
		"safe_to_overwrite": risk["level"] == "none",
		"changes":           changes,
	}
}

func fileWatchRisk(counts map[string]int, paths []string) map[string]any {
	level := "none"
	reason := "no pending file changes"
	switch {
	case counts["deleted"] > 0 || counts["modified"] > 0:
		level = "high"
		reason = "pending modified/deleted files may be user or builder changes; read before overwriting"
	case counts["created"] > 0:
		level = "medium"
		reason = "pending created files may be new user or generated files; inspect before broad writes"
	}
	riskPaths := paths
	if len(riskPaths) > 20 {
		riskPaths = riskPaths[:20]
	}
	return map[string]any{"level": level, "reason": reason, "paths": riskPaths}
}

func selectWatchers(id string) ([]*fileWatcher, error) {
	id = strings.TrimSpace(id)
	fileWatchers.mu.Lock()
	defer fileWatchers.mu.Unlock()
	if id != "" {
		w := fileWatchers.items[id]
		if w == nil {
			return nil, errors.New("file watcher not found")
		}
		return []*fileWatcher{w}, nil
	}
	out := make([]*fileWatcher, 0, len(fileWatchers.items))
	for _, w := range fileWatchers.items {
		out = append(out, w)
	}
	if len(out) == 0 {
		return nil, errors.New("no active file watchers")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func uniqueWatchTargets(paths []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range paths {
		p = strings.TrimSpace(filepath.ToSlash(p))
		if p == "" {
			continue
		}
		p = strings.Trim(p, "/")
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func normalizeWatchTarget(root, target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	clean := filepath.Clean(target)
	if filepath.IsAbs(clean) {
		if rel, err := filepath.Rel(root, clean); err == nil && !strings.HasPrefix(rel, "..") {
			return strings.Trim(filepath.ToSlash(rel), "/")
		}
	}
	return strings.Trim(filepath.ToSlash(clean), "/")
}

func watchChangeAffectsTarget(changed, target string) bool {
	changed = strings.Trim(filepath.ToSlash(changed), "/")
	target = strings.Trim(filepath.ToSlash(target), "/")
	if changed == "" || target == "" {
		return false
	}
	return changed == target || strings.HasPrefix(changed, target+"/")
}

func watchCheckRisk(matches []map[string]any) map[string]any {
	if len(matches) == 0 {
		return map[string]any{"level": "none", "reason": "no pending watcher changes affect requested paths"}
	}
	counts := map[string]int{}
	paths := map[string]bool{}
	for _, row := range matches {
		if ch, ok := row["change"].(watchChange); ok {
			counts[ch.Kind]++
			paths[ch.Path] = true
		}
	}
	var xs []string
	for p := range paths {
		xs = append(xs, p)
	}
	sort.Strings(xs)
	return fileWatchRisk(counts, xs)
}

func getWatcher(id string) (*fileWatcher, error) {
	fileWatchers.mu.Lock()
	defer fileWatchers.mu.Unlock()
	w := fileWatchers.items[strings.TrimSpace(id)]
	if w == nil {
		return nil, errors.New("file watcher not found")
	}
	return w, nil
}
