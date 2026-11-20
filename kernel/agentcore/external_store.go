package agentcore

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type ExternalSessionStore struct {
	Root string
}

var externalStoreLocks sync.Map

type ExternalSession struct {
	ID        string                 `json:"id"`
	Kind      string                 `json:"kind"`
	Name      string                 `json:"name"`
	Endpoint  string                 `json:"endpoint,omitempty"`
	Status    string                 `json:"status"`
	Meta      map[string]any         `json:"meta,omitempty"`
	Artifacts []ExternalArtifact     `json:"artifacts,omitempty"`
	Result    *ExternalResult        `json:"result,omitempty"`
	Events    []ExternalSessionEvent `json:"events,omitempty"`
	CreatedAt time.Time              `json:"created_at"`
	UpdatedAt time.Time              `json:"updated_at"`
}

type ExternalArtifact struct {
	ID        string         `json:"id,omitempty"`
	Kind      string         `json:"kind,omitempty"`
	Name      string         `json:"name,omitempty"`
	Path      string         `json:"path,omitempty"`
	URL       string         `json:"url,omitempty"`
	MIME      string         `json:"mime,omitempty"`
	Size      int64          `json:"size,omitempty"`
	SHA256    string         `json:"sha256,omitempty"`
	Summary   string         `json:"summary,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
	CreatedAt time.Time      `json:"created_at,omitempty"`
}

type ExternalFinding struct {
	ID         string         `json:"id,omitempty"`
	Title      string         `json:"title,omitempty"`
	Severity   string         `json:"severity,omitempty"`
	URL        string         `json:"url,omitempty"`
	Evidence   string         `json:"evidence,omitempty"`
	Confidence float64        `json:"confidence,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
}

type ExternalResult struct {
	Status    string             `json:"status,omitempty"`
	Summary   string             `json:"summary,omitempty"`
	Findings  []ExternalFinding  `json:"findings,omitempty"`
	Artifacts []ExternalArtifact `json:"artifacts,omitempty"`
	Metrics   map[string]any     `json:"metrics,omitempty"`
	Raw       map[string]any     `json:"raw,omitempty"`
	CreatedAt time.Time          `json:"created_at,omitempty"`
}

type ExternalSessionEvent struct {
	Type      string         `json:"type"`
	Text      string         `json:"text,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
}

func NewExternalSessionStore(root string) ExternalSessionStore {
	return ExternalSessionStore{Root: filepath.Clean(root)}
}

func (s ExternalSessionStore) Upsert(rec ExternalSession) (*ExternalSession, error) {
	unlock := s.lock()
	defer unlock()
	rec.ID = safeID(firstNonEmpty(rec.ID, rec.Name))
	if rec.ID == "" {
		rec.ID = newSessionID()
	}
	now := time.Now().UTC()
	old, _ := s.Read(rec.ID)
	if old != nil {
		if strings.TrimSpace(rec.Kind) != "" {
			old.Kind = strings.TrimSpace(rec.Kind)
		}
		if strings.TrimSpace(rec.Name) != "" {
			old.Name = strings.TrimSpace(rec.Name)
		}
		if strings.TrimSpace(rec.Endpoint) != "" {
			old.Endpoint = strings.TrimSpace(rec.Endpoint)
		}
		if strings.TrimSpace(rec.Status) != "" {
			old.Status = strings.TrimSpace(rec.Status)
		}
		if rec.Meta != nil {
			old.Meta = rec.Meta
		}
		old.UpdatedAt = now
		if err := s.write(old); err != nil {
			return nil, err
		}
		return old, nil
	}
	if strings.TrimSpace(rec.Status) == "" {
		rec.Status = "registered"
	}
	if strings.TrimSpace(rec.Name) == "" {
		rec.Name = rec.ID
	}
	rec.CreatedAt = now
	rec.UpdatedAt = now
	if err := s.write(&rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (s ExternalSessionStore) Append(id string, ev ExternalSessionEvent) (*ExternalSession, error) {
	unlock := s.lock()
	defer unlock()
	rec, err := s.Read(id)
	if err != nil {
		return nil, err
	}
	if ev.CreatedAt.IsZero() {
		ev.CreatedAt = time.Now().UTC()
	}
	ev.Type = strings.TrimSpace(ev.Type)
	if ev.Type == "" {
		ev.Type = "event"
	}
	rec.Events = append(rec.Events, ev)
	rec.UpdatedAt = ev.CreatedAt
	if ev.Type == "status" && strings.TrimSpace(ev.Text) != "" {
		rec.Status = strings.TrimSpace(ev.Text)
	}
	if err := s.write(rec); err != nil {
		return nil, err
	}
	return rec, nil
}

func (s ExternalSessionStore) AddArtifacts(id string, artifacts []ExternalArtifact) (*ExternalSession, error) {
	unlock := s.lock()
	defer unlock()
	rec, err := s.Read(id)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	seen := map[string]bool{}
	for _, old := range rec.Artifacts {
		seen[externalArtifactKey(old)] = true
	}
	for _, art := range artifacts {
		art = normalizeExternalArtifact(art, now)
		key := externalArtifactKey(art)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		rec.Artifacts = append(rec.Artifacts, art)
		rec.Events = append(rec.Events, ExternalSessionEvent{Type: "artifact", Text: firstNonEmpty(art.Summary, art.Name, art.Path, art.URL), Data: map[string]any{"artifact": art}, CreatedAt: now})
	}
	rec.UpdatedAt = now
	if err := s.write(rec); err != nil {
		return nil, err
	}
	return rec, nil
}

func (s ExternalSessionStore) SetResult(id string, result ExternalResult) (*ExternalSession, error) {
	unlock := s.lock()
	defer unlock()
	rec, err := s.Read(id)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	if result.CreatedAt.IsZero() {
		result.CreatedAt = now
	}
	for i := range result.Artifacts {
		result.Artifacts[i] = normalizeExternalArtifact(result.Artifacts[i], now)
	}
	rec.Result = &result
	if strings.TrimSpace(result.Status) != "" {
		rec.Status = strings.TrimSpace(result.Status)
	}
	if len(result.Artifacts) > 0 {
		seen := map[string]bool{}
		for _, old := range rec.Artifacts {
			seen[externalArtifactKey(old)] = true
		}
		for _, art := range result.Artifacts {
			key := externalArtifactKey(art)
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			rec.Artifacts = append(rec.Artifacts, art)
		}
	}
	rec.Events = append(rec.Events, ExternalSessionEvent{Type: "result", Text: result.Summary, Data: map[string]any{"result": result}, CreatedAt: now})
	rec.UpdatedAt = now
	if err := s.write(rec); err != nil {
		return nil, err
	}
	return rec, nil
}

func (s ExternalSessionStore) Read(id string) (*ExternalSession, error) {
	id = safeID(id)
	if id == "" {
		return nil, errors.New("external session id required")
	}
	var rec ExternalSession
	if err := readJSONFile(filepath.Join(s.Root, "external_sessions", id+".json"), &rec); err != nil {
		return nil, err
	}
	redactExternalSession(&rec)
	return &rec, nil
}

func (s ExternalSessionStore) List(limit int) ([]ExternalSession, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	dir := filepath.Join(s.Root, "external_sessions")
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []ExternalSession
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		var rec ExternalSession
		if readJSONFile(filepath.Join(dir, ent.Name()), &rec) == nil {
			redactExternalSession(&rec)
			rec.Events = nil
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func (s ExternalSessionStore) write(rec *ExternalSession) error {
	if rec == nil {
		return errors.New("nil external session")
	}
	redactExternalSession(rec)
	dir := filepath.Join(s.Root, "external_sessions")
	if err := EnsurePrivateDirectory(dir); err != nil {
		return err
	}
	return writeJSONAtomic(filepath.Join(dir, safeID(rec.ID)+".json"), rec)
}

func (s ExternalSessionStore) lock() func() {
	root, err := filepath.Abs(s.Root)
	if err != nil {
		root = filepath.Clean(s.Root)
	}
	value, _ := externalStoreLocks.LoadOrStore(filepath.Clean(root), &sync.Mutex{})
	mutex := value.(*sync.Mutex)
	mutex.Lock()
	return mutex.Unlock
}

func redactExternalSession(rec *ExternalSession) {
	if rec == nil {
		return
	}
	rec.Name = redactRecordedText(rec.Name)
	rec.Endpoint = redactRecordedText(rec.Endpoint)
	rec.Status = redactRecordedText(rec.Status)
	rec.Meta = cloneDebugMap(rec.Meta)
	redactDebugMap(rec.Meta)
	for i := range rec.Artifacts {
		redactExternalArtifact(&rec.Artifacts[i])
	}
	for i := range rec.Events {
		rec.Events[i].Text = redactRecordedText(rec.Events[i].Text)
		rec.Events[i].Data = cloneDebugMap(rec.Events[i].Data)
		redactDebugMap(rec.Events[i].Data)
	}
	if rec.Result != nil {
		rec.Result.Status = redactRecordedText(rec.Result.Status)
		rec.Result.Summary = redactRecordedText(rec.Result.Summary)
		rec.Result.Metrics = cloneDebugMap(rec.Result.Metrics)
		redactDebugMap(rec.Result.Metrics)
		rec.Result.Raw = cloneDebugMap(rec.Result.Raw)
		redactDebugMap(rec.Result.Raw)
		for i := range rec.Result.Findings {
			finding := &rec.Result.Findings[i]
			finding.Title = redactRecordedText(finding.Title)
			finding.URL = redactRecordedText(finding.URL)
			finding.Evidence = redactRecordedText(finding.Evidence)
			finding.Data = cloneDebugMap(finding.Data)
			redactDebugMap(finding.Data)
		}
		for i := range rec.Result.Artifacts {
			redactExternalArtifact(&rec.Result.Artifacts[i])
		}
	}
}

func redactExternalArtifact(artifact *ExternalArtifact) {
	if artifact == nil {
		return
	}
	artifact.Name = redactRecordedText(artifact.Name)
	artifact.Path = redactRecordedText(artifact.Path)
	artifact.URL = redactRecordedText(artifact.URL)
	artifact.Summary = redactRecordedText(artifact.Summary)
	artifact.Data = cloneDebugMap(artifact.Data)
	redactDebugMap(artifact.Data)
}

func NormalizeExternalArtifacts(v any) []ExternalArtifact {
	var out []ExternalArtifact
	switch t := v.(type) {
	case []ExternalArtifact:
		return t
	case ExternalArtifact:
		return []ExternalArtifact{t}
	case []any:
		for _, item := range t {
			out = append(out, NormalizeExternalArtifacts(item)...)
		}
	case map[string]any:
		if xs, ok := t["artifacts"].([]any); ok {
			for _, item := range xs {
				out = append(out, NormalizeExternalArtifacts(item)...)
			}
			return out
		}
		if nested, ok := t["artifact"]; ok {
			nestedArts := NormalizeExternalArtifacts(nested)
			if len(nestedArts) > 0 {
				return nestedArts
			}
		}
		for _, key := range []string{"files", "screenshots", "reports", "traces", "packets"} {
			out = append(out, NormalizeExternalArtifacts(t[key])...)
		}
		if len(out) > 0 {
			return out
		}
		out = append(out, externalArtifactFromMap(t))
	case string:
		var x any
		if json.Unmarshal([]byte(t), &x) == nil {
			return NormalizeExternalArtifacts(x)
		}
		if strings.TrimSpace(t) != "" {
			if strings.HasPrefix(strings.TrimSpace(t), "http://") || strings.HasPrefix(strings.TrimSpace(t), "https://") {
				return []ExternalArtifact{{Kind: "url", URL: strings.TrimSpace(t), Name: filepath.Base(strings.TrimSpace(t))}}
			}
			return []ExternalArtifact{{Kind: "file", Path: strings.TrimSpace(t), Name: filepath.Base(strings.TrimSpace(t))}}
		}
	}
	return out
}

func NormalizeExternalResult(v any) *ExternalResult {
	switch t := v.(type) {
	case ExternalResult:
		return &t
	case *ExternalResult:
		return t
	case string:
		var x any
		if json.Unmarshal([]byte(t), &x) == nil {
			return NormalizeExternalResult(x)
		}
	case map[string]any:
		if r, ok := t["result"].(map[string]any); ok {
			return NormalizeExternalResult(r)
		}
		res := ExternalResult{
			Status:  firstNonEmpty(stringField(t, "status"), stringField(t, "state"), stringField(t, "phase")),
			Summary: firstNonEmpty(stringField(t, "summary"), stringField(t, "text"), stringField(t, "message")),
			Metrics: mapField(t, "metrics"),
			Raw:     t,
		}
		for _, key := range []string{"findings", "vulnerabilities", "issues", "results"} {
			findings, ok := t[key].([]any)
			if !ok {
				continue
			}
			for _, item := range findings {
				if m, ok := item.(map[string]any); ok {
					res.Findings = append(res.Findings, externalFindingFromMap(m))
				}
			}
			if len(res.Findings) > 0 {
				break
			}
		}
		if arts := NormalizeExternalArtifacts(t["artifacts"]); len(arts) > 0 {
			res.Artifacts = arts
		}
		if len(res.Artifacts) == 0 {
			for _, key := range []string{"files", "screenshots", "reports", "traces", "packets"} {
				if arts := NormalizeExternalArtifacts(t[key]); len(arts) > 0 {
					res.Artifacts = arts
					break
				}
			}
		}
		return &res
	}
	return nil
}

func externalArtifactFromMap(m map[string]any) ExternalArtifact {
	return ExternalArtifact{
		ID:      stringField(m, "id"),
		Kind:    firstNonEmpty(stringField(m, "kind"), stringField(m, "type")),
		Name:    firstNonEmpty(stringField(m, "name"), stringField(m, "filename")),
		Path:    firstNonEmpty(stringField(m, "path"), stringField(m, "file"), stringField(m, "file_path")),
		URL:     firstNonEmpty(stringField(m, "url"), stringField(m, "href")),
		MIME:    firstNonEmpty(stringField(m, "mime"), stringField(m, "content_type")),
		Size:    int64Field(m, "size"),
		SHA256:  firstNonEmpty(stringField(m, "sha256"), stringField(m, "hash")),
		Summary: firstNonEmpty(stringField(m, "summary"), stringField(m, "description"), stringField(m, "text")),
		Data:    m,
	}
}

func externalFindingFromMap(m map[string]any) ExternalFinding {
	return ExternalFinding{
		ID:         stringField(m, "id"),
		Title:      firstNonEmpty(stringField(m, "title"), stringField(m, "name")),
		Severity:   stringField(m, "severity"),
		URL:        stringField(m, "url"),
		Evidence:   firstNonEmpty(stringField(m, "evidence"), stringField(m, "summary"), stringField(m, "description")),
		Confidence: floatField(m, "confidence"),
		Data:       m,
	}
}

func normalizeExternalArtifact(art ExternalArtifact, now time.Time) ExternalArtifact {
	if art.CreatedAt.IsZero() {
		art.CreatedAt = now
	}
	if strings.TrimSpace(art.ID) == "" {
		art.ID = safeID(firstNonEmpty(art.Name, art.Path, art.URL, fmt.Sprintf("artifact-%d", now.UnixNano())))
	}
	if art.Data == nil {
		art.Data = map[string]any{}
	}
	return art
}

func externalArtifactKey(art ExternalArtifact) string {
	return firstNonEmpty(art.ID, art.SHA256, art.Path, art.URL, art.Name)
}

func stringField(m map[string]any, key string) string {
	if v, ok := m[key]; ok && v != nil {
		return strings.TrimSpace(fmt.Sprint(v))
	}
	return ""
}

func mapField(m map[string]any, key string) map[string]any {
	if v, ok := m[key].(map[string]any); ok {
		return v
	}
	return nil
}

func int64Field(m map[string]any, key string) int64 {
	switch v := m[key].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case int:
		return int64(v)
	default:
		return 0
	}
}

func floatField(m map[string]any, key string) float64 {
	switch v := m[key].(type) {
	case float64:
		return v
	case float32:
		return float64(v)
	case int:
		return float64(v)
	default:
		return 0
	}
}
