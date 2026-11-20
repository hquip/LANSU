package agentcore

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strings"

	agentloop "xbai/harness"
	"xbai/llm"
	models "xbai/scope"
)

func RegisterSessionTools(reg *agentloop.Registry, sessionDir string) {
	if reg == nil || strings.TrimSpace(sessionDir) == "" {
		return
	}
	reg.Register(&SessionListTool{Dir: sessionDir})
	reg.Register(&SessionReadTool{Dir: sessionDir})
}

type SessionListTool struct{ Dir string }
type SessionReadTool struct{ Dir string }

func (t *SessionListTool) Active() bool { return false }
func (t *SessionReadTool) Active() bool { return false }

func (t *SessionListTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_session_list", Description: "List saved x-bai sessions so a task can resume or inspect prior work.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"limit": map[string]any{"type": "integer"}}}}
}

func (t *SessionListTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Limit int `json:"limit"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	limit := a.Limit
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	records, err := ListSessions(t.Dir, limit)
	if err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// ListSessions reads legacy engine session records from dir. Newer CLI views
// merge these with ThreadStore records so pre-x-bai sessions remain visible.
func ListSessions(dir string, limit int) ([]SessionRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if err := validatePrivateDirectory(dir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var records []SessionRecord
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if id == "" || safeID(id) != id {
			continue
		}
		rec, err := LoadSession(dir, id)
		if err != nil || rec.ID != id {
			continue
		}
		if len(rec.SystemPrompt) > 0 {
			rec.SystemPrompt = ""
		}
		records = append(records, *rec)
	}
	sort.Slice(records, func(i, j int) bool { return records[i].UpdatedAt.After(records[j].UpdatedAt) })
	if len(records) > limit {
		records = records[:limit]
	}
	return records, nil
}

func (t *SessionReadTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_session_read", Description: "Read one saved x-bai session by id.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"id": map[string]any{"type": "string"}}, "required": []string{"id"}}}
}

func (t *SessionReadTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	id := strings.TrimSpace(a.ID)
	if id == "" || strings.ContainsAny(id, `/\`) {
		return "", errors.New("invalid session id")
	}
	rec, err := LoadSession(t.Dir, id)
	if err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}
