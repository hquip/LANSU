package tool

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"xbai/hashline"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
)

type localTool struct{ name string }

func (t localTool) Active() bool { return false }
func (t localTool) Effects() permission.Effects {
	switch t.name {
	case "Read", "LS", "Glob", "Grep", "TaskOutput", "TaskList", "shell_read", "shell_list":
		return permission.Effects{permission.EffectRead}
	default:
		return permission.Effects{permission.EffectUnknown}
	}
}
func (t localTool) IsConcurrencySafe(string) bool { return permission.IsReadOnly(t.Effects()) }
func (t localTool) Spec() llm.ToolSpec {
	props := map[string]any{"file_path": map[string]any{"type": "string"}, "path": map[string]any{"type": "string"}, "pattern": map[string]any{"type": "string"}}
	required := []string{}
	description := "Local workspace " + t.name
	switch t.name {
	case "Bash":
		props = map[string]any{
			"command": map[string]any{"type": "string", "description": "Shell command to execute."},
			"timeout": map[string]any{"type": "integer", "description": "Foreground timeout in milliseconds (default 120000, max 600000). Values 1..600 are auto-interpreted as seconds."},
			"run_in_background": map[string]any{"type": "boolean", "description": "Run asynchronously as a managed session job (supported in host and persistent Docker sandbox mode)."},
		}
		required = []string{"command"}
		description = BashDescription(false)
	case "Read":
		props["offset"] = map[string]any{"type": "integer"}
		props["limit"] = map[string]any{"type": "integer"}
		props["hashline"] = map[string]any{"type": "boolean", "description": "Emit LINE#HASH|content anchors for stale-proof Edit/MultiEdit hashline_edits."}
		required = []string{"file_path"}
		description = "Read a local workspace file. Set hashline=true to emit LINE#HASH|content anchors for reliable edits."
	case "Write":
		props["content"] = map[string]any{"type": "string"}
		required = []string{"file_path", "content"}
	case "Edit", "MultiEdit":
		props["old_string"] = map[string]any{"type": "string"}
		props["new_string"] = map[string]any{"type": "string"}
		props["replace_all"] = map[string]any{"type": "boolean"}
		props["edits"] = map[string]any{"type": "array", "items": map[string]any{"type": "object"}}
		props["op"] = map[string]any{"type": "string", "description": "Hashline op: replace (default), insert_after, insert_before, or delete."}
		props["anchor"] = map[string]any{"type": "string", "description": "Single LINE#HASH anchor from Read(hashline=true), e.g. 42#a3f."}
		props["start_anchor"] = map[string]any{"type": "string", "description": "Inclusive start LINE#HASH anchor for range replace/delete."}
		props["end_anchor"] = map[string]any{"type": "string", "description": "Inclusive end LINE#HASH anchor for range replace/delete."}
		props["content"] = map[string]any{"type": "string", "description": "Replacement or inserted text for hashline edits."}
		props["lines"] = map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Explicit line array alternative to content for hashline edits."}
		props["hashline_edits"] = map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "Atomic batch of LINE#HASH anchored edits ({op, anchor, start_anchor, end_anchor, content, lines})."}
		props["expected_file_hash"] = map[string]any{"type": "string", "description": "Optional SHA-256 prefix guard against concurrent file modifications."}
		required = []string{"file_path"}
		description = "Edit a local workspace file using exact old_string/new_string or content-hash-anchored hashline_edits (LINE#HASH)."
	case "TaskOutput", "TaskStop", "TaskList", "Monitor", "shell_open", "shell_send", "shell_read", "shell_close", "shell_list":
		props = map[string]any{"task_id": map[string]any{"type": "string"}, "id": map[string]any{"type": "string"}, "session_id": map[string]any{"type": "string"}, "text": map[string]any{"type": "string"}, "command": map[string]any{"type": "string"}, "timeout": map[string]any{"type": "integer"}, "block": map[string]any{"type": "boolean"}}
	case "Sleep":
		props = map[string]any{"seconds": map[string]any{"type": "number"}}
	}
	return llm.ToolSpec{Name: t.name, Description: description, Parameters: map[string]any{"type": "object", "properties": props, "required": required}}
}
func workspaceFile(root, name string) (string, error) {
	if root == "" {
		root = "."
	}
	base, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	target := name
	if !filepath.IsAbs(target) {
		target = filepath.Join(base, target)
	}
	target = filepath.Clean(target)
	relative, err := filepath.Rel(base, target)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("file is outside authorized workspace")
	}
	probe := target
	for {
		if _, err := os.Lstat(probe); err == nil {
			break
		}
		next := filepath.Dir(probe)
		if next == probe {
			break
		}
		probe = next
	}
	resolved, err := filepath.EvalSymlinks(probe)
	if err != nil {
		return "", err
	}
	baseResolved, err := filepath.EvalSymlinks(base)
	if err != nil {
		return "", err
	}
	relative, err = filepath.Rel(baseResolved, resolved)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("workspace link escapes its root")
	}
	return target, nil
}

// normalizeBashTimeout converts the Bash tool's timeout argument to a bounded
// duration. The schema documents milliseconds (default 120000, max 600000),
// but models frequently pass seconds (e.g. 20 or 30); values in 1..600 are
// auto-interpreted as seconds so commands are never killed after 20-30ms.
func normalizeBashTimeout(raw, fallbackMS int) time.Duration {
	if raw <= 0 {
		raw = fallbackMS
	}
	if raw >= 1 && raw <= 600 {
		raw *= 1000
	}
	if raw < 1000 {
		raw = 1000
	}
	if raw > 600000 {
		raw = 600000
	}
	return time.Duration(raw) * time.Millisecond
}
func (t localTool) Call(ctx context.Context, args string, _ scope.Scope) (string, error) {
	var input map[string]any
	if err := json.Unmarshal([]byte(args), &input); err != nil {
		return "", err
	}
	tc := ExecutionFromContext(ctx)
	text := func(key string) string { value, _ := input[key].(string); return value }
	integer := func(key string, fallback int) int {
		value, ok := input[key].(float64)
		if !ok {
			return fallback
		}
		return int(value)
	}
	output := func(value any) (string, error) {
		raw, err := json.Marshal(value)
		return CaptureOnce(tc, string(raw)), err
	}
	if t.name == "Bash" || strings.HasPrefix(t.name, "Task") || strings.HasPrefix(t.name, "shell_") || t.name == "Monitor" {
		manager, _ := tc.Tasks.(*ProcessManager)
		temporary := false
		if manager == nil {
			manager = NewProcessManager(tc.AgentID)
			temporary = true
			defer manager.Close()
		}
		switch t.name {
		case "Bash", "shell_open":
			interactive := t.name == "shell_open"
			background, _ := input["run_in_background"].(bool)
			var emitFn func(ProgressInfo)
			if !background && !interactive && tc != nil {
				emitFn = tc.Emit
			}
			id, err := manager.StartWithEmit(ctx, text("command"), tc.WorkingDir, tc.Env, interactive, emitFn)
			if err != nil {
				return "", err
			}
			if background || interactive {
				if temporary {
					return "", fmt.Errorf("background execution requires a session owner")
				}
				return output(map[string]any{"task_id": id, "session_id": id, "status": "running"})
			}
			result, err := manager.Wait(ctx, id, normalizeBashTimeout(integer("timeout", 0), 120000))
			if err != nil {
				return "", err
			}
			if done, _ := result["done"].(bool); !done {
				if temporary {
					manager.Stop(id)
					return "", fmt.Errorf("command exceeded foreground timeout")
				}
				return output(result)
			}
			value, _ := result["output"].(string)
			if message, _ := result["error"].(string); message != "" {
				value += "\n[process error: " + message + "]"
				value = CaptureOnce(tc, value)
				return value, &ResultError{Output: value}
			}
			return CaptureOnce(tc, value), nil
		case "TaskList", "shell_list":
			return output(manager.List())
		default:
			id := text("task_id")
			if id == "" {
				id = text("session_id")
			}
			if id == "" {
				id = text("id")
			}
			switch t.name {
			case "TaskStop", "shell_close":
				return "stopped", manager.Stop(id)
			case "shell_send":
				return "sent", manager.SendContext(ctx, id, text("text"))
			case "Monitor":
				value, err := manager.Wait(ctx, id, normalizeBashTimeout(integer("timeout", 1000), 1000))
				if err != nil {
					return "", err
				}
				return output(value)
			default:
				if block, _ := input["block"].(bool); block {
					value, err := manager.Wait(ctx, id, normalizeBashTimeout(integer("timeout", 30000), 30000))
					if err != nil {
						return "", err
					}
					return output(value)
				}
				value, err := manager.Read(id)
				if err != nil {
					return "", err
				}
				return output(value)
			}
		}
	}
	if t.name == "Sleep" {
		delay := time.Duration(integer("seconds", 1)) * time.Second
		if delay > 5*time.Minute {
			delay = 5 * time.Minute
		}
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-timer.C:
			return "wait complete", nil
		}
	}
	name := text("file_path")
	if name == "" {
		name = text("path")
	}
	if name == "" {
		name = "."
	}
	path, err := workspaceFile(tc.WorkingDir, name)
	if err != nil && permission.IsReadOnly(t.Effects()) && filepath.IsAbs(name) {
		for _, allowed := range tc.ReadRoots {
			if value, e := workspaceFile(allowed, name); e == nil {
				path, err = value, nil
				break
			}
		}
	}
	if err != nil {
		return "", err
	}
	switch t.name {
	case "Write":
		if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return "", err
		}
		return "saved", os.WriteFile(path, []byte(text("content")), 0600)
	case "Read":
		file, err := os.Open(path)
		if err != nil {
			return "", err
		}
		defer file.Close()
		scanner := bufio.NewScanner(file)
		scanner.Buffer(make([]byte, 4096), 4<<20)
		var out strings.Builder
		offset, limit := max(1, integer("offset", 1)), max(1, min(integer("limit", 2000), 10000))
		useHashline := tc != nil && tc.DefaultHashline
		if explicit, ok := input["hashline"].(bool); ok {
			useHashline = explicit
		}
		for line := 1; scanner.Scan(); line++ {
			if line < offset {
				continue
			}
			if line >= offset+limit {
				break
			}
			textLine := scanner.Text()
			if useHashline {
				fmt.Fprintf(&out, "%d#%s|%s\n", line, hashline.HashLine(textLine), textLine)
			} else {
				fmt.Fprintf(&out, "%d\t%s\n", line, textLine)
			}
		}
		return CaptureOnce(tc, out.String()), scanner.Err()
	case "Edit", "MultiEdit":
		raw, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		if len(raw) > 8<<20 {
			return "", fmt.Errorf("file too large for inline edit")
		}
		if hlEdits, ok, err := extractHashlineEdits(input); err != nil {
			return "", err
		} else if ok {
			res, err := hashline.Apply(string(raw), hlEdits, text("expected_file_hash"))
			if err != nil {
				return "", err
			}
			if err := os.WriteFile(path, []byte(res.Content), 0600); err != nil {
				return "", err
			}
			return fmt.Sprintf("updated (%d hashline edit(s), file_sha256=%s)", res.AppliedEdits, res.FileSHA256), nil
		}
		updated := string(raw)
		edits := []map[string]any{input}
		if t.name == "MultiEdit" {
			edits = nil
			if values, ok := input["edits"].([]any); ok {
				for _, value := range values {
					edit, ok := value.(map[string]any)
					if !ok {
						return "", fmt.Errorf("invalid edit")
					}
					edits = append(edits, edit)
				}
			}
		}
		for _, edit := range edits {
			before, _ := edit["old_string"].(string)
			after, _ := edit["new_string"].(string)
			if before == "" || !strings.Contains(updated, before) {
				return "", fmt.Errorf("edit text not found")
			}
			all, _ := edit["replace_all"].(bool)
			if !all && strings.Count(updated, before) != 1 {
				return "", fmt.Errorf("edit text is ambiguous")
			}
			n := 1
			if all {
				n = -1
			}
			updated = strings.Replace(updated, before, after, n)
		}
		return "updated", os.WriteFile(path, []byte(updated), 0600)
	case "LS":
		entries, err := os.ReadDir(path)
		if err != nil {
			return "", err
		}
		names := []string{}
		for _, entry := range entries {
			label := entry.Name()
			if entry.IsDir() {
				label += "/"
			}
			names = append(names, label)
		}
		return output(names)
	case "Glob", "Grep":
		results := []string{}
		var pattern *regexp.Regexp
		if t.name == "Grep" {
			pattern, err = regexp.Compile(text("pattern"))
			if err != nil {
				return "", err
			}
		}
		err = filepath.WalkDir(path, func(file string, entry fs.DirEntry, walkErr error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if walkErr != nil {
				return nil
			}
			if len(results) >= 1000 {
				return fs.SkipAll
			}
			if entry.IsDir() {
				switch entry.Name() {
				case ".git", "node_modules", "dist", "build", "vendor", ".next", ".xbai", "__pycache__":
					return fs.SkipDir
				}
				return nil
			}
			if entry.Type()&os.ModeSymlink != 0 {
				return nil
			}
			relative, _ := filepath.Rel(path, file)
			if t.name == "Glob" {
				matched, _ := filepath.Match(text("pattern"), filepath.ToSlash(relative))
				if !matched {
					matched, _ = filepath.Match(text("pattern"), entry.Name())
				}
				if matched {
					results = append(results, filepath.ToSlash(relative))
				}
				return nil
			}
			info, err := entry.Info()
			if err != nil || info.Size() > 2<<20 {
				return nil
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				return nil
			}
			// Skip binary files quickly instead of regex-scanning raw ELF/PNG/zip bytes over 9P.
			sample := raw
			if len(sample) > 512 {
				sample = sample[:512]
			}
			if bytes.IndexByte(sample, 0) >= 0 {
				return nil
			}
			for line, value := range strings.Split(string(raw), "\n") {
				if pattern.MatchString(value) {
					results = append(results, fmt.Sprintf("%s:%d:%s", filepath.ToSlash(relative), line+1, value))
					if len(results) >= 1000 {
						break
					}
				}
			}
			return nil
		})
		sort.Strings(results)
		return CaptureOnce(tc, strings.Join(results, "\n")), err
	}
	return "", fmt.Errorf("unknown local tool %s", t.name)
}

func extractHashlineEdits(input map[string]any) ([]hashline.Edit, bool, error) {
	if rawList, exists := input["hashline_edits"]; exists && rawList != nil {
		b, err := json.Marshal(rawList)
		if err != nil {
			return nil, true, fmt.Errorf("invalid hashline_edits: %w", err)
		}
		var edits []hashline.Edit
		if err := json.Unmarshal(b, &edits); err != nil {
			return nil, true, fmt.Errorf("invalid hashline_edits: %w", err)
		}
		return edits, true, nil
	}
	hasAnchor := false
	for _, key := range []string{"anchor", "start_anchor", "end_anchor"} {
		if v, ok := input[key].(string); ok && strings.TrimSpace(v) != "" {
			hasAnchor = true
			break
		}
	}
	if hasAnchor {
		b, err := json.Marshal(input)
		if err != nil {
			return nil, true, err
		}
		var single hashline.Edit
		if err := json.Unmarshal(b, &single); err != nil {
			return nil, true, err
		}
		return []hashline.Edit{single}, true, nil
	}
	if values, ok := input["edits"].([]any); ok && len(values) > 0 {
		allHashline := true
		for _, value := range values {
			item, ok := value.(map[string]any)
			if !ok {
				allHashline = false
				break
			}
			a, _ := item["anchor"].(string)
			s, _ := item["start_anchor"].(string)
			if strings.TrimSpace(a) == "" && strings.TrimSpace(s) == "" {
				allHashline = false
				break
			}
		}
		if allHashline {
			b, err := json.Marshal(values)
			if err != nil {
				return nil, true, err
			}
			var edits []hashline.Edit
			if err := json.Unmarshal(b, &edits); err != nil {
				return nil, true, err
			}
			return edits, true, nil
		}
	}
	return nil, false, nil
}
func DefaultTools() []Tool {
	return []Tool{NewRead(), NewWrite(), NewEdit(), NewMultiEdit(), NewLS(), NewGlob(), NewGrep(), NewBash(), NewSleep(), NewSurfaceIndexTool()}
}
func NewRead() Tool      { return localTool{"Read"} }
func NewWrite() Tool     { return localTool{"Write"} }
func NewEdit() Tool      { return localTool{"Edit"} }
func NewMultiEdit() Tool { return localTool{"MultiEdit"} }
func NewLS() Tool        { return localTool{"LS"} }
func NewGlob() Tool      { return localTool{"Glob"} }
func NewGrep() Tool      { return localTool{"Grep"} }
func NewBash() Tool      { return localTool{"Bash"} }
func NewSleep() Tool     { return localTool{"Sleep"} }
func BackgroundTools() []Tool {
	out := []Tool{}
	for _, name := range []string{"TaskOutput", "TaskStop", "TaskList", "Monitor"} {
		out = append(out, localTool{name})
	}
	return out
}
func ShellSessionTools() []Tool {
	out := []Tool{}
	for _, name := range []string{"shell_open", "shell_send", "shell_read", "shell_close", "shell_list"} {
		out = append(out, localTool{name})
	}
	return out
}
func CaptureOnce(tc *ExecutionContext, text string) string {
	limit := 30000
	if tc != nil && tc.MaxOutputChars > 0 {
		limit = tc.MaxOutputChars
	}
	runes := []rune(text)
	if len(runes) <= limit {
		return text
	}
	if tc != nil && tc.OutputDir != "" {
		if err := os.MkdirAll(tc.OutputDir, 0700); err == nil {
			file, err := os.CreateTemp(tc.OutputDir, "output-*.txt")
			if err == nil {
				_, writeErr := file.WriteString(text)
				file.Close()
				if writeErr == nil {
					return string(runes[:limit]) + "\n[full tool output: " + file.Name() + "]"
				}
			}
		}
	}
	return string(runes[:limit]) + "\n[tool output truncated]"
}
func (s *TodoStore) Tool() Tool {
	native := NewTodoWriteTool(s)
	return todoAlias{native}
}

type aliasTool struct {
	name  string
	inner Tool
}

func (t aliasTool) Spec() llm.ToolSpec                        { spec := t.inner.Spec(); spec.Name = t.name; return spec }
func (t aliasTool) Active() bool                              { return t.inner.Active() }
func (t aliasTool) EffectsFor(args string) permission.Effects { return ToolEffects(t.inner, args) }
func (t aliasTool) Call(ctx context.Context, args string, sc scope.Scope) (string, error) {
	return t.inner.Call(ctx, args, sc)
}

func Capture(tc *ExecutionContext, text string) string { return CaptureOnce(tc, text) }

func InteractiveShellDisabled() bool { return os.Getenv("XBAI_DISABLE_INTERACTIVE_SHELL") == "1" }

// todoAlias reads the established application shape into the canonical store.
type todoAlias struct{ *TodoWriteTool }

func (t todoAlias) Spec() llm.ToolSpec {
	spec := t.TodoWriteTool.Spec()
	spec.Name = "TodoWrite"
	schema := NormalizeSchema(spec.Parameters)
	properties := schema["properties"].(map[string]any)
	properties["todos"] = properties["items"]
	item := properties["todos"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
	item["activeForm"] = map[string]any{"type": "string"}
	delete(schema, "required")
	schema["anyOf"] = []any{map[string]any{"required": []string{"items"}}, map[string]any{"required": []string{"todos"}}}
	spec.Parameters = schema
	return spec
}
func (t todoAlias) Call(ctx context.Context, args string, sc scope.Scope) (string, error) {
	var data map[string]json.RawMessage
	if err := json.Unmarshal([]byte(args), &data); err != nil {
		return "", err
	}
	items := data["items"]
	if len(items) == 0 {
		items = data["todos"]
	}
	var entries []map[string]any
	if err := json.Unmarshal(items, &entries); err != nil {
		return "", err
	}
	for _, item := range entries {
		if value, ok := item["activeForm"]; ok {
			item["active_form"] = value
			delete(item, "activeForm")
		}
	}
	converted, _ := json.Marshal(map[string]any{"items": entries})
	return t.TodoWriteTool.Call(ctx, string(converted), sc)
}
