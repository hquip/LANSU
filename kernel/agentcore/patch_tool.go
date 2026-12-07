package agentcore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"xbai/hashline"
	"xbai/llm"
	"xbai/review"
	models "xbai/scope"
)

type ApplyPatchTool struct{ workspaceTool }
type PatchDiagnoseTool struct{ workspaceTool }
type PatchBackupTool struct{ workspaceTool }

type patchEdit struct {
	Old        string `json:"old"`
	New        string `json:"new"`
	ReplaceAll bool   `json:"replace_all"`
}

type structuredPatchHunk struct {
	Header string
	Lines  []string
}

func (t *ApplyPatchTool) Active() bool { return false }
func (t *PatchDiagnoseTool) Active() bool {
	return false
}
func (t *PatchBackupTool) Active() bool { return false }

func (t *ApplyPatchTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_apply_patch",
		Description: "Apply precise patches. Supports content-hash-anchored hashline_edits (LINE#HASH), exact old/new replacements, or structured *** Begin Patch blocks with Add/Delete/Update/Move hunks.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"patch":   map[string]any{"type": "string", "description": "Optional structured patch block beginning with *** Begin Patch."},
				"path":    map[string]any{"type": "string", "description": "Relative file path."},
				"dry_run": map[string]any{"type": "boolean", "description": "Validate/simulate the patch without writing files."},
				"watcher_policy": map[string]any{
					"type":        "string",
					"description": "Optional file watcher overwrite policy before writing: ignore (default), warn, or block.",
				},
				"watcher_id":         map[string]any{"type": "string", "description": "Optional watcher id for watcher_policy."},
				"expected_file_hash": map[string]any{"type": "string", "description": "Optional SHA-256 prefix guard for hashline_edits."},
				"hashline_edits": map[string]any{
					"type":        "array",
					"description": "Atomic batch of LINE#HASH anchored edits from workspace_read_file(hashline=true).",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"op":           map[string]any{"type": "string", "description": "replace (default), insert_after, insert_before, or delete."},
							"anchor":       map[string]any{"type": "string", "description": "Single LINE#HASH anchor (e.g. 12#a3f)."},
							"start_anchor": map[string]any{"type": "string", "description": "Inclusive start LINE#HASH anchor."},
							"end_anchor":   map[string]any{"type": "string", "description": "Inclusive end LINE#HASH anchor."},
							"content":      map[string]any{"type": "string", "description": "Replacement or inserted text."},
							"lines":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Explicit line array alternative to content."},
						},
					},
				},
				"edits": map[string]any{
					"type":        "array",
					"description": "Ordered exact replacements.",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"old":         map[string]any{"type": "string"},
							"new":         map[string]any{"type": "string"},
							"replace_all": map[string]any{"type": "boolean"},
						},
						"required": []string{"old", "new"},
					},
				},
			},
		},
	}
}

func (t *PatchDiagnoseTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_patch_diagnose",
		Description: "Diagnose whether an exact replacement or structured patch is likely to apply. Read-only; returns match counts, fuzzy match hints, and nearest context.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path":  map[string]any{"type": "string", "description": "Relative file path for old/new diagnosis."},
				"old":   map[string]any{"type": "string", "description": "Old text to locate."},
				"new":   map[string]any{"type": "string", "description": "Optional replacement text; when supplied, diagnosis returns a suggested exact edit and structured patch hunk."},
				"patch": map[string]any{"type": "string", "description": "Optional structured patch block to inspect."},
			},
		},
	}
}

func (t *PatchBackupTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_patch_backup",
		Description: "List or restore automatic backups created before workspace_apply_patch modifies or deletes files.",
		Parameters: map[string]any{"type": "object", "properties": map[string]any{
			"action": map[string]any{"type": "string", "description": "list or restore"},
			"id":     map[string]any{"type": "string", "description": "Backup id for restore."},
			"path":   map[string]any{"type": "string", "description": "Optional path filter for list."},
			"limit":  map[string]any{"type": "integer"},
		}, "required": []string{"action"}},
	}
}

func (t *PatchBackupTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Action string `json:"action"`
		ID     string `json:"id"`
		Path   string `json:"path"`
		Limit  int    `json:"limit"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	switch strings.ToLower(strings.TrimSpace(a.Action)) {
	case "list":
		rows, err := t.listPatchBackups(a.Path, a.Limit)
		if err != nil {
			return "", err
		}
		return marshalToolJSON(rows, 24000)
	case "restore":
		out, err := t.restorePatchBackup(a.ID)
		if err != nil {
			return "", err
		}
		return marshalToolJSON(out, 8000)
	default:
		return "", fmt.Errorf("unknown patch backup action %q", a.Action)
	}
}

func (t *PatchDiagnoseTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Path  string `json:"path"`
		Old   string `json:"old"`
		New   string `json:"new"`
		Patch string `json:"patch"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	if strings.TrimSpace(a.Patch) != "" {
		if t.ReviewMode {
			for _, path := range structuredPatchAffectedPaths(a.Patch) {
				if review.IsReviewExcludedPath(filepath.ToSlash(path)) {
					return "[protected file omitted by review policy]", nil
				}
			}
		}
		return marshalToolJSON(t.diagnoseStructuredPatch(a.Patch), 24000)
	}
	if strings.TrimSpace(a.Path) == "" || a.Old == "" {
		return "", errors.New("path and old are required when patch is omitted")
	}
	if t.ReviewMode && review.IsReviewExcludedPath(filepath.ToSlash(strings.TrimSpace(a.Path))) {
		return "[protected file omitted by review policy]", nil
	}
	res, err := t.diagnoseOldText(a.Path, a.Old, a.New)
	if err != nil {
		return "", err
	}
	return marshalToolJSON(res, 12000)
}

func (t *ApplyPatchTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		Patch            string          `json:"patch"`
		Path             string          `json:"path"`
		DryRun           bool            `json:"dry_run"`
		WatcherPolicy    string          `json:"watcher_policy"`
		WatcherID        string          `json:"watcher_id"`
		ExpectedFileHash string          `json:"expected_file_hash"`
		HashlineEdits    []hashline.Edit `json:"hashline_edits"`
		Edits            []patchEdit     `json:"edits"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", fmt.Errorf("invalid arguments: %w", err)
	}
	if strings.TrimSpace(a.Patch) != "" {
		watcherCheck, err := watcherPolicyCheck(a.WatcherID, a.WatcherPolicy, structuredPatchAffectedPaths(a.Patch))
		if err != nil {
			return "", err
		}
		if a.DryRun {
			out := (&PatchDiagnoseTool{t.workspaceTool}).diagnoseStructuredPatch(a.Patch)
			if watcherCheck != nil {
				out["watcher_check"] = watcherCheck
			}
			return marshalToolJSON(out, 24000)
		}
		out, err := t.applyStructuredPatch(a.Patch)
		if err != nil {
			return "", err
		}
		if watcherCheck != nil {
			return marshalToolJSON(map[string]any{"result": out, "watcher_check": watcherCheck}, 12000)
		}
		return out, nil
	}
	if len(a.HashlineEdits) > 0 {
		path, err := t.resolve(a.Path)
		if err != nil {
			return "", err
		}
		rel, _ := filepath.Rel(t.Root, path)
		rel = filepath.ToSlash(rel)
		watcherCheck, err := watcherPolicyCheck(a.WatcherID, a.WatcherPolicy, []string{rel})
		if err != nil {
			return "", err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		if !utf8.Valid(b) {
			return "", errors.New("file is not valid UTF-8 text")
		}
		original := string(b)
		res, err := hashline.Apply(original, a.HashlineEdits, a.ExpectedFileHash)
		if err != nil {
			return "", err
		}
		if a.DryRun {
			out := map[string]any{
				"ok":            true,
				"mode":          "hashline",
				"path":          rel,
				"applied_edits": res.AppliedEdits,
				"would_change":  res.Changed,
				"line_count":    res.LineCount,
				"file_sha256":   res.FileSHA256,
			}
			if watcherCheck != nil {
				out["watcher_check"] = watcherCheck
			}
			return marshalToolJSON(out, 8000)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return "", err
		}
		backup, _ := t.savePatchBackup(rel, original, "hashline")
		if err := os.WriteFile(path, []byte(res.Content), 0o644); err != nil {
			return "", err
		}
		result := fmt.Sprintf("patched %s (%d hashline edit(s), file_sha256=%s, backup=%s)", rel, res.AppliedEdits, res.FileSHA256, backup)
		if watcherCheck != nil {
			return marshalToolJSON(map[string]any{"result": result, "watcher_check": watcherCheck}, 12000)
		}
		return result, nil
	}
	if len(a.Edits) == 0 {
		return "", errors.New("no edits supplied")
	}
	path, err := t.resolve(a.Path)
	if err != nil {
		return "", err
	}
	rel, _ := filepath.Rel(t.Root, path)
	rel = filepath.ToSlash(rel)
	watcherCheck, err := watcherPolicyCheck(a.WatcherID, a.WatcherPolicy, []string{rel})
	if err != nil {
		return "", err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	if !utf8.Valid(b) {
		return "", errors.New("file is not valid UTF-8 text")
	}
	text := string(b)
	total := 0
	original := text
	for i, edit := range a.Edits {
		if edit.Old == "" {
			return "", fmt.Errorf("edit %d old text empty", i)
		}
		count := strings.Count(text, edit.Old)
		if count == 0 {
			diag := patchEditFailureDiagnostic(rel, text, edit.Old, edit.New)
			return "", fmt.Errorf("edit %d old text not found in %s; %s", i, rel, diag)
		}
		if !edit.ReplaceAll && count != 1 {
			diag := patchEditAmbiguousDiagnostic(rel, text, edit.Old, edit.New, count)
			return "", fmt.Errorf("edit %d old text occurs %d times in %s; %s", i, count, rel, diag)
		}
		if edit.ReplaceAll {
			text = strings.ReplaceAll(text, edit.Old, edit.New)
			total += count
		} else {
			text = strings.Replace(text, edit.Old, edit.New, 1)
			total++
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	if a.DryRun {
		out := map[string]any{
			"ok":           true,
			"path":         rel,
			"replacements": total,
			"would_change": original != text,
			"old_bytes":    len(original),
			"new_bytes":    len(text),
		}
		if watcherCheck != nil {
			out["watcher_check"] = watcherCheck
		}
		return marshalToolJSON(out, 8000)
	}
	backup, _ := t.savePatchBackup(rel, original, "edits")
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		return "", err
	}
	result := fmt.Sprintf("patched %s (%d replacement(s), backup=%s)", rel, total, backup)
	if watcherCheck != nil {
		return marshalToolJSON(map[string]any{"result": result, "watcher_check": watcherCheck}, 12000)
	}
	return result, nil
}

func structuredPatchAffectedPaths(patch string) []string {
	lines := strings.Split(strings.ReplaceAll(patch, "\r\n", "\n"), "\n")
	var paths []string
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		switch {
		case strings.HasPrefix(line, "*** Add File: "):
			paths = append(paths, strings.TrimSpace(strings.TrimPrefix(line, "*** Add File: ")))
		case strings.HasPrefix(line, "*** Delete File: "):
			paths = append(paths, strings.TrimSpace(strings.TrimPrefix(line, "*** Delete File: ")))
		case strings.HasPrefix(line, "*** Update File: "):
			paths = append(paths, strings.TrimSpace(strings.TrimPrefix(line, "*** Update File: ")))
			for j := i + 1; j < len(lines); j++ {
				trimmed := strings.TrimSpace(lines[j])
				if strings.HasPrefix(trimmed, "*** ") && !strings.HasPrefix(trimmed, "*** Move to: ") {
					break
				}
				if strings.HasPrefix(lines[j], "*** Move to: ") {
					paths = append(paths, strings.TrimSpace(strings.TrimPrefix(lines[j], "*** Move to: ")))
					break
				}
			}
		}
	}
	return uniqueWatchTargets(paths)
}

func (t *ApplyPatchTool) applyStructuredPatch(patch string) (out string, err error) {
	lines := strings.Split(strings.ReplaceAll(patch, "\r\n", "\n"), "\n")
	if len(lines) < 2 || strings.TrimSpace(lines[0]) != "*** Begin Patch" {
		return "", errors.New("patch must start with *** Begin Patch")
	}
	tx := newPatchTxn()
	committed := false
	defer func() {
		if err != nil && !committed {
			if rbErr := tx.rollback(); rbErr != nil {
				err = fmt.Errorf("%w; rollback failed: %v", err, rbErr)
			}
		}
	}()
	var changed []string
	for i := 1; i < len(lines); {
		line := strings.TrimSpace(lines[i])
		switch {
		case line == "*** End Patch":
			committed = true
			return fmt.Sprintf("applied patch (%d file change(s)): %s", len(changed), strings.Join(changed, ", ")), nil
		case strings.HasPrefix(line, "*** Add File: "):
			path := strings.TrimSpace(strings.TrimPrefix(line, "*** Add File: "))
			var body []string
			i++
			for i < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[i]), "*** ") {
				if !strings.HasPrefix(lines[i], "+") {
					return "", fmt.Errorf("add file %s: expected + line", path)
				}
				body = append(body, strings.TrimPrefix(lines[i], "+"))
				i++
			}
			full, err := t.resolve(path)
			if err != nil {
				return "", err
			}
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				return "", err
			}
			if _, err := os.Stat(full); err == nil {
				return "", fmt.Errorf("add file already exists: %s", path)
			}
			if err := tx.record(full); err != nil {
				return "", err
			}
			if err := os.WriteFile(full, []byte(strings.Join(body, "\n")), 0o644); err != nil {
				return "", err
			}
			changed = append(changed, filepath.ToSlash(path))
		case strings.HasPrefix(line, "*** Delete File: "):
			path := strings.TrimSpace(strings.TrimPrefix(line, "*** Delete File: "))
			full, err := t.resolve(path)
			if err != nil {
				return "", err
			}
			if err := tx.record(full); err != nil {
				return "", err
			}
			if b, err := os.ReadFile(full); err == nil && utf8.Valid(b) {
				_, _ = t.savePatchBackup(filepath.ToSlash(path), string(b), "delete")
			}
			if err := os.Remove(full); err != nil {
				return "", err
			}
			changed = append(changed, filepath.ToSlash(path))
			i++
		case strings.HasPrefix(line, "*** Update File: "):
			path := strings.TrimSpace(strings.TrimPrefix(line, "*** Update File: "))
			i++
			var moveTo string
			var hunks []structuredPatchHunk
			var cur []string
			header := ""
			for i < len(lines) {
				trimmed := strings.TrimSpace(lines[i])
				if strings.HasPrefix(trimmed, "*** ") && !strings.HasPrefix(trimmed, "*** Move to: ") {
					break
				}
				l := lines[i]
				if strings.HasPrefix(l, "*** Move to: ") {
					moveTo = strings.TrimSpace(strings.TrimPrefix(l, "*** Move to: "))
					i++
					continue
				}
				if strings.HasPrefix(l, "@@") {
					if len(cur) > 0 {
						hunks = append(hunks, structuredPatchHunk{Header: header, Lines: cur})
						cur = nil
					}
					header = patchHunkHeader(l)
					i++
					continue
				}
				cur = append(cur, l)
				i++
			}
			if len(cur) > 0 {
				hunks = append(hunks, structuredPatchHunk{Header: header, Lines: cur})
			}
			if err := t.applyUpdateHunks(path, hunks, tx); err != nil {
				return "", err
			}
			if moveTo != "" {
				from, err := t.resolve(path)
				if err != nil {
					return "", err
				}
				to, err := t.resolve(moveTo)
				if err != nil {
					return "", err
				}
				if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
					return "", err
				}
				if _, err := os.Stat(to); err == nil {
					return "", fmt.Errorf("move target already exists: %s", moveTo)
				}
				if err := tx.record(from); err != nil {
					return "", err
				}
				if err := tx.record(to); err != nil {
					return "", err
				}
				if b, err := os.ReadFile(from); err == nil && utf8.Valid(b) {
					_, _ = t.savePatchBackup(filepath.ToSlash(path), string(b), "move")
				}
				if err := os.Rename(from, to); err != nil {
					return "", err
				}
				changed = append(changed, filepath.ToSlash(path)+" -> "+filepath.ToSlash(moveTo))
			} else {
				changed = append(changed, filepath.ToSlash(path))
			}
		default:
			if line == "" {
				i++
				continue
			}
			return "", fmt.Errorf("unsupported patch directive at line %d: %s", i+1, lines[i])
		}
	}
	return "", errors.New("patch missing *** End Patch")
}

func (t *PatchDiagnoseTool) diagnoseOldText(path, old, newText string) (map[string]any, error) {
	full, err := t.resolve(path)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(full)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(b) {
		return nil, errors.New("file is not valid UTF-8 text")
	}
	text := string(b)
	count := strings.Count(text, old)
	_, fuzzy := replaceFuzzyTrimSpace(text, old, old)
	_, fuzzyAll := replaceFuzzyTrimAllSpace(text, old, old)
	_, fuzzyIndent := replaceFuzzyIndentSpace(text, old, old)
	oldLines := strings.Split(old, "\n")
	win := bestPatchOldWindow(text, oldLines)
	out := map[string]any{
		"path":                 filepath.ToSlash(path),
		"exact_matches":        count,
		"fuzzy_trim_right":     fuzzy,
		"fuzzy_trim_each_line": fuzzyAll,
		"fuzzy_indent":         fuzzyIndent,
		"nearest_context":      nearestPatchContext(text, oldLines),
		"candidate_contexts":   patchCandidateContexts(text, oldLines, 5),
		"suggested_old":        firstPatchCandidateText(text, oldLines),
		"suggested_old_window": win,
		"advice":               patchAdvice(count, fuzzy || fuzzyAll || fuzzyIndent),
	}
	if newText != "" {
		out["suggested_edit"] = suggestedExactEdit(win, old, newText)
		out["suggested_patch"] = suggestedPatchFromWindow(filepath.ToSlash(path), win, newText)
	}
	return out, nil
}

func patchEditFailureDiagnostic(path, text, old, newText string) string {
	oldLines := strings.Split(old, "\n")
	win := bestPatchOldWindow(text, oldLines)
	parts := []string{patchAdvice(0, fuzzyOldTextExists(text, old))}
	if win != nil {
		parts = append(parts, "closest window line "+fmt.Sprint(win["line_start"])+"-"+fmt.Sprint(win["line_end"]))
		if s := compactOneLine(fmt.Sprint(win["text"]), 240); s != "" {
			parts = append(parts, "suggested_old="+s)
		}
		if newText != "" {
			if patch := compactOneLine(suggestedPatchFromWindow(path, win, newText), 420); patch != "" {
				parts = append(parts, "suggested_patch="+patch)
			}
		}
	}
	return strings.Join(parts, "; ")
}

func patchEditAmbiguousDiagnostic(path, text, old, newText string, count int) string {
	oldLines := strings.Split(old, "\n")
	candidates := patchCandidateContexts(text, oldLines, 3)
	parts := []string{patchAdvice(count, false)}
	for i, item := range candidates {
		line := fmt.Sprint(item["line_start"]) + "-" + fmt.Sprint(item["line_end"])
		parts = append(parts, fmt.Sprintf("candidate%d=line %s %s", i+1, line, compactOneLine(fmt.Sprint(item["text"]), 180)))
	}
	if newText != "" && len(candidates) > 0 {
		if patch := compactOneLine(suggestedPatchFromWindow(path, candidates[0], newText), 360); patch != "" {
			parts = append(parts, "example_suggested_patch="+patch)
		}
	}
	return strings.Join(parts, "; ")
}

func fuzzyOldTextExists(text, old string) bool {
	_, fuzzy := replaceFuzzyTrimSpace(text, old, old)
	if fuzzy {
		return true
	}
	_, fuzzy = replaceFuzzyTrimAllSpace(text, old, old)
	if fuzzy {
		return true
	}
	_, fuzzy = replaceFuzzyIndentSpace(text, old, old)
	return fuzzy
}

func compactOneLine(s string, limit int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", "\\n"))
	if limit > 0 && len(s) > limit {
		s = clampString(s, limit)
	}
	return s
}

func suggestedExactEdit(win map[string]any, originalOld, newText string) map[string]any {
	old := originalOld
	if win != nil {
		if s := fmt.Sprint(win["text"]); strings.TrimSpace(s) != "" {
			old = s
		}
	}
	return map[string]any{
		"old": old,
		"new": newText,
	}
}

func suggestedPatchFromWindow(path string, win map[string]any, newText string) string {
	if win == nil {
		return ""
	}
	oldText := fmt.Sprint(win["text"])
	if strings.TrimSpace(oldText) == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString("*** Begin Patch\n")
	b.WriteString("*** Update File: ")
	b.WriteString(filepath.ToSlash(path))
	b.WriteString("\n@@\n")
	for _, line := range strings.Split(oldText, "\n") {
		b.WriteString("-")
		b.WriteString(line)
		b.WriteString("\n")
	}
	for _, line := range strings.Split(newText, "\n") {
		b.WriteString("+")
		b.WriteString(line)
		b.WriteString("\n")
	}
	b.WriteString("*** End Patch")
	return b.String()
}

func (t *PatchDiagnoseTool) diagnoseStructuredPatch(patch string) map[string]any {
	lines := strings.Split(strings.ReplaceAll(patch, "\r\n", "\n"), "\n")
	out := map[string]any{"valid_header": len(lines) > 0 && strings.TrimSpace(lines[0]) == "*** Begin Patch"}
	var files []map[string]any
	var problems []string
	for i := 1; i < len(lines); {
		line := strings.TrimSpace(lines[i])
		switch {
		case line == "*** End Patch":
			out["files"] = files
			out["problems"] = problems
			out["ok"] = len(problems) == 0 && out["valid_header"] == true
			return out
		case strings.HasPrefix(line, "*** Add File: "):
			path := strings.TrimSpace(strings.TrimPrefix(line, "*** Add File: "))
			full, err := t.resolve(path)
			exists := false
			if err == nil {
				_, statErr := os.Stat(full)
				exists = statErr == nil
			}
			files = append(files, map[string]any{"op": "add", "path": filepath.ToSlash(path), "exists": exists, "ok": err == nil && !exists})
			if err != nil {
				problems = append(problems, err.Error())
			}
			if exists {
				problems = append(problems, "add file already exists: "+path)
			}
			i++
			for i < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[i]), "*** ") {
				if !strings.HasPrefix(lines[i], "+") {
					problems = append(problems, fmt.Sprintf("add file %s line %d missing + prefix", path, i+1))
				}
				i++
			}
		case strings.HasPrefix(line, "*** Delete File: "):
			path := strings.TrimSpace(strings.TrimPrefix(line, "*** Delete File: "))
			full, err := t.resolve(path)
			exists := false
			if err == nil {
				_, statErr := os.Stat(full)
				exists = statErr == nil
			}
			files = append(files, map[string]any{"op": "delete", "path": filepath.ToSlash(path), "exists": exists, "ok": err == nil && exists})
			if err != nil {
				problems = append(problems, err.Error())
			} else if !exists {
				problems = append(problems, "delete file missing: "+path)
			}
			i++
		case strings.HasPrefix(line, "*** Update File: "):
			path := strings.TrimSpace(strings.TrimPrefix(line, "*** Update File: "))
			i++
			var hunks []structuredPatchHunk
			var cur []string
			header := ""
			moveTo := ""
			for i < len(lines) {
				trimmed := strings.TrimSpace(lines[i])
				if strings.HasPrefix(trimmed, "*** ") && !strings.HasPrefix(trimmed, "*** Move to: ") {
					break
				}
				l := lines[i]
				if strings.HasPrefix(l, "*** Move to: ") {
					moveTo = strings.TrimSpace(strings.TrimPrefix(l, "*** Move to: "))
					i++
					continue
				}
				if strings.HasPrefix(l, "@@") {
					if len(cur) > 0 {
						hunks = append(hunks, structuredPatchHunk{Header: header, Lines: cur})
						cur = nil
					}
					header = patchHunkHeader(l)
					i++
					continue
				}
				cur = append(cur, l)
				i++
			}
			if len(cur) > 0 {
				hunks = append(hunks, structuredPatchHunk{Header: header, Lines: cur})
			}
			report := t.diagnoseUpdate(path, moveTo, hunks)
			files = append(files, report)
			if ps, ok := report["problems"].([]string); ok {
				problems = append(problems, ps...)
			}
		default:
			if line == "" {
				i++
				continue
			}
			problems = append(problems, fmt.Sprintf("unsupported directive at line %d: %s", i+1, lines[i]))
			i++
		}
	}
	problems = append(problems, "patch missing *** End Patch")
	out["files"] = files
	out["problems"] = problems
	out["ok"] = false
	return out
}

func (t *PatchDiagnoseTool) diagnoseUpdate(path, moveTo string, hunks []structuredPatchHunk) map[string]any {
	report := map[string]any{"op": "update", "path": filepath.ToSlash(path), "move_to": filepath.ToSlash(moveTo), "hunks": len(hunks)}
	var problems []string
	full, err := t.resolve(path)
	if err != nil {
		report["problems"] = []string{err.Error()}
		report["ok"] = false
		return report
	}
	b, err := os.ReadFile(full)
	if err != nil {
		report["problems"] = []string{err.Error()}
		report["ok"] = false
		return report
	}
	if !utf8.Valid(b) {
		report["problems"] = []string{"file is not valid UTF-8 text"}
		report["ok"] = false
		return report
	}
	text := string(b)
	var hunkReports []map[string]any
	for idx, h := range hunks {
		oldText, newText, err := patchTextsFromHunk(h.Lines)
		if err != nil {
			problems = append(problems, err.Error())
			hunkReports = append(hunkReports, map[string]any{"index": idx + 1, "ok": false, "error": err.Error()})
			continue
		}
		count := patchLineSequenceCount(text, oldText)
		anchorMatches := patchAnchorMatches(text, h.Header)
		_, fuzzy := replaceFuzzyTrimSpace(text, oldText, oldText)
		_, fuzzyAll := replaceFuzzyTrimAllSpace(text, oldText, oldText)
		_, fuzzyIndent := replaceFuzzyIndentSpace(text, oldText, oldText)
		oldLines := strings.Split(oldText, "\n")
		hunkReport := map[string]any{
			"index":                idx + 1,
			"exact_matches":        count,
			"fuzzy_trim_right":     fuzzy,
			"fuzzy_trim_each_line": fuzzyAll,
			"fuzzy_indent":         fuzzyIndent,
			"nearest_context":      nearestPatchContext(text, oldLines),
			"candidate_contexts":   patchCandidateContexts(text, oldLines, 5),
			"suggested_old":        firstPatchCandidateText(text, oldLines),
			"suggested_old_window": bestPatchOldWindow(text, oldLines),
			"suggested_patch_hunk": suggestedPatchHunk(text, oldLines, newText),
			"candidate_anchors":    patchAnchorSuggestions(text, oldText, newText, 5),
			"anchor":               h.Header,
			"anchor_matches":       anchorMatches,
			"advice":               patchAdvice(count, fuzzy || fuzzyAll || fuzzyIndent),
		}
		ok := count == 1 || (count > 1 && h.Header != "" && anchorMatches == 1) || (count == 0 && (fuzzy || fuzzyAll || fuzzyIndent))
		hunkReport["ok"] = ok
		if !ok {
			problems = append(problems, fmt.Sprintf("hunk %d: %s", idx+1, patchAdvice(count, fuzzy || fuzzyAll || fuzzyIndent)))
		}
		hunkReports = append(hunkReports, hunkReport)
	}
	report["hunk_reports"] = hunkReports
	report["problems"] = problems
	report["ok"] = len(problems) == 0
	return report
}

func oldTextFromPatchHunk(h []string) (string, error) {
	oldText, _, err := patchTextsFromHunk(h)
	return oldText, err
}

func patchTextsFromHunk(h []string) (string, string, error) {
	var oldLines []string
	var newLines []string
	for _, l := range h {
		if strings.TrimSpace(l) == "*** End of File" {
			continue
		}
		if l == "" {
			oldLines = append(oldLines, "")
			newLines = append(newLines, "")
			continue
		}
		switch l[0] {
		case ' ', '-':
			oldLines = append(oldLines, l[1:])
			if l[0] == ' ' {
				newLines = append(newLines, l[1:])
			}
		case '+':
			newLines = append(newLines, l[1:])
		default:
			return "", "", fmt.Errorf("expected context/+/- line: %q", l)
		}
	}
	return strings.Join(oldLines, "\n"), strings.Join(newLines, "\n"), nil
}

func patchHunkHeader(line string) string {
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "@@") {
		return ""
	}
	line = strings.TrimSpace(strings.TrimPrefix(line, "@@"))
	line = strings.TrimSpace(strings.TrimSuffix(line, "@@"))
	return line
}

func patchAnchorMatches(text, header string) int {
	header = normalizePatchSpace(header)
	if header == "" {
		return 0
	}
	count := 0
	for _, line := range strings.Split(text, "\n") {
		if patchAnchorLineMatches(line, header) {
			count++
		}
	}
	return count
}

func patchAnchorLineMatches(line, header string) bool {
	line = normalizePatchSpace(line)
	header = normalizePatchSpace(header)
	if line == "" || header == "" {
		return false
	}
	return strings.Contains(line, header) || strings.Contains(header, line)
}

func patchAdvice(count int, fuzzy bool) string {
	switch {
	case count == 1:
		return "exactly one match; patch should apply"
	case count > 1:
		return fmt.Sprintf("%d exact matches; add more surrounding context", count)
	case fuzzy:
		return "no exact match, but whitespace/indentation-insensitive fuzzy match exists"
	default:
		return "old text not found; refresh context from the file before patching"
	}
}

func (t *ApplyPatchTool) applyUpdateHunks(path string, hunks []structuredPatchHunk, tx *patchTxn) error {
	full, err := t.resolve(path)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(full)
	if err != nil {
		return err
	}
	if !utf8.Valid(b) {
		return errors.New("file is not valid UTF-8 text")
	}
	text := string(b)
	original := text
	for idx, h := range hunks {
		oldText, newText, err := patchTextsFromHunk(h.Lines)
		if err != nil {
			return fmt.Errorf("hunk %d: %w", idx+1, err)
		}
		if oldText == "" && newText == "" {
			continue
		}
		count := patchLineSequenceCount(text, oldText)
		if count == 0 {
			next, ok := replaceFuzzyTrimSpace(text, oldText, newText)
			if ok {
				text = next
				continue
			}
			next, ok = replaceFuzzyIndentSpace(text, oldText, newText)
			if ok {
				text = next
				continue
			}
			next, ok = replaceFuzzyTrimAllSpace(text, oldText, newText)
			if ok {
				text = next
				continue
			}
			oldLines := strings.Split(oldText, "\n")
			return fmt.Errorf("hunk %d old text not found in %s; nearest context: %s; suggested old: %s", idx+1, path, nearestPatchContext(text, oldLines), bestPatchOldWindowText(text, oldLines))
		}
		if count > 1 && strings.TrimSpace(h.Header) != "" {
			next, ok := replacePatchLineSequenceNearAnchor(text, oldText, newText, h.Header)
			if ok {
				text = next
				continue
			}
		}
		if count > 1 {
			return fmt.Errorf("hunk %d old text occurs %d times in %s; add more context; candidate anchors: %s", idx+1, count, path, compactOneLine(fmt.Sprint(patchAnchorSuggestions(text, oldText, newText, 5)), 600))
		}
		text = replacePatchLineSequence(text, oldText, newText)
	}
	if original != text {
		if tx != nil {
			if err := tx.record(full); err != nil {
				return err
			}
		}
		_, _ = t.savePatchBackup(filepath.ToSlash(path), original, "hunk")
	}
	return os.WriteFile(full, []byte(text), 0o644)
}

type patchTxn struct {
	entries []patchTxnEntry
	seen    map[string]bool
}

type patchTxnEntry struct {
	Path    string
	Exists  bool
	Content []byte
	Mode    os.FileMode
}

func newPatchTxn() *patchTxn {
	return &patchTxn{seen: map[string]bool{}}
}

func (tx *patchTxn) record(path string) error {
	if tx == nil {
		return nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	abs = filepath.Clean(abs)
	if tx.seen[abs] {
		return nil
	}
	tx.seen[abs] = true
	ent := patchTxnEntry{Path: abs}
	info, statErr := os.Stat(abs)
	if statErr == nil {
		ent.Exists = true
		ent.Mode = info.Mode()
		b, err := os.ReadFile(abs)
		if err != nil {
			return err
		}
		ent.Content = b
	} else if !os.IsNotExist(statErr) {
		return statErr
	}
	tx.entries = append(tx.entries, ent)
	return nil
}

func (tx *patchTxn) rollback() error {
	if tx == nil {
		return nil
	}
	var errs []string
	for i := len(tx.entries) - 1; i >= 0; i-- {
		ent := tx.entries[i]
		if ent.Exists {
			if err := os.MkdirAll(filepath.Dir(ent.Path), 0o755); err != nil {
				errs = append(errs, err.Error())
				continue
			}
			mode := ent.Mode
			if mode == 0 {
				mode = 0o644
			}
			if err := os.WriteFile(ent.Path, ent.Content, mode.Perm()); err != nil {
				errs = append(errs, err.Error())
			}
			continue
		}
		if err := os.Remove(ent.Path); err != nil && !os.IsNotExist(err) {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

type patchBackupMeta struct {
	ID        string    `json:"id"`
	Path      string    `json:"path"`
	Reason    string    `json:"reason,omitempty"`
	File      string    `json:"file"`
	CreatedAt time.Time `json:"created_at"`
}

func (t workspaceTool) patchBackupDir() string {
	return filepath.Join(t.Root, ".agent", "xbai", "patch-backups")
}

func (t workspaceTool) savePatchBackup(rel, content, reason string) (string, error) {
	rel = filepath.ToSlash(strings.TrimSpace(rel))
	if rel == "" {
		return "", errors.New("backup path required")
	}
	if _, err := t.resolve(filepath.FromSlash(rel)); err != nil {
		return "", fmt.Errorf("validate backup target: %w", err)
	}
	id := "patch-" + time.Now().UTC().Format("20060102-150405.000000000")
	dir := t.patchBackupDir()
	if err := EnsurePrivateDirectory(dir); err != nil {
		return "", err
	}
	dataFile := id + ".bak"
	dataPath := filepath.Join(dir, dataFile)
	file, err := os.OpenFile(dataPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := file.WriteString(content); err != nil {
		_ = file.Close()
		_ = os.Remove(dataPath)
		return "", err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(dataPath)
		return "", err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(dataPath)
		return "", err
	}
	meta := patchBackupMeta{ID: id, Path: rel, Reason: reason, File: dataFile, CreatedAt: time.Now().UTC()}
	if err := writeJSONAtomic(filepath.Join(dir, id+".json"), meta); err != nil {
		_ = os.Remove(dataPath)
		return "", err
	}
	return id, nil
}

func (t workspaceTool) listPatchBackups(pathFilter string, limit int) ([]patchBackupMeta, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	dir := t.patchBackupDir()
	exists, inspectErr := inspectPrivateDirectory(dir)
	if inspectErr != nil {
		return nil, inspectErr
	}
	if !exists {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	filter := filepath.ToSlash(strings.TrimSpace(pathFilter))
	var rows []patchBackupMeta
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		var meta patchBackupMeta
		if readJSONFile(filepath.Join(dir, ent.Name()), &meta) != nil {
			continue
		}
		id := strings.TrimSuffix(ent.Name(), ".json")
		if validatePatchBackupMeta(meta, id) != nil {
			continue
		}
		if filter != "" && meta.Path != filter {
			continue
		}
		rows = append(rows, meta)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].CreatedAt.After(rows[j].CreatedAt) })
	if len(rows) > limit {
		rows = rows[:limit]
	}
	return rows, nil
}

func (t workspaceTool) restorePatchBackup(id string) (map[string]any, error) {
	id = strings.TrimSpace(id)
	if !validPatchBackupID(id) {
		return nil, errors.New("backup id required")
	}
	dir := t.patchBackupDir()
	if err := validatePrivateDirectory(dir); err != nil {
		return nil, fmt.Errorf("validate patch backup directory: %w", err)
	}
	var meta patchBackupMeta
	if err := readJSONFile(filepath.Join(dir, id+".json"), &meta); err != nil {
		return nil, err
	}
	if err := validatePatchBackupMeta(meta, id); err != nil {
		return nil, err
	}
	full, err := t.resolve(meta.Path)
	if err != nil {
		return nil, err
	}
	b, err := readPatchBackupData(dir, meta.File)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(full, b, 0o644); err != nil {
		return nil, err
	}
	return map[string]any{"restored": meta.Path, "backup_id": id, "bytes": len(b)}, nil
}

func validPatchBackupID(id string) bool {
	return id != "" && strings.HasPrefix(id, "patch-") && safeID(id) == id && !strings.ContainsAny(id, `/\\`)
}

func validatePatchBackupMeta(meta patchBackupMeta, id string) error {
	if !validPatchBackupID(id) || meta.ID != id {
		return errors.New("patch backup metadata id does not match its file")
	}
	expected := id + ".bak"
	if meta.File != expected || filepath.Base(meta.File) != meta.File || filepath.IsAbs(meta.File) {
		return errors.New("patch backup metadata contains an invalid data file")
	}
	if strings.TrimSpace(meta.Path) == "" {
		return errors.New("patch backup metadata path is empty")
	}
	return nil
}

func readPatchBackupData(dir, name string) ([]byte, error) {
	if err := validatePrivateDirectory(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, name)
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return nil, errors.New("patch backup data must be a regular non-symlink file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) {
		return nil, errors.New("patch backup data changed while opening")
	}
	body, err := io.ReadAll(file)
	if err != nil {
		return nil, err
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, current) {
		return nil, errors.New("patch backup data changed while reading")
	}
	if err := validatePrivateDirectory(dir); err != nil {
		return nil, fmt.Errorf("patch backup directory changed while reading: %w", err)
	}
	return body, nil
}

func replaceFuzzyTrimSpace(text, oldText, newText string) (string, bool) {
	oldLines := strings.Split(oldText, "\n")
	lines := strings.Split(text, "\n")
	if len(oldLines) == 0 || len(oldLines) > len(lines) {
		return text, false
	}
	matchAt := -1
	for i := 0; i <= len(lines)-len(oldLines); i++ {
		ok := true
		for j := range oldLines {
			if strings.TrimRight(lines[i+j], " \t") != strings.TrimRight(oldLines[j], " \t") {
				ok = false
				break
			}
		}
		if ok {
			if matchAt != -1 {
				return text, false
			}
			matchAt = i
		}
	}
	if matchAt < 0 {
		return text, false
	}
	newLines := strings.Split(newText, "\n")
	out := append([]string{}, lines[:matchAt]...)
	out = append(out, newLines...)
	out = append(out, lines[matchAt+len(oldLines):]...)
	return strings.Join(out, "\n"), true
}

func replaceFuzzyTrimAllSpace(text, oldText, newText string) (string, bool) {
	oldLines := strings.Split(oldText, "\n")
	lines := strings.Split(text, "\n")
	if len(oldLines) == 0 || len(oldLines) > len(lines) {
		return text, false
	}
	matchAt := -1
	for i := 0; i <= len(lines)-len(oldLines); i++ {
		ok := true
		for j := range oldLines {
			if strings.TrimSpace(lines[i+j]) != strings.TrimSpace(oldLines[j]) {
				ok = false
				break
			}
		}
		if ok {
			if matchAt != -1 {
				return text, false
			}
			matchAt = i
		}
	}
	if matchAt < 0 {
		return text, false
	}
	newLines := strings.Split(newText, "\n")
	out := append([]string{}, lines[:matchAt]...)
	out = append(out, newLines...)
	out = append(out, lines[matchAt+len(oldLines):]...)
	return strings.Join(out, "\n"), true
}

func patchLineSequenceCount(text, oldText string) int {
	oldLines := strings.Split(oldText, "\n")
	lines := strings.Split(text, "\n")
	if len(oldLines) == 0 || len(oldLines) > len(lines) {
		return 0
	}
	count := 0
	for i := 0; i <= len(lines)-len(oldLines); i++ {
		ok := true
		for j := range oldLines {
			if lines[i+j] != oldLines[j] {
				ok = false
				break
			}
		}
		if ok {
			count++
		}
	}
	return count
}

func replacePatchLineSequence(text, oldText, newText string) string {
	oldLines := strings.Split(oldText, "\n")
	lines := strings.Split(text, "\n")
	for i := 0; i <= len(lines)-len(oldLines); i++ {
		ok := true
		for j := range oldLines {
			if lines[i+j] != oldLines[j] {
				ok = false
				break
			}
		}
		if ok {
			newLines := strings.Split(newText, "\n")
			out := append([]string{}, lines[:i]...)
			out = append(out, newLines...)
			out = append(out, lines[i+len(oldLines):]...)
			return strings.Join(out, "\n")
		}
	}
	return text
}

func replacePatchLineSequenceNearAnchor(text, oldText, newText, header string) (string, bool) {
	header = normalizePatchSpace(header)
	if header == "" {
		return text, false
	}
	oldLines := strings.Split(oldText, "\n")
	lines := strings.Split(text, "\n")
	if len(oldLines) == 0 || len(oldLines) > len(lines) {
		return text, false
	}
	anchor := -1
	for i, line := range lines {
		if patchAnchorLineMatches(line, header) {
			if anchor != -1 {
				return text, false
			}
			anchor = i
		}
	}
	if anchor < 0 {
		return text, false
	}
	bestStart := -1
	bestDistance := len(lines) + 1
	tied := false
	for i := 0; i <= len(lines)-len(oldLines); i++ {
		ok := true
		for j := range oldLines {
			if lines[i+j] != oldLines[j] {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		dist := i - anchor
		if dist < 0 {
			dist = -dist
		}
		if dist < bestDistance {
			bestDistance = dist
			bestStart = i
			tied = false
		} else if dist == bestDistance {
			tied = true
		}
	}
	if bestStart < 0 || tied {
		return text, false
	}
	newLines := strings.Split(newText, "\n")
	out := append([]string{}, lines[:bestStart]...)
	out = append(out, newLines...)
	out = append(out, lines[bestStart+len(oldLines):]...)
	return strings.Join(out, "\n"), true
}

func replaceFuzzyIndentSpace(text, oldText, newText string) (string, bool) {
	oldLines := strings.Split(oldText, "\n")
	lines := strings.Split(text, "\n")
	if len(oldLines) == 0 || len(oldLines) > len(lines) {
		return text, false
	}
	matchAt := -1
	for i := 0; i <= len(lines)-len(oldLines); i++ {
		ok := true
		for j := range oldLines {
			if strings.TrimSpace(lines[i+j]) != strings.TrimSpace(oldLines[j]) {
				ok = false
				break
			}
		}
		if ok {
			if matchAt != -1 {
				return text, false
			}
			matchAt = i
		}
	}
	if matchAt < 0 {
		return text, false
	}
	actualBase := firstNonEmptyIndent(lines[matchAt : matchAt+len(oldLines)])
	patchBase := firstNonEmptyIndent(oldLines)
	newLines := strings.Split(newText, "\n")
	for i, line := range newLines {
		if strings.TrimSpace(line) == "" {
			newLines[i] = ""
			continue
		}
		indent := leadingWhitespace(line)
		switch {
		case patchBase != "" && strings.HasPrefix(indent, patchBase):
			newLines[i] = actualBase + strings.TrimPrefix(line, patchBase)
		case patchBase == "":
			newLines[i] = actualBase + strings.TrimLeft(line, " \t")
		}
	}
	out := append([]string{}, lines[:matchAt]...)
	out = append(out, newLines...)
	out = append(out, lines[matchAt+len(oldLines):]...)
	return strings.Join(out, "\n"), true
}

func leadingWhitespace(s string) string {
	return s[:len(s)-len(strings.TrimLeft(s, " \t"))]
}

func firstNonEmptyIndent(lines []string) string {
	for _, line := range lines {
		if strings.TrimSpace(line) != "" {
			return leadingWhitespace(line)
		}
	}
	return ""
}

func nearestPatchContext(text string, oldLines []string) string {
	var needles []string
	for _, line := range oldLines {
		line = strings.TrimSpace(line)
		if len(line) >= 8 {
			needles = append(needles, line)
		}
	}
	if len(needles) == 0 {
		return "(no usable context)"
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		for _, needle := range needles {
			if strings.Contains(strings.TrimSpace(line), needle) {
				start := i - 2
				if start < 0 {
					start = 0
				}
				end := i + 3
				if end > len(lines) {
					end = len(lines)
				}
				return strings.Join(lines[start:end], " | ")
			}
		}
	}
	return "(no nearby context found)"
}

func patchCandidateContexts(text string, oldLines []string, limit int) []map[string]any {
	if limit <= 0 {
		limit = 5
	}
	needles := usablePatchNeedles(oldLines)
	if len(needles) == 0 {
		return nil
	}
	lines := strings.Split(text, "\n")
	type scored struct {
		start int
		end   int
		score int
	}
	seen := map[int]bool{}
	var rows []scored
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		score := 0
		for _, needle := range needles {
			if strings.Contains(trimmed, needle) || strings.Contains(needle, trimmed) {
				score++
			}
		}
		if score == 0 {
			continue
		}
		start := i - 2
		if start < 0 {
			start = 0
		}
		end := i + len(oldLines) + 2
		if end > len(lines) {
			end = len(lines)
		}
		if seen[start] {
			continue
		}
		seen[start] = true
		rows = append(rows, scored{start: start, end: end, score: score})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].score == rows[j].score {
			return rows[i].start < rows[j].start
		}
		return rows[i].score > rows[j].score
	})
	if len(rows) > limit {
		rows = rows[:limit]
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		out = append(out, map[string]any{
			"line_start": row.start + 1,
			"line_end":   row.end,
			"score":      row.score,
			"text":       strings.Join(lines[row.start:row.end], "\n"),
		})
	}
	return out
}

func firstPatchCandidateText(text string, oldLines []string) string {
	candidates := patchCandidateContexts(text, oldLines, 1)
	if len(candidates) == 0 {
		return ""
	}
	if s, ok := candidates[0]["text"].(string); ok {
		return s
	}
	return ""
}

func bestPatchOldWindow(text string, oldLines []string) map[string]any {
	lines := strings.Split(text, "\n")
	if len(oldLines) == 0 || len(oldLines) > len(lines) {
		return nil
	}
	bestStart := -1
	bestScore := -1
	for i := 0; i <= len(lines)-len(oldLines); i++ {
		score := 0
		for j, oldLine := range oldLines {
			score += patchLineScore(lines[i+j], oldLine)
		}
		if score > bestScore {
			bestScore = score
			bestStart = i
		}
	}
	if bestStart < 0 || bestScore <= 0 {
		return nil
	}
	end := bestStart + len(oldLines)
	return map[string]any{
		"line_start": bestStart + 1,
		"line_end":   end,
		"score":      bestScore,
		"text":       strings.Join(lines[bestStart:end], "\n"),
	}
}

func bestPatchOldWindowText(text string, oldLines []string) string {
	win := bestPatchOldWindow(text, oldLines)
	if win == nil {
		return ""
	}
	if s, ok := win["text"].(string); ok {
		return s
	}
	return ""
}

func suggestedPatchHunk(text string, oldLines []string, newText string) string {
	oldText := bestPatchOldWindowText(text, oldLines)
	if strings.TrimSpace(oldText) == "" {
		return ""
	}
	var out []string
	out = append(out, "@@")
	for _, line := range strings.Split(oldText, "\n") {
		out = append(out, "-"+line)
	}
	for _, line := range strings.Split(newText, "\n") {
		out = append(out, "+"+line)
	}
	return strings.Join(out, "\n")
}

func patchAnchorSuggestions(text, oldText, newText string, limit int) []map[string]any {
	if limit <= 0 {
		limit = 5
	}
	starts := exactPatchMatchStarts(text, oldText)
	if len(starts) == 0 {
		return nil
	}
	lines := strings.Split(text, "\n")
	oldLines := strings.Split(oldText, "\n")
	var out []map[string]any
	seen := map[string]bool{}
	for _, start := range starts {
		anchor, lineNo := nearestUniquePatchAnchor(lines, start, len(oldLines))
		if anchor == "" || seen[anchor] {
			continue
		}
		seen[anchor] = true
		out = append(out, map[string]any{
			"anchor":               anchor,
			"line":                 lineNo,
			"match_line_start":     start + 1,
			"match_line_end":       start + len(oldLines),
			"suggested_patch_hunk": patchHunkWithAnchor(anchor, oldText, newText),
		})
		if len(out) >= limit {
			break
		}
	}
	return out
}

func exactPatchMatchStarts(text, oldText string) []int {
	oldLines := strings.Split(oldText, "\n")
	lines := strings.Split(text, "\n")
	if len(oldLines) == 0 || len(oldLines) > len(lines) {
		return nil
	}
	var starts []int
	for i := 0; i <= len(lines)-len(oldLines); i++ {
		ok := true
		for j := range oldLines {
			if lines[i+j] != oldLines[j] {
				ok = false
				break
			}
		}
		if ok {
			starts = append(starts, i)
		}
	}
	return starts
}

func nearestUniquePatchAnchor(lines []string, start, oldLen int) (string, int) {
	for radius := 1; radius <= 8; radius++ {
		for _, idx := range []int{start - radius, start + oldLen + radius - 1} {
			if idx < 0 || idx >= len(lines) {
				continue
			}
			anchor := strings.TrimSpace(lines[idx])
			if len(anchor) < 4 {
				continue
			}
			if patchAnchorMatches(strings.Join(lines, "\n"), anchor) == 1 {
				return anchor, idx + 1
			}
		}
	}
	return "", 0
}

func patchHunkWithAnchor(anchor, oldText, newText string) string {
	var out []string
	out = append(out, "@@ "+strings.TrimSpace(anchor))
	for _, line := range strings.Split(oldText, "\n") {
		out = append(out, "-"+line)
	}
	for _, line := range strings.Split(newText, "\n") {
		out = append(out, "+"+line)
	}
	return strings.Join(out, "\n")
}

func patchLineScore(actual, expected string) int {
	a := strings.TrimSpace(actual)
	e := strings.TrimSpace(expected)
	switch {
	case a == "" && e == "":
		return 1
	case a == e:
		return 5
	case strings.EqualFold(a, e):
		return 4
	case normalizePatchSpace(a) == normalizePatchSpace(e):
		return 3
	case e != "" && a != "" && (strings.Contains(a, e) || strings.Contains(e, a)):
		return 2
	case sharedPatchTokenScore(a, e) > 0:
		return sharedPatchTokenScore(a, e)
	default:
		return 0
	}
}

func sharedPatchTokenScore(a, e string) int {
	aTokens := patchTokens(a)
	eTokens := patchTokens(e)
	if len(aTokens) == 0 || len(eTokens) == 0 {
		return 0
	}
	seen := map[string]bool{}
	for _, token := range aTokens {
		seen[token] = true
	}
	score := 0
	for _, token := range eTokens {
		if seen[token] {
			score++
		}
	}
	if score > 2 {
		return 2
	}
	return score
}

func patchTokens(s string) []string {
	fields := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && !(r >= 'A' && r <= 'Z') && r != '_'
	})
	var out []string
	for _, f := range fields {
		if len(f) >= 3 {
			out = append(out, f)
		}
	}
	return out
}

func normalizePatchSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func usablePatchNeedles(oldLines []string) []string {
	var needles []string
	for _, line := range oldLines {
		line = strings.TrimSpace(line)
		if len(line) >= 6 {
			needles = append(needles, line)
		}
	}
	return needles
}
