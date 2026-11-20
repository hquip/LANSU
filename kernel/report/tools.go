package report

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	agentloop "xbai/harness"
	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

const (
	maxDraftBytes   = 32 << 20
	maxDraftRecords = 5000
	maxToolOutput   = 2 << 20
)

var draftMu sync.Mutex

type toolBase struct {
	Root               string
	CurrentThreadID    string
	RequiredAssessment AssessmentType
}

type findingAddTool struct{ toolBase }
type reportReadTool struct{ toolBase }
type reportFinalizeTool struct{ toolBase }

// RegisterTools exposes local finding/report persistence to a pentest task.
func RegisterTools(reg *agentloop.Registry, root, currentThreadID string, requiredAssessment AssessmentType, allowFinalize bool) {
	if reg == nil || strings.TrimSpace(root) == "" {
		return
	}
	base := toolBase{Root: filepath.Clean(root), CurrentThreadID: safeThreadID(currentThreadID), RequiredAssessment: requiredAssessment}
	reg.Register(&findingAddTool{base})
	reg.Register(&reportReadTool{base})
	if allowFinalize {
		reg.Register(&reportFinalizeTool{base})
	}
}

func (t *findingAddTool) Active() bool     { return false }
func (t *reportReadTool) Active() bool     { return false }
func (t *reportFinalizeTool) Active() bool { return false }

func (t *findingAddTool) Effects() policy.Effects     { return policy.Effects{policy.EffectWrite} }
func (t *reportReadTool) Effects() policy.Effects     { return policy.Effects{policy.EffectRead} }
func (t *reportFinalizeTool) Effects() policy.Effects { return policy.Effects{policy.EffectWrite} }

func (t *findingAddTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "security_finding_add",
		Description: "Validate and append one evidence-backed penetration-test or code-audit finding to the current task draft. confirmed findings require concrete evidence; white-box confirmed findings require source/trace/sink file lines.",
		Parameters: map[string]any{
			"type": "object", "additionalProperties": false,
			"properties": map[string]any{
				"thread_id": map[string]any{"type": "string"},
				"finding":   findingSchema(),
			},
			"required": []string{"finding"},
		},
	}
}

func (t *reportReadTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "security_report_read",
		Description: "Read and deterministically deduplicate the current task's local security findings.",
		Parameters: map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{
			"thread_id": map[string]any{"type": "string"},
		}},
	}
}

func (t *reportFinalizeTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "security_report_finalize",
		Description: "Build private JSON and Markdown security reports from the current task's validated finding draft. Finalize only after coverage and retest gates pass or remaining gaps are explicitly reported.",
		Parameters: map[string]any{
			"type": "object", "additionalProperties": false,
			"properties": map[string]any{
				"thread_id": map[string]any{"type": "string"},
				"report_id": map[string]any{"type": "string"},
				"title":     map[string]any{"type": "string"},
				"target":    map[string]any{"type": "string"},
				"summary":   map[string]any{"type": "string"},
			},
			"required": []string{"title"},
		},
	}
}

func findingSchema() map[string]any {
	location := map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{
		"file": map[string]any{"type": "string"}, "line": map[string]any{"type": "integer"},
		"end_line": map[string]any{"type": "integer"}, "column": map[string]any{"type": "integer"},
		"function": map[string]any{"type": "string"}, "url": map[string]any{"type": "string"},
		"method": map[string]any{"type": "string"}, "parameter": map[string]any{"type": "string"},
	}}
	return map[string]any{
		"type":        "object",
		"description": "Security Finding fields: title, category, cwe, severity, confidence, status, target, location, source, trace, sink, preconditions, impact, evidence, remediation, verification.",
		"properties": map[string]any{
			"id": map[string]any{"type": "string"}, "title": map[string]any{"type": "string"},
			"assessment_type": map[string]any{"type": "string", "enum": []string{"black_box", "white_box"}},
			"category":        map[string]any{"type": "string"}, "cwe": map[string]any{"type": "string"},
			"severity":   map[string]any{"type": "string", "enum": []string{"info", "low", "medium", "high", "critical"}},
			"confidence": map[string]any{"type": "number", "minimum": 0, "maximum": 1},
			"status":     map[string]any{"type": "string", "enum": []string{"confirmed", "suspected", "manual_review", "false_positive"}},
			"target":     map[string]any{"type": "string"}, "location": location,
			"source": location, "trace": map[string]any{"type": "array", "items": map[string]any{
				"type": "object", "additionalProperties": false, "properties": map[string]any{
					"location": location, "value": map[string]any{"type": "string"}, "note": map[string]any{"type": "string"},
				}, "required": []string{"location"},
			}},
			"sink": location, "preconditions": map[string]any{"type": "string"},
			"impact": map[string]any{"type": "string"}, "evidence": map[string]any{
				"type": "object", "additionalProperties": false, "properties": map[string]any{
					"request": map[string]any{"type": "string"}, "response": map[string]any{"type": "string"},
					"reproduction": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"ids":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
			"remediation": map[string]any{"type": "string"}, "verification": map[string]any{"type": "string"},
		},
		"required": []string{"assessment_type", "title", "category", "severity", "confidence", "status", "target", "impact", "evidence", "remediation", "verification"},
	}
}

func (t *findingAddTool) Call(ctx context.Context, args string, _ models.Scope) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var input struct {
		ThreadID string  `json:"thread_id"`
		Finding  Finding `json:"finding"`
	}
	if err := decodeToolArgs(args, &input); err != nil {
		return "", err
	}
	threadID, err := t.resolveThread(input.ThreadID)
	if err != nil {
		return "", err
	}
	if t.RequiredAssessment != "" {
		if input.Finding.AssessmentType == "" {
			input.Finding.AssessmentType = t.RequiredAssessment
		} else if input.Finding.AssessmentType != t.RequiredAssessment {
			return "", fmt.Errorf("assessment_type must be %s for this task", t.RequiredAssessment)
		}
	}
	if err := input.Finding.Normalize(); err != nil {
		return "", err
	}
	if err := appendDraft(t.Root, threadID, input.Finding); err != nil {
		return "", err
	}
	return encodeBounded(map[string]any{
		"saved": true, "thread_id": threadID, "id": input.Finding.ID,
		"fingerprint": input.Finding.Fingerprint, "status": input.Finding.Status,
	})
}

func (t *reportReadTool) Call(ctx context.Context, args string, _ models.Scope) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var input struct {
		ThreadID string `json:"thread_id"`
	}
	if err := decodeToolArgs(args, &input); err != nil {
		return "", err
	}
	threadID, err := t.resolveThread(input.ThreadID)
	if err != nil {
		return "", err
	}
	findings, err := readDraft(t.Root, threadID)
	if err != nil {
		return "", err
	}
	return encodeBounded(map[string]any{"thread_id": threadID, "findings": findings, "count": len(findings)})
}

func (t *reportFinalizeTool) Call(ctx context.Context, args string, _ models.Scope) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var input struct {
		ThreadID string `json:"thread_id"`
		ReportID string `json:"report_id"`
		Title    string `json:"title"`
		Target   string `json:"target"`
		Summary  string `json:"summary"`
	}
	if err := decodeToolArgs(args, &input); err != nil {
		return "", err
	}
	threadID, err := t.resolveThread(input.ThreadID)
	if err != nil {
		return "", err
	}
	findings, err := readDraft(t.Root, threadID)
	if err != nil {
		return "", err
	}
	reportID := strings.TrimSpace(input.ReportID)
	if reportID == "" {
		reportID = "pentest-" + threadID + "-" + time.Now().UTC().Format("20060102T150405.000000000Z")
	}
	report := Report{ID: reportID, Title: input.Title, Target: input.Target, Summary: input.Summary, Findings: findings}
	paths, err := Save(filepath.Join(t.Root, "reports"), report)
	if err != nil {
		return "", err
	}
	return encodeBounded(map[string]any{
		"thread_id": threadID, "findings": len(findings),
		"json_path": filepath.ToSlash(paths.JSON), "markdown_path": filepath.ToSlash(paths.Markdown),
	})
}

func (t toolBase) resolveThread(raw string) (string, error) {
	threadID := safeThreadID(raw)
	current := safeThreadID(t.CurrentThreadID)
	if current != "" && strings.TrimSpace(raw) != "" && threadID != current {
		return "", errors.New("thread_id must match the current task")
	}
	if threadID == "" {
		threadID = current
	}
	if threadID == "" {
		return "", errors.New("thread_id is required")
	}
	return threadID, nil
}

func appendDraft(root, threadID string, finding Finding) error {
	body, err := json.Marshal(finding)
	if err != nil {
		return err
	}
	if len(body) > MaxReportBytes {
		return fmt.Errorf("finding exceeds %d bytes", MaxReportBytes)
	}
	draftMu.Lock()
	defer draftMu.Unlock()
	dir := filepath.Join(root, "drafts")
	if err := ensurePrivateDir(dir); err != nil {
		return err
	}
	path := filepath.Join(dir, threadID+".jsonl")
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return errors.New("security finding draft must be a regular file")
		}
		if info.Size()+int64(len(body)+1) > maxDraftBytes {
			return fmt.Errorf("security finding draft exceeds %d bytes", maxDraftBytes)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	if err := file.Chmod(0o600); err != nil {
		return err
	}
	if _, err := file.Write(append(body, '\n')); err != nil {
		return err
	}
	return file.Sync()
}

func readDraft(root, threadID string) ([]Finding, error) {
	draftMu.Lock()
	defer draftMu.Unlock()
	path := filepath.Join(root, "drafts", threadID+".jsonl")
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return []Finding{}, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() || info.Size() > maxDraftBytes {
		return nil, errors.New("security finding draft is unsafe or exceeds the size limit")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), MaxReportBytes+1)
	findings := make([]Finding, 0)
	for scanner.Scan() {
		if len(findings) >= maxDraftRecords {
			return nil, fmt.Errorf("security finding draft exceeds %d records", maxDraftRecords)
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var finding Finding
		if err := json.Unmarshal([]byte(line), &finding); err != nil {
			return nil, fmt.Errorf("decode security finding draft: %w", err)
		}
		if err := finding.Normalize(); err != nil {
			return nil, fmt.Errorf("validate security finding draft: %w", err)
		}
		findings = append(findings, finding)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return MergeFindings(findings)
}

// LoadDraft returns the validated, deduplicated findings for one task.
func LoadDraft(root, threadID string) ([]Finding, error) {
	threadID = safeThreadID(threadID)
	if threadID == "" {
		return nil, errors.New("thread_id is required")
	}
	return readDraft(filepath.Clean(root), threadID)
}

// SaveDraftReport attaches one task's draft findings and writes final reports.
func SaveDraftReport(root, threadID string, report Report) (SavedPaths, error) {
	findings, err := LoadDraft(root, threadID)
	if err != nil {
		return SavedPaths{}, err
	}
	report.Findings = findings
	return Save(filepath.Join(filepath.Clean(root), "reports"), report)
}

func ensurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return errors.New("security report storage must be a real directory")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		info, err = os.Stat(dir)
		if err != nil || info.Mode().Perm()&0077 != 0 {
			return errors.New("security report storage permissions are not private")
		}
	}
	return nil
}

func decodeToolArgs(raw string, destination any) error {
	decoder := json.NewDecoder(strings.NewReader(strings.TrimSpace(raw)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("invalid arguments: multiple JSON values")
	}
	return nil
}

func encodeBounded(value any) (string, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	if len(body) > maxToolOutput {
		return "", fmt.Errorf("security report tool output exceeds %d bytes", maxToolOutput)
	}
	return string(body), nil
}

func safeThreadID(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > 128 {
		return ""
	}
	for _, r := range value {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.') {
			return ""
		}
	}
	return value
}
