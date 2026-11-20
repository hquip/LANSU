package agentcore

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"xbai/audit"
	"xbai/llm"
	"xbai/permission"
	"xbai/review"
	"xbai/scope"
)

type SecurityScanTool struct{ workspaceTool }

func (t *SecurityScanTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_security_scan", Description: "Statically trace potential Go/Python/JS request-input flows to SQL, shell, path and URL sinks, or import a local SARIF 2.1.0 report. Never runs repository code. Findings are suspected and require review.", Parameters: map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{"path": map[string]any{"type": "string"}, "sarif_path": map[string]any{"type": "string"}}}}
}
func (t *SecurityScanTool) Active() bool { return false }
func (t *SecurityScanTool) Effects() permission.Effects {
	return permission.Effects{permission.EffectRead}
}
func (t *SecurityScanTool) IsConcurrencySafe(string) bool { return true }
func (t *SecurityScanTool) Call(ctx context.Context, args string, sc scope.Scope) (string, error) {
	if e := ctx.Err(); e != nil {
		return "", e
	}
	var a struct {
		Path      string `json:"path"`
		SARIFPath string `json:"sarif_path"`
	}
	if e := json.Unmarshal([]byte(args), &a); e != nil {
		return "", e
	}
	if a.Path == "" {
		a.Path = "."
	}
	if review.IsReviewExcludedPath(a.Path) || review.IsReviewExcludedPath(a.SARIFPath) {
		return "", fmt.Errorf("protected review path")
	}
	root, e := t.resolve(a.Path)
	if e != nil {
		return "", e
	}
	var report audit.Report
	if a.SARIFPath != "" {
		path, err := t.resolve(a.SARIFPath)
		if err != nil {
			return "", err
		}
		st, err := os.Stat(path)
		if err != nil {
			return "", err
		}
		if !st.Mode().IsRegular() || st.Size() > 8<<20 {
			return "", fmt.Errorf("invalid SARIF file")
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		report, e = audit.ImportSARIF(root, b)
	} else {
		report, e = audit.ScanWithOptions(ctx, root, audit.ScanOptions{Exclude: review.IsReviewExcludedPath})
	}
	if e != nil {
		return "", e
	}
	b, e := json.Marshal(report)
	return permission.RedactText(string(b)), e
}
