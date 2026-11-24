package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"lansu/db"
	"lansu/recon/sourceleak"
	actool "xbai/tool"
)

func (t *ToolSet) auditSourceLeak() actool.Tool {
	var writeback sync.Mutex
	return readTool("audit_source_leak", "离线审查已取得的 Git、SourceMap 或 wxapkg 材料，不发送请求、不写出源码。", obj(map[string]any{
		"kind":               str("git | sourcemap | wxapkg"),
		"path":               str("当前运行目录或任务 uploads 内的路径"),
		"content":            str("已取得的 Git 工件 JSON 清单或 SourceMap JSON；wxapkg 使用 path"),
		"exposure_confirmed": map[string]any{"type": "boolean", "description": "仅在现有证据已证明目标泄漏该材料时为 true；本地上传本身不证明泄漏"},
	}, "kind"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var input struct {
			Kind, Path, Content string
			ExposureConfirmed   bool `json:"exposure_confirmed"`
		}
		if json.Unmarshal(in, &input) != nil || (input.Path == "") == (input.Content == "") || input.Kind == "wxapkg" && input.Path == "" {
			return actool.Errorf("请提供 kind 与 path 或 content（二选一）；wxapkg 仅支持 path"), nil
		}
		body, provenance := []byte(input.Content), "inline"
		if input.Path != "" {
			var err error
			body, provenance, err = t.sourceArtifact(actool.ExecutionFromContext(ctx).WorkingDir, input.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		report, err := sourceleak.Audit(input.Kind, body)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		result := struct {
			sourceleak.Report
			Source          string `json:"source"`
			FactID          int64  `json:"fact_id,omitempty"`
			FindingRecorded bool   `json:"finding_recorded"`
			FindingID       int64  `json:"finding_id,string,omitempty"`
		}{Report: report, Source: provenance}
		if t.ts == nil {
			return jsonResult(result)
		}
		writeback.Lock()
		defer writeback.Unlock()
		observation, _ := json.Marshal(result)
		result.FactID, err = t.recordOneFact(factItem{
			Summary: "源码材料观察: " + input.Kind, Evidence: string(observation), Confidence: "observed",
		}, t.ownerNode)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if input.ExposureConfirmed && report.SensitiveContent() {
			var evidence []sourceleak.File
			for _, f := range report.Files {
				if f.Recovered && (f.Sensitive || len(f.Secrets) > 0) {
					evidence = append(evidence, f)
				}
			}
			proof, _ := json.Marshal(map[string]any{"source": provenance, "sha256": report.SHA256, "files": evidence})
			payload, _ := json.Marshal(map[string]any{
				"vulnclass": "源码材料泄漏", "severity": "medium", "summary": "已确认泄漏的材料中含有敏感文件或凭据特征",
				"evidence": string(proof), "intent_id": t.ownerNode,
			})
			finding, err := actool.CallResult(ctx, t.addFinding(), payload, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if finding.IsError {
				return finding, nil
			}
			var recorded db.RecordedFinding
			_, detail, _ := strings.Cut(finding.Flatten(), "\n")
			if err := json.Unmarshal([]byte(detail), &recorded); err != nil || recorded.FindingID <= 0 {
				return actool.Errorf("finding 已登记，但无法读取返回的编号；请用 list_findings 核对"), nil
			}
			result.FindingRecorded = true
			result.FindingID = recorded.FindingID
		}
		return jsonResult(result)
	})
}

func (t *ToolSet) sourceArtifact(dir, name string) ([]byte, string, error) {
	for _, part := range strings.Split(strings.ReplaceAll(name, "\\", "/"), "/") {
		if part == ".." {
			return nil, "", errors.New("材料路径不得包含 ..")
		}
	}
	if !filepath.IsAbs(dir) {
		return nil, "", errors.New("未提供运行目录")
	}
	dir = filepath.Clean(dir)
	type location struct{ root, label string }
	locations := []location{{dir, ""}}
	taskDir := filepath.Dir(dir)
	if t.taskID > 0 && filepath.Base(taskDir) == strconv.FormatInt(t.taskID, 10) &&
		filepath.Base(filepath.Dir(taskDir)) == "tasks" && filepath.Base(dir) == "i"+strconv.FormatInt(t.ownerNode, 10) {
		locations = append(locations, location{filepath.Join(taskDir, "uploads"), "uploads/"})
	}
	for _, loc := range locations {
		rel := name
		if filepath.IsAbs(name) {
			rel, _ = filepath.Rel(loc.root, name)
		} else if loc.label != "" {
			var ok bool
			rel, ok = strings.CutPrefix(filepath.ToSlash(name), loc.label)
			if !ok {
				continue
			}
		}
		if !filepath.IsLocal(rel) {
			continue
		}
		body, err := readSourceFile(loc.root, rel)
		if err == nil {
			return body, sourceleak.SafeLabel(loc.label + filepath.ToSlash(filepath.Clean(rel))), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, "", errors.New("材料不是运行目录或任务 uploads 中可读取的常规文件，或已超出大小限制")
		}
	}
	return nil, "", errors.New("材料不在运行目录或任务 uploads 中")
}

func readSourceFile(dir, rel string) ([]byte, error) {
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, os.ErrPermission
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		return nil, os.ErrPermission
	}
	info, err = root.Stat(rel)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > sourceleak.MaxInputBytes {
		return nil, os.ErrPermission
	}
	file, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > sourceleak.MaxInputBytes {
		return nil, os.ErrPermission
	}
	body, err := io.ReadAll(io.LimitReader(file, sourceleak.MaxInputBytes+1))
	if len(body) > sourceleak.MaxInputBytes {
		return nil, os.ErrPermission
	}
	return body, err
}
