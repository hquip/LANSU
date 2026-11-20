package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"xbai/tool"
)

const maxFindingReportBytes = 2 << 20

// A report file belongs to the current run, never the whole data directory.
// OpenRoot also confines symlink/junction resolution to that run's directory.
func findingReportText(ctx context.Context, inline *string, file string) (string, error) {
	file = strings.TrimSpace(file)
	if (inline == nil) == (file == "") {
		return "", errors.New("report 与 report_file 必须且只能提供一个；长报告先分段写入当前工作目录，再传 report_file")
	}
	var data []byte
	if inline != nil {
		data = []byte(*inline)
	} else {
		workingDir := tool.ExecutionFromContext(ctx).WorkingDir
		if workingDir == "" {
			return "", errors.New("report_file 需要当前执行工作目录")
		}
		if filepath.IsAbs(file) {
			var err error
			file, err = filepath.Rel(workingDir, file)
			if err != nil {
				return "", errors.New("report_file 必须位于当前执行工作目录内")
			}
		}
		if !filepath.IsLocal(file) {
			return "", errors.New("report_file 必须位于当前执行工作目录内")
		}
		root, err := os.OpenRoot(workingDir)
		if err != nil {
			return "", fmt.Errorf("打开报告工作目录失败: %w", err)
		}
		defer root.Close()
		reader, err := root.Open(file)
		if err != nil {
			return "", fmt.Errorf("读取 report_file 失败: %w", err)
		}
		defer reader.Close()
		info, err := reader.Stat()
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() || info.Size() > maxFindingReportBytes {
			return "", errors.New("report_file 必须是至多 2 MiB 的普通 UTF-8 文件")
		}
		data, err = io.ReadAll(io.LimitReader(reader, maxFindingReportBytes+1))
		if err != nil {
			return "", err
		}
	}
	if len(data) > maxFindingReportBytes {
		return "", errors.New("报告超过 2 MiB，未保存；请精简正文并保留原始证据引用")
	}
	if !utf8.Valid(data) {
		return "", errors.New("报告必须使用 UTF-8 编码，未保存")
	}
	report := strings.TrimPrefix(string(data), "\ufeff")
	if strings.TrimSpace(report) == "" {
		return "", errors.New("报告为空，未覆盖已有报告")
	}
	return report, nil
}

// Preserve descriptions, bindings, enablement, and custom required fields.
// Only the old default required pair needs relaxing for file-based reports.
func (s *Server) seedFindingReportFileTool() {
	row, err := s.m.pg.GetTool("update_finding_report")
	if err != nil || row == nil {
		return
	}
	var schema map[string]json.RawMessage
	var properties map[string]json.RawMessage
	if json.Unmarshal(row.Schema, &schema) != nil || json.Unmarshal(schema["properties"], &properties) != nil || properties == nil {
		return
	}
	if _, exists := properties["report_file"]; exists {
		return
	}
	properties["report_file"], _ = json.Marshal(strParam("当前执行工作目录内的 UTF-8 Markdown 文件；与 report 二选一。长报告优先分段写文件后传此相对路径"))
	schema["properties"], _ = json.Marshal(properties)
	var required []string
	if json.Unmarshal(schema["required"], &required) == nil && len(required) == 2 && contains(required, "finding_id") && contains(required, "report") {
		schema["required"], _ = json.Marshal([]string{"finding_id"})
	}
	updated, err := json.Marshal(schema)
	if err != nil {
		return
	}
	_, err = s.m.pg.Exec(`UPDATE tools SET schema=$2::jsonb,updated_at=now()
WHERE key=$1 AND system AND kind='builtin' AND schema=$3::jsonb`, row.Key, string(updated), string(row.Schema))
	if err != nil {
		log.Printf("[reporter] report_file schema migration: %v", err)
	}
}
