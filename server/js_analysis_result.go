package server

import (
	"context"
	"encoding/json"
	"io"
	"lansu/db"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
	actool "xbai/tool"
)

// Auto reads the validated structured work package through its owned result
// tool; it does not need filesystem access or another reader delegation.
func (s *Server) jsAnalysisResultPage(ctx context.Context, job *db.AgentDelegation, offset, length int, snapshot string) (actool.Result, error) {
	if length == 0 {
		length = 8192
	}
	var receipts []struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	}
	if json.Unmarshal(job.Artifacts, &receipts) != nil {
		return actool.Errorf("JS交付回执无效"), nil
	}
	var path, expected string
	for _, receipt := range receipts {
		if filepath.Base(filepath.FromSlash(receipt.Path)) == "js-analysis.json" {
			path, expected = receipt.Path, receipt.SHA256
			break
		}
	}
	if path == "" || expected == "" {
		return actool.Errorf("缺少JS结构化交付及原始哈希"), nil
	}
	root, e := os.OpenRoot(filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ParentConversationID)))
	if e != nil {
		return actool.Errorf("JS交付目录不可用"), nil
	}
	defer root.Close()
	f, e := root.Open(path)
	if e != nil {
		return actool.Errorf("JS交付文件缺失"), nil
	}
	body, e := io.ReadAll(io.LimitReader(f, (2<<20)+1))
	f.Close()
	if e != nil || len(body) > 2<<20 || !utf8.Valid(body) || !strings.EqualFold(jsHash(body), expected) {
		return actool.Errorf("JS交付大小或哈希不一致"), nil
	}
	reads, e := s.m.pg.JSMaterialReads(ctx, job.ID)
	if e != nil {
		return actool.Errorf("JS交付阅读进度不可用"), nil
	}
	stored := reads["__delivery_js__"]
	if stored.SHA256 != "" && (stored.SHA256 != expected || stored.Total != len(body)) {
		return actool.Errorf("JS交付快照已变化，未确认收取"), nil
	}
	nextUnread := stored.NextOffset
	requestedOffset := offset
	if offset < 0 {
		offset = nextUnread
		if stored.Complete {
			offset = 0
		}
	}
	corrected := false
	if offset > len(body) || offset < len(body) && !utf8.RuneStart(body[offset]) || !stored.Complete && offset != nextUnread {
		offset = nextUnread
		if stored.Complete {
			offset = 0
		}
		corrected = true
	}
	response := func(page map[string]any) (actool.Result, error) {
		value, e := s.delegationResult(ctx, job)
		if e != nil || value.IsError {
			return value, e
		}
		var result map[string]any
		if json.Unmarshal([]byte(value.Output), &result) != nil {
			return actool.Errorf("JS结果编码失败"), nil
		}
		result["analysis_page"] = page
		delete(result, "instruction")
		delete(result, "input_files")
		if summary, ok := result["result"].(string); ok && len([]rune(summary)) > 2000 {
			result["result"] = string([]rune(summary)[:2000])
			result["result_preview_truncated"] = true
		}
		result["next"] = "同一delegation_id继续get_agent_result，省略analysis_offset即可自动续读；complete=true才算读全。不要混用不同委派的偏移。再据validation_tasks/material_requests安排后续。"
		return jsonResult(result)
	}
	if snapshot != "" && snapshot != expected {
		return response(map[string]any{"changed": true, "complete": false, "next_offset": 0, "snapshot_sha256": expected})
	}
	end := min(len(body), offset+length)
	for end < len(body) && end > offset && !utf8.RuneStart(body[end]) {
		end--
	}
	progress, e := s.m.pg.RecordJSMaterialRead(ctx, job.ID, "__delivery_js__", expected, offset, end, len(body))
	if e != nil {
		return actool.Errorf("保存JS交付阅读进度失败"), nil
	}
	if progress.Complete {
		if e = s.m.pg.DeliverAgentDelegation(job.ID); e != nil {
			return actool.Errorf("保存总控回执失败"), nil
		}
		job.Delivered = true
	}
	return response(map[string]any{"content": string(body[offset:end]), "offset": offset, "requested_offset": requestedOffset, "offset_corrected": corrected, "page_end": end, "next_offset": progress.NextOffset, "total_bytes": len(body), "complete": progress.Complete, "snapshot_sha256": expected})
}
