package server

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"unicode/utf8"

	"lansu/db"
	actool "xbai/tool"
)

const jsBundleLimit = 16384

// One small source can be delivered together with its manifest and AST in one
// bounded response. Larger/multiple sources retain the existing paged readers.
func (s *Server) jsMaterialBundle(ctx context.Context, job *db.AgentDelegation, manifest *jsAnalysisManifest, root *os.Root) (actool.Result, error) {
	fallback := func() (actool.Result, error) {
		return jsonResult(map[string]any{"part": "bundle", "bundle_available": false, "complete": false, "next": "材料超出单来源小包预算；改用part=manifest，再按source_id读取inventory/source并沿next_offset续读；本次未记录原文阅读。"})
	}
	if len(manifest.Sources) != 1 {
		return fallback()
	}
	source := manifest.Sources[0]
	if source.Bytes > 8192 {
		return fallback()
	}
	file, err := root.Open(source.Inventory)
	if err != nil {
		return actool.Errorf("JS索引不可用"), nil
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		file.Close()
		return actool.Errorf("JS索引不是普通文件"), nil
	}
	if info.Size() > 8192 {
		file.Close()
		return fallback()
	}
	inventory, err := io.ReadAll(io.LimitReader(file, 8193))
	file.Close()
	if err != nil || len(inventory) > 8192 || jsHash(inventory) != source.InventorySHA256 || !json.Valid(inventory) {
		return actool.Errorf("JS索引大小或哈希不一致"), nil
	}
	body, err := readJSSourceRange(root, source, 0, source.Bytes)
	if err != nil || jsHash(body) != source.SHA256 {
		return actool.Errorf("JS原文大小或哈希不一致"), nil
	}
	if !utf8.Valid(body) {
		return fallback()
	}
	// Compute the exact response size before acknowledging any delivered bytes.
	progress := db.JSMaterialRead{SourceID: source.ID, SHA256: source.SHA256, Total: source.Bytes, Ranges: [][2]int{{0, source.Bytes}}, ReadBytes: source.Bytes, NextOffset: source.Bytes, Complete: true}
	value := map[string]any{"part": "bundle", "bundle_available": true, "complete": true, "manifest": manifest, "source_id": source.ID, "inventory": json.RawMessage(inventory), "content": string(body), "snapshot_sha256": source.SHA256, "source_read_progress": progress, "next": "已返回本次完整原文、AST和清单，无需重复读取相同manifest/inventory/source。按实际材料分析后publish_material_analysis保存工作包；解析/采集限制仍按manifest披露。"}
	encoded, err := json.Marshal(value)
	if err != nil || len(encoded) > jsBundleLimit {
		return fallback()
	}
	progress, err = s.m.pg.RecordJSMaterialRead(ctx, job.ID, source.ID, source.SHA256, 0, source.Bytes, source.Bytes)
	if err != nil {
		return actool.Errorf("保存JS阅读进度失败，未确认交付"), nil
	}
	value["source_read_progress"] = progress
	return jsonResult(value)
}
