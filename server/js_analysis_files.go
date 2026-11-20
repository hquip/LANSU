package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	actool "xbai/tool"
	"xbai/transcript"
)

// Standalone chats and ordinary file delegations can use the same frontend.
// Formal task handoffs use the immutable task material inspector instead.
func (s *Server) analyzeJSFilesTool() actool.Tool {
	return wrTool("analyze_js_files", "对当前JS会话工作区中的真实JS/TS/JSX/Source Map文件做离线AST索引。最多16个文件，每个16 MiB、批次36 MiB；不执行脚本、不加载依赖或联网。生成分片、模块关系、映射内嵌源码索引和manifest文件。按返回路径用Read读取；正式材料委派优先使用inspect_js_material。", objSchema(map[string]any{"paths": map[string]any{"type": "array", "minItems": 1, "maxItems": 16, "items": map[string]any{"type": "string"}}}, "paths"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var args struct {
			Paths []string `json:"paths"`
		}
		if json.Unmarshal(raw, &args) != nil || len(args.Paths) == 0 || len(args.Paths) > 16 {
			return actool.Errorf("需提供1至16个真实相对文件路径"), nil
		}
		frame, _ := ctx.Value(delegationContextKey{}).(*delegationContext)
		if frame == nil {
			return actool.Errorf("需要JS聊天会话"), nil
		}
		conversation, e := s.m.pg.GetConversation(frame.ConversationID)
		if e != nil || conversation == nil || conversation.AgentKey != "js_analyst" {
			return actool.Errorf("仅JS分析会话可使用"), nil
		}
		workspace := filepath.Join(s.m.dir, "sessions", s.convBusyKey(conversation.ID))
		root, e := os.OpenRoot(workspace)
		if e != nil {
			return actool.Errorf("工作区不可用"), nil
		}
		defer root.Close()
		files := []jsFileMaterial{}
		seen := map[string]bool{}
		total := 0
		for _, path := range args.Paths {
			local, e := delegationLocalPath(workspace, path)
			if e != nil {
				return actool.Errorf(e.Error()), nil
			}
			if seen[local] {
				continue
			}
			seen[local] = true
			if !contains([]string{".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".map"}, filepath.Ext(local)) {
				return actool.Errorf("仅支持JS/TS/JSX/Source Map文件"), nil
			}
			file, e := root.Open(local)
			if e != nil {
				return actool.Errorf("输入文件不可用"), nil
			}
			info, e := file.Stat()
			if e != nil || !info.Mode().IsRegular() || info.Size() > 16<<20 {
				file.Close()
				return actool.Errorf("输入需为16 MiB以内普通文件"), nil
			}
			body, e := io.ReadAll(io.LimitReader(file, (16<<20)+1))
			file.Close()
			total += len(body)
			if e != nil || len(body) > 16<<20 || total > 32<<20 {
				return actool.Errorf("文件批次超出读取限制"), nil
			}
			resource := (&url.URL{Scheme: "workspace", Host: "local", Path: "/" + filepath.ToSlash(local)}).String()
			files = append(files, jsFileMaterial{ID: fmt.Sprintf("file:%d", len(files)+1), Name: filepath.Base(local), Resource: resource, Body: body})
		}
		relative := filepath.Join(".js-analysis", transcript.NewID())
		manifest, _, e := s.prepareJSMaterials(ctx, 0, workspace, relative, nil, nil, files...)
		if e != nil {
			return actool.Errorf(e.Error()), nil
		}
		manifest.Scope = "workspace_files"
		manifest.Delivery = "独立文件会话用Read按manifest内路径读取索引和分片；inspect_js_material仅用于正式材料委派。按来源、事实、推断、未知及验证工作包交付；无法证明原文已逐字阅读。"
		encoded, e := json.MarshalIndent(manifest, "", "  ")
		if e != nil {
			return actool.Errorf("清单编码失败"), nil
		}
		path := filepath.Join(relative, "manifest.json")
		if e = root.WriteFile(path, encoded, 0600); e != nil {
			return actool.Errorf("清单保存失败"), nil
		}
		return jsonResult(map[string]any{"manifest_path": filepath.ToSlash(path), "source_count": len(manifest.Sources), "relation_count": len(manifest.Relations), "network_requests": false, "scripts_executed": false, "next": "用Read读取manifest及其中真实索引和分片路径。保留解析、阅读和缺失材料的区别；来源不足时说明partial。"})
	})
}
