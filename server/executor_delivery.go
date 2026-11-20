package server

import (
	"context"
	"encoding/json"
	"fmt"
	"image"
	_ "image/jpeg"
	_ "image/png"
	"os"
	"path/filepath"

	actool "xbai/tool"
)

// The task's shared delivery root is outside each intent's file sandbox. Pass
// only declared artifacts through this scoped handoff, preserving that sandbox.
func (s *Server) executorDeliveryTool() actool.Tool {
	return wrTool("get_task_delivery", "执行者读取自己任务已声明产物的清单，或将指定产物复制到当前意图目录。先action=list取得index/snapshot_sha256，再action=collect收取真实文件；不读取任意路径，不发网络请求。截图返回实际格式/尺寸与哈希，文件元信息不表示已经理解图片内容。", objSchema(map[string]any{"action": map[string]any{"type": "string", "enum": []string{"list", "collect"}, "default": "list"}, "index": map[string]any{"type": "integer", "minimum": 0}, "snapshot_sha256": strParam("collect沿用清单快照")}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var args struct {
			Action   string `json:"action"`
			Index    *int   `json:"index"`
			Snapshot string `json:"snapshot_sha256"`
		}
		if json.Unmarshal(raw, &args) != nil {
			return actool.Errorf("产物读取参数无效"), nil
		}
		if args.Action == "" {
			args.Action = "list"
		}
		row, task, info, err := s.executorAnalysisCaller(ctx)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		_, artifacts, err := s.taskReviewManifest(ctx, row, task)
		if err != nil {
			return actool.Errorf("当前任务交付清单不可用"), nil
		}
		encoded, _ := json.Marshal(artifacts)
		snapshot := jsHash(encoded)
		if args.Action == "list" {
			return jsonResult(map[string]any{"artifacts": artifacts, "snapshot_sha256": snapshot, "next": "仅收取本意图实际需要的产物；collect传index和snapshot_sha256，后续Read使用返回path。不用Shell查找父目录。"})
		}
		if args.Action != "collect" || args.Index == nil || *args.Index < 0 || *args.Index >= len(artifacts) || args.Snapshot == "" {
			return actool.Errorf("collect需要清单中的index与snapshot_sha256"), nil
		}
		if args.Snapshot != snapshot {
			return jsonResult(map[string]any{"changed": true, "collected": false, "snapshot_sha256": snapshot, "next": "清单有变化，重新list后核对实际产物"})
		}
		artifact := artifacts[*args.Index]
		if !artifact.Exists || artifact.SHA256 == "" || artifact.IntegrityStatus == "mismatch" || artifact.DOCXValid != nil && !*artifact.DOCXValid {
			return actool.Errorf("产物缺失、格式或哈希不一致，未确认收取"), nil
		}
		destination := filepath.Join(s.m.dir, "tasks", task.ID, fmt.Sprintf("i%d", info.IntentID))
		if err = os.MkdirAll(destination, 0700); err != nil {
			return actool.Errorf("当前意图目录不可用"), nil
		}
		target := filepath.Join("deliveries", jsHash([]byte(artifact.Scope + ":" + artifact.Path))[:16], filepath.Base(filepath.FromSlash(artifact.Path)))
		size, digest, err := copyDelegationArtifact(s.reviewArtifactRoot(row, artifact.Scope), artifact.Path, destination, target, artifact.SHA256)
		if err != nil {
			return actool.Errorf("产物复制或哈希核对失败；未确认收取"), nil
		}
		result := map[string]any{"collected": true, "path": filepath.ToSlash(target), "path_base": "current_intent_working_directory", "size": size, "sha256": digest, "source": artifact, "next": "已取得真实文件。需要正文或查看图片时Read原样使用path；元信息和哈希仅证明文件交接，不能代替内容核验。继续原意图，不能把交付回执当漏洞证据。"}
		root, e := os.OpenRoot(destination)
		if e == nil {
			defer root.Close()
			file, e := root.Open(target)
			if e == nil {
				defer file.Close()
				if cfg, format, e := image.DecodeConfig(file); e == nil {
					result["image_metadata"] = map[string]any{"format": format, "width": cfg.Width, "height": cfg.Height, "visual_content_verified": false}
				}
			}
		}
		return jsonResult(result)
	})
}
