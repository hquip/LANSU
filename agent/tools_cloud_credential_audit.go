package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"lansu/db"
	"lansu/recon/cloudcred"
	actool "xbai/tool"
)

type cloudCredentialReport struct {
	Source      string                 `json:"source,omitempty"`
	SHA256      string                 `json:"sha256,omitempty"`
	Credentials []cloudcred.Credential `json:"credentials"`
	Policy      cloudcred.PolicyReport `json:"policy"`
	FactID      int64                  `json:"fact_id,omitempty"`
	LootIDs     []int64                `json:"loot_ids,omitempty"`
	Finding     bool                   `json:"finding_recorded"`
}

func (t *ToolSet) analyzeCloudCredentials() actool.Tool {
	var writeback sync.Mutex
	return readTool("analyze_cloud_credentials", "离线审查已有云凭据材料和导出的策略；只返回脱敏证据，永不请求云控制面，也不验证凭据。", obj(map[string]any{
		"text": str("已有文本。真实凭据优先使用受限本地 path，避免将原文放入工具调用记录。"),
		"path": str("当前运行目录或同一任务 uploads 中已有的文件"),
		"policies": map[string]any{"type": "array", "items": obj(map[string]any{
			"provider": str("aws | aliyun | tencent"), "kind": str("identity | resource | boundary | session"),
			"document": map[string]any{"type": "object", "description": "导出的单个策略 JSON 对象"},
		}, "provider", "kind", "document")},
		"checks": map[string]any{"type": "array", "items": obj(map[string]any{
			"provider": str("aws | aliyun | tencent"), "action": str("要离线判定的具体操作"), "resource": str("具体资源，或不支持资源级授权时的 *"),
		}, "provider", "action", "resource")},
		"exposure_confirmed": map[string]any{"type": "boolean", "description": "仅在已有证据证明该材料被泄漏时设置；本地文件或凭据格式本身不证明泄漏。"},
	}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var in struct {
			Text, Path        string
			Policies          []cloudcred.Policy
			Checks            []cloudcred.Check
			ExposureConfirmed bool `json:"exposure_confirmed"`
		}
		if len(raw) > 32<<20 || json.Unmarshal(raw, &in) != nil || in.Text != "" && in.Path != "" ||
			in.Text == "" && in.Path == "" && len(in.Policies) == 0 {
			return actool.Errorf("请提供已有 text 或 path（二选一），或导出的 policies"), nil
		}
		if len(in.Text) > cloudcred.MaxTextBytes {
			return actool.Errorf("凭据材料超过 4 MiB"), nil
		}
		out := cloudCredentialReport{}
		body := []byte(in.Text)
		if in.Text != "" {
			out.Source = "inline"
		}
		if in.Path != "" {
			var err error
			body, out.Source, err = t.readCloudCredentialFile(ctx, in.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
		}
		if out.Source != "" {
			sum := sha256.Sum256(body)
			out.SHA256 = hex.EncodeToString(sum[:])
		}
		var err error
		out.Credentials, err = cloudcred.Detect(body)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		out.Policy, err = cloudcred.AnalyzePolicies(in.Policies, in.Checks)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.ts == nil {
			return jsonResult(out)
		}
		writeback.Lock()
		defer writeback.Unlock()
		evidence, _ := json.Marshal(out)
		out.FactID, err = t.recordOneFact(factItem{Summary: "云凭据和导出策略观察", Evidence: string(evidence), Confidence: "observed"}, t.ownerNode)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if !in.ExposureConfirmed {
			return jsonResult(out)
		}
		var proof []cloudcred.Credential
		for _, c := range out.Credentials {
			if c.Complete && c.Paired {
				proof = append(proof, c)
			}
			if !lootEnabled() || LootRecord == nil {
				continue
			}
			for _, f := range c.Fields {
				if f.Type == "access_key_id" && !c.Paired {
					continue
				}
				detail, _ := json.Marshal(map[string]any{"source": out.Source, "sha256": out.SHA256, "provider": c.Provider, "type": c.Type, "line": f.Line, "field": f.Type})
				id, err := t.saveLoot(ctx, t.ownerNode, db.LootInput{
					LootType: "service_credential", Label: "云凭据脱敏证据 (" + c.Provider + ")",
					Secret: map[string]string{"token": f.Value}, Evidence: string(detail), Confidence: "observed", Status: "exhausted",
				})
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				out.LootIDs = append(out.LootIDs, id)
			}
		}
		if len(proof) > 0 {
			snippets, _ := json.Marshal(map[string]any{"source": out.Source, "sha256": out.SHA256, "credentials": proof})
			payload, _ := json.Marshal(map[string]any{
				"vulnclass": "云凭据泄漏", "severity": "high", "summary": "已有暴露材料包含完整的云凭据组合（未验证有效性）",
				"evidence": string(snippets), "intent_id": t.ownerNode,
			})
			finding, err := actool.CallResult(ctx, t.addFinding(), payload, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if finding.IsError {
				return finding, nil
			}
			out.Finding = true
		}
		return jsonResult(out)
	})
}

func (t *ToolSet) readCloudCredentialFile(ctx context.Context, name string) ([]byte, string, error) {
	refused := errors.New("凭据文件必须是运行目录或同任务 uploads 下的常规文件，且不超过 4 MiB")
	dir := actool.ExecutionFromContext(ctx).WorkingDir
	if !filepath.IsAbs(dir) || strings.ContainsRune(name, 0) {
		return nil, "", refused
	}
	for _, part := range strings.Split(strings.ReplaceAll(name, "\\", "/"), "/") {
		if part == ".." {
			return nil, "", refused
		}
	}
	dir = filepath.Clean(dir)
	type location struct{ root, label string }
	roots := []location{{dir, "run_file"}}
	ri := RunInfoFrom(ctx)
	taskID, intentID := t.taskID, t.ownerNode
	if taskID <= 0 {
		taskID = ri.TaskID
	}
	if intentID <= 0 {
		intentID = ri.IntentID
	}
	parent := filepath.Dir(dir)
	if taskID > 0 && intentID > 0 && filepath.Base(dir) == "i"+strconv.FormatInt(intentID, 10) &&
		filepath.Base(parent) == strconv.FormatInt(taskID, 10) && filepath.Base(filepath.Dir(parent)) == "tasks" {
		roots = append(roots, location{filepath.Join(parent, "uploads"), "task_upload"})
	}
	for _, loc := range roots {
		rel := name
		if filepath.IsAbs(name) {
			rel, _ = filepath.Rel(loc.root, name)
		} else if loc.label == "task_upload" {
			var ok bool
			rel, ok = strings.CutPrefix(filepath.ToSlash(name), "uploads/")
			if !ok {
				continue
			}
		}
		if !filepath.IsLocal(rel) {
			continue
		}
		body, err := readCloudArtifact(loc.root, rel)
		if err == nil {
			return body, loc.label, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, "", refused
		}
	}
	return nil, "", refused
}

func readCloudArtifact(dir, name string) ([]byte, error) {
	original, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !original.IsDir() {
		return nil, os.ErrPermission
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(original, opened) {
		return nil, os.ErrPermission
	}
	info, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > cloudcred.MaxTextBytes {
		return nil, os.ErrPermission
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err = f.Stat()
	if err != nil || !os.SameFile(info, opened) || !opened.Mode().IsRegular() {
		return nil, os.ErrPermission
	}
	body, err := io.ReadAll(io.LimitReader(f, cloudcred.MaxTextBytes+1))
	if len(body) > cloudcred.MaxTextBytes {
		return nil, os.ErrPermission
	}
	return body, err
}
