package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"lansu/agent"
	"lansu/db"
	"lansu/report"
	"lansu/research"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	actool "xbai/tool"
)

func (s *Server) auxiliaryTools() []actool.Tool {
	return append([]actool.Tool{
		roTool("research_get_report_template", "读取唯一报告模板的来源、版本、章节和步骤要求。成稿先读取 vulnerability-report 技能；使用 v-yun/vuln-report-skill 的 template.docx，不查询平台模板库。", objSchema(map[string]any{}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			return jsonResult(research.ReportTemplateInfo())
		}),
		wrTool("prepare_report_template", "把内置报告模板及其查重、文本审计、侧栏检查和截图辅助源码准备到当前任务 reports/template-assets。只写入固定版本资源，不运行脚本、不截图、不发请求、不删除证据。", objSchema(map[string]any{}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			task, err := s.researchTask(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err = s.captureTaskWritable(task); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			workspace := filepath.Join(s.m.dir, "tasks", fmt.Sprint(task))
			if err = os.MkdirAll(workspace, 0700); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			root, err := os.OpenRoot(workspace)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			defer root.Close()
			path, err := research.PrepareReportTemplate(root)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			value := research.ReportTemplateInfo()
			value["path"] = path
			value["workspace_path"] = filepath.ToSlash(filepath.Join("tasks", fmt.Sprint(task), path))
			value["scripts_executed"] = false
			return jsonResult(value)
		}),
		wrTool("dnslog_observe", "调用本机配置的 DNSLog 观察 API，支持 status/subdomain/check/dns-logs/redirect-spec/redirect。只访问固定观察平台，不自动向目标发请求，不跟跳、不重试；回连不等于 SSRF 确认，凭据从私有配置引用。", objSchema(map[string]any{"action": strParam("status/subdomain/check/dns-logs/redirect-spec/redirect"), "subdomain": strParam("平台分配标签"), "protocol": strParam("dns/http/all"), "since": map[string]any{"type": "integer", "minimum": 0}, "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 100}, "page": map[string]any{"type": "integer", "minimum": 1}, "page_size": map[string]any{"type": "integer", "minimum": 1, "maximum": 100}, "url": strParam("仅 redirect 使用：生成的跳转最终目标，不由客户端访问"), "hops": map[string]any{"type": "integer", "minimum": 1, "maximum": 3}}, "action"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if _, err := s.researchTask(ctx); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var args research.DNSLogRequest
			if json.Unmarshal(raw, &args) != nil {
				return actool.Errorf("invalid observation input"), nil
			}
			cfg, key, err := research.DNSLogConfiguration(s.m.dir)
			if err != nil {
				return actool.Errorf("观察配置不可用"), nil
			}
			result, err := research.CallDNSLog(ctx, cfg, key, args, false)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(result)
		}),
		wrTool("export_finding_docx", "按 v-yun/vuln-report-skill 内置 template.docx 导出当前任务已证实漏洞的最新报告。真实本地 PNG/JPEG 证据可嵌入；不下载外部图片。未证实、报告版本过期或图片缺失时拒绝，不自动提交。", objSchema(map[string]any{"finding_id": map[string]any{"type": "integer", "minimum": 1}}, "finding_id"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				FindingID int64 `json:"finding_id"`
			}
			if json.Unmarshal(raw, &args) != nil {
				return actool.Errorf("invalid finding ID"), nil
			}
			task, err := s.researchTask(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result, err := s.exportFindingWord(ctx, task, args.FindingID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(result)
		}),
	}, append(s.oastTools(), s.reverseProxyTools()...)...)
}
func (s *Server) exportFindingWord(ctx context.Context, taskID, findingID int64) (map[string]any, error) {
	if bound := agent.BusinessRunFrom(ctx).FindingID; bound > 0 && findingID != bound {
		return nil, errors.New("报告导出不属于本会话绑定漏洞")
	}
	if err := s.captureTaskWritable(taskID); err != nil {
		return nil, err
	}
	tx, err := s.m.pg.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err = db.LockFindingEvidenceTx(tx, findingID, nil); err != nil {
		return nil, err
	}
	var owner int64
	var state, title, markdown string
	var version, reportVersion, ev, reportEV int64
	err = tx.QueryRowContext(ctx, "SELECT task_id,verification_state,COALESCE(NULLIF(name,''),vulnclass),report,verification_version,report_verification_version,evidence_version,report_evidence_version FROM findings WHERE id=$1", findingID).Scan(&owner, &state, &title, &markdown, &version, &reportVersion, &ev, &reportEV)
	if err != nil {
		return nil, err
	}
	if owner != taskID {
		return nil, errors.New("报告不属于当前任务")
	}
	if state != "confirmed" || strings.TrimSpace(markdown) == "" || version != reportVersion || ev != reportEV {
		return nil, errors.New("需要当前版本的已证实报告，请先更新报告")
	}
	if err = report.ValidateSubmissionMarkdown(markdown); err != nil {
		return nil, err
	}
	workspace := filepath.Join(s.m.dir, "tasks", fmt.Sprint(taskID))
	if err = os.MkdirAll(workspace, 0700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(workspace)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if err = root.MkdirAll("reports", 0700); err != nil {
		return nil, err
	}
	relative := fmt.Sprintf("reports/finding-%d-v%d-%d.docx", findingID, version, time.Now().UnixNano())
	file, err := root.OpenFile(relative, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	success := false
	defer func() {
		file.Close()
		if !success {
			root.Remove(relative)
		}
	}()
	load := func(imagePath string) ([]byte, error) {
		if filepath.IsAbs(imagePath) {
			imagePath, err = filepath.Rel(workspace, imagePath)
			if err != nil {
				return nil, err
			}
		}
		if !filepath.IsLocal(imagePath) || strings.Contains(imagePath, "://") {
			return nil, errors.New("截图必须来自当前任务的本地文件")
		}
		image, err := root.Open(imagePath)
		if err != nil {
			return nil, err
		}
		defer image.Close()
		body, err := io.ReadAll(io.LimitReader(image, (10<<20)+1))
		return body, err
	}
	hash := sha256.New()
	if err = report.WriteDOCX(io.MultiWriter(file, hash), title, markdown, load); err != nil {
		return nil, err
	}
	if err = file.Close(); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	success = true
	return map[string]any{"path": filepath.ToSlash(relative), "workspace_path": filepath.ToSlash(filepath.Join("tasks", fmt.Sprint(taskID), relative)), "sha256": hex.EncodeToString(hash.Sum(nil)), "finding_id": findingID, "verification_version": version, "format": "docx", "template": research.ReportTemplateInfo(), "submitted": false}, nil
}
func (s *Server) auxiliaryAPI(w http.ResponseWriter, r *http.Request) {
	if strings.HasSuffix(r.URL.Path, "/report-template.docx") {
		raw, err := research.ReportTemplateBytes()
		if err != nil {
			writeErr(w, 500, "报告模板不可用")
			return
		}
		w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
		w.Header().Set("Content-Disposition", "attachment; filename=\"vuln-report-template.docx\"")
		http.ServeContent(w, r, "template.docx", time.Time{}, bytes.NewReader(raw))
		return
	}
	if strings.HasSuffix(r.URL.Path, "/report-template") {
		writeJSON(w, 200, research.ReportTemplateInfo())
		return
	}
	if r.Method == "GET" {
		cfg, key, err := research.DNSLogConfiguration(s.m.dir)
		configured := false
		if err == nil {
			status, e := research.CallDNSLog(r.Context(), cfg, key, research.DNSLogRequest{Action: "status"}, false)
			if e == nil {
				configured, _ = status["configured"].(bool)
			}
		}
		writeJSON(w, 200, map[string]any{"dnslog": map[string]any{"configured": configured, "live_tested": false}, "docx": map[string]any{"available": true, "engine": "native-go", "requires_verified_current_report": true}, "scripts": research.SourceCatalog()})
		return
	}
	taskID, err := parsePositiveID(r.PathValue("id"))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.HasSuffix(r.URL.Path, "/docx") {
		finding, _ := parsePositiveID(r.PathValue("finding"))
		value, err := s.exportFindingWord(r.Context(), taskID, finding)
		if err != nil {
			writeErr(w, 409, err.Error())
			return
		}
		writeJSON(w, 200, value)
		return
	}

	if _, err = s.researchTask(agent.WithRunInfo(r.Context(), agent.RunInfo{TaskID: taskID})); err != nil {
		writeErr(w, 404, "任务不存在")
		return
	}
	var input research.DNSLogRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil {
		writeErr(w, 400, "invalid observation input")
		return
	}
	cfg, key, err := research.DNSLogConfiguration(s.m.dir)
	if err != nil {
		writeErr(w, 409, "观察配置不可用")
		return
	}
	value, err := research.CallDNSLog(r.Context(), cfg, key, input, false)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, value)
}
func parsePositiveID(raw string) (int64, error) {
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		return 0, errors.New("invalid ID")
	}
	return id, nil
}
