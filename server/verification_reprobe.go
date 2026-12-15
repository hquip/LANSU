package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"lansu/db"
	"lansu/intercept"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	actool "xbai/tool"
)

const (
	findingReprobeToolName     = "reprobe_finding_readonly"
	findingReprobeMaxEndpoints = 2
)

var reFindingTargetURL = regexp.MustCompile(`(?i)https?://[^\s"'<>()\[\]{}` + "`" + `]+`)

// firstURLHost returns the lowercase hostname of the first HTTP(S) URL found.
func firstURLHost(texts ...string) string {
	for _, text := range texts {
		for _, raw := range reFindingTargetURL.FindAllString(text, -1) {
			u, err := url.Parse(strings.TrimRight(raw, ".,;:，。；"))
			if err == nil && u.Hostname() != "" {
				return strings.ToLower(u.Hostname())
			}
		}
	}
	return ""
}

// findingTargetHost derives the finding's own target host from its submitted
// validation target, then its evidence/summary. Empty when undeterminable.
func (s *Server) findingTargetHost(ctx context.Context, f *db.DBFinding) string {
	if f == nil {
		return ""
	}
	var texts []string
	if v, err := s.m.pg.FindingVerification(ctx, f.ID); err == nil && v.Validation != nil {
		texts = append(texts, v.Validation.Target)
	}
	return firstURLHost(append(texts, f.Evidence, f.Summary)...)
}

// verificationHostKey partitions review scheduling: same-host reviews are
// bounded by verificationHostConcurrency, and findings without a derivable
// host fall back to their task.
func verificationHostKey(host string, taskID *int64, findingID int64) string {
	if host != "" {
		return "host:" + host
	}
	if taskID != nil {
		return "task:" + strconv.FormatInt(*taskID, 10)
	}
	return "finding:" + strconv.FormatInt(findingID, 10)
}

type findingReprobeRequest struct {
	Gap               string                  `json:"gap"`
	Reason            string                  `json:"reason"`
	BaselineProfileID string                  `json:"baseline_profile_id"`
	CompareProfileIDs []string                `json:"compare_profile_ids"`
	IncludeAnonymous  *bool                   `json:"include_anonymous,omitempty"`
	URLs              []string                `json:"urls,omitempty"`
	PostRequests      []AuthDiffPostCandidate `json:"post_requests,omitempty"`
}

// validateFindingReprobe enforces the supplemental probe scope before any
// request: explicit endpoints only, the auth_diff_readonly read-only whitelist,
// the finding's own host, and the original task asset gate.
func validateFindingReprobe(req findingReprobeRequest, findingHost string, blockRules, allowRules []db.AssetInterceptRule) error {
	if req.Gap != "readback" && req.Gap != "baseline" {
		return errors.New("gap 必须为 readback（缺独立只读读回）或 baseline（缺对照基线）")
	}
	if strings.TrimSpace(req.Reason) == "" {
		return errors.New("必须说明为何仅差这一条独立证据")
	}
	if strings.TrimSpace(req.BaselineProfileID) == "" {
		return errors.New("必须指定已验证的 baseline_profile_id")
	}
	n := len(req.URLs) + len(req.PostRequests)
	if n == 0 {
		return errors.New("必须显式给出原 finding 的只读端点，不支持自动采集")
	}
	if n > findingReprobeMaxEndpoints {
		return fmt.Errorf("补证最多 %d 个端点", findingReprobeMaxEndpoints)
	}
	if findingHost == "" {
		return errors.New("无法确定原 finding 的目标 host，拒绝补证")
	}
	var cands []AuthDiffCandidate
	for _, raw := range req.URLs {
		cands = append(cands, inspectCandidateURL(strings.TrimSpace(raw), "", "", ""))
	}
	for _, pr := range req.PostRequests {
		body := serializeCandidateBody(pr.Body)
		if body == "" {
			return errors.New("POST 请求体无法序列化")
		}
		cands = append(cands, inspectCandidatePost(strings.TrimSpace(pr.URL), "", "", "", body, "application/json"))
	}
	for _, c := range cands {
		if c.SkipReason != "" {
			return fmt.Errorf("%s %s 不在只读白名单内：%s", c.Method, c.URL, c.SkipReason)
		}
		if c.SignatureRequired {
			return fmt.Errorf("%s %s 需要动态签名，拒绝盲重放：%s", c.Method, c.URL, c.SignatureReason)
		}
		u, _ := url.Parse(c.URL)
		if u == nil || !strings.EqualFold(u.Hostname(), findingHost) {
			return fmt.Errorf("%s 与原 finding 目标 host %s 不一致，拒绝扩大范围", c.URL, findingHost)
		}
		if err := checkURLAssetGate(c.URL, blockRules, allowRules); err != nil {
			return err
		}
	}
	return nil
}

// claimFindingReprobe durably consumes the single supplemental probe of a running review.
func (s *Server) claimFindingReprobe(ctx context.Context, findingID, version, conversationID int64) (bool, error) {
	result, err := s.m.pg.ExecContext(ctx, `UPDATE finding_review_queue SET reprobe_count=reprobe_count+1 WHERE finding_id=$1 AND version=$2 AND conversation_id=$3 AND state='running' AND reprobe_count=0`, findingID, version, conversationID)
	if err != nil {
		return false, err
	}
	changed, _ := result.RowsAffected()
	return changed == 1, nil
}

func (s *Server) findingReprobeTool() actool.Tool {
	return wrTool(findingReprobeToolName,
		"独立复核专用：当 finding 仅差一条独立只读读回或对照基线时，在原 finding 目标 host 与原任务资产门禁内做一次最小只读补证（每次复核最多 1 次、最多 2 个显式端点）。复用 auth_diff_readonly 的只读白名单与重放引擎：仅安全 GET 与白名单只读 POST JSON/GraphQL query，拒绝任何写/改/支付/核销/审批/登录/签名路径；结果不写 Fact。补证不是默认步骤，结论仍需独立 baseline 与反证。",
		objSchema(map[string]any{
			"gap":                 map[string]any{"type": "string", "enum": []string{"readback", "baseline"}, "description": "唯一缺口：readback=缺独立只读读回；baseline=缺对照基线"},
			"reason":              strParam("为何仅差这一条独立证据"),
			"baseline_profile_id": strParam("原任务已验证身份引用"),
			"compare_profile_ids": map[string]any{"type": "array", "maxItems": 2, "items": strParam("对比已验证身份引用")},
			"include_anonymous":   map[string]any{"type": "boolean", "description": "是否包含匿名对照，默认 true"},
			"urls":                map[string]any{"type": "array", "maxItems": findingReprobeMaxEndpoints, "items": strParam("原 finding 目标 host 上的只读 GET URL")},
			"post_requests": map[string]any{"type": "array", "maxItems": findingReprobeMaxEndpoints, "items": objSchema(map[string]any{
				"url":  strParam("原 finding 目标 host 上命中只读白名单的 POST URL"),
				"body": map[string]any{"type": "object", "description": "只读查询 JSON"},
			}, "url")},
		}, "gap", "reason", "baseline_profile_id"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			id, version, err := s.reviewContext(ctx)
			if err != nil {
				return actool.Errorf("仅限运行中的独立复核会话"), nil
			}
			var req findingReprobeRequest
			if err := json.Unmarshal(raw, &req); err != nil {
				return actool.Errorf("参数无效：" + err.Error()), nil
			}
			f, err := s.m.pg.GetFinding(id)
			if err != nil || f == nil || f.TaskID == nil {
				return actool.Errorf("原任务不可用"), nil
			}
			taskID := *f.TaskID
			if err := s.captureTaskWritable(taskID); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			blockRules, allowRules, err := s.taskAssetGateRules(taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			host := s.findingTargetHost(ctx, f)
			if err := validateFindingReprobe(req, host, blockRules, allowRules); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			conv := intercept.ConvIDFromContext(ctx)
			ok, err := s.claimFindingReprobe(ctx, id, version, conv)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if !ok {
				return actool.Errorf("本次复核的只读补证额度（1 次）已用完或复核已结束"), nil
			}
			noFacts, includePost := false, true
			report, err := s.runAuthDiff(ctx, taskID, 0, AuthDiffRequest{
				BaselineProfileID:   req.BaselineProfileID,
				CompareProfileIDs:   req.CompareProfileIDs,
				IncludeAnonymous:    req.IncludeAnonymous,
				IncludeReadonlyPost: &includePost,
				URLs:                req.URLs,
				PostRequests:        req.PostRequests,
				MaxEndpoints:        findingReprobeMaxEndpoints,
				WriteFacts:          &noFacts,
			})
			result := map[string]any{"finding_id": id, "version": version, "gap": req.Gap, "reason": req.Reason, "target_host": host}
			if err != nil {
				result["error"] = err.Error()
			} else {
				markIncompleteReprobeControls(report)
				result["report"] = report
			}
			stored, _ := json.Marshal(result)
			_, _ = s.m.pg.ExecContext(ctx, `UPDATE finding_review_queue SET reprobe=$4 WHERE finding_id=$1 AND version=$2 AND conversation_id=$3`, id, version, conv, stored)
			if err != nil {
				return actool.Errorf("补证执行失败（额度已消耗）：" + err.Error()), nil
			}
			result["note"] = "补证结果仅作本次复核证据：须同时具备独立 baseline 与 proof，并在 record_finding_verification 的 reason/counter_evidence 中引用；仍不足则 inconclusive。"
			return jsonResult(result)
		})
}

// markIncompleteReprobeControls keeps a "properly_blocked" verdict from passing as
// counter-evidence when a control request never completed.
func markIncompleteReprobeControls(report *AuthDiffRunReport) {
	if report == nil {
		return
	}
	for i := range report.Results {
		r := &report.Results[i]
		if r.Verdict != "properly_blocked" {
			continue
		}
		incomplete := r.Anonymous != nil && r.Anonymous.Error != ""
		for _, c := range r.Compares {
			if c.Error != "" {
				incomplete = true
			}
		}
		if incomplete {
			r.Verdict = "control_incomplete"
			r.Severity = "info"
			r.Reason = "对照请求未完整返回，不能作为拦截/反证依据；" + r.Reason
		}
	}
}
