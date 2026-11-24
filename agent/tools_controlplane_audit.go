package agent

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"sync"

	"lansu/db"
	"lansu/recon/controlplane"
	actool "xbai/tool"
)

var controlPlaneTrafficID = regexp.MustCompile(`^(?:[0-9]{1,20}-[0-9]{4}|capx-[0-9]{1,20}-[0-9]{1,20}|capx-(?:hook|stream)-[0-9a-f]{32})$`)

func (t *ToolSet) analyzeControlPlaneExposure() actool.Tool {
	headerMap := func(desc string) map[string]any {
		return map[string]any{"type": "object", "description": desc, "additionalProperties": map[string]any{"type": "string"}}
	}
	var writeback sync.Mutex
	return readTool("analyze_controlplane_exposure", "离线分析已获得的控制面和监控服务响应；不会生成请求清单或发送请求。仅在已有证据证实敏感数据可匿名访问时登记待验证线索。", obj(map[string]any{
		"url": str("目标服务的基础 URL"),
		"results": map[string]any{"type": "array", "items": obj(map[string]any{
			"method":          str("已捕获的 GET 或 HEAD 方法"),
			"url":             str("已捕获的请求 URL，保留已脱敏的参数名"),
			"status":          intp("响应状态码"),
			"headers":         headerMap("已捕获的响应头"),
			"request_headers": headerMap("完整原始请求头；无法核对时省略。仅在确知没有请求头时传 {}。敏感值先脱敏，保留其字段名。"),
			"traffic_id":      str("可选：已核对的对应 HTTP 流量 ID；未核实时省略。仅保存引用，不复制原始流量正文。"),
			"body":            str("已获得的最小必要响应片段，请先脱敏；不要提供完整堆转储或密钥材料"),
		}, "method", "url", "status")},
	}, "url", "results"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var input struct {
			URL     string `json:"url"`
			Results []struct {
				controlplane.ProbeResult
				TrafficID string `json:"traffic_id"`
			} `json:"results"`
		}
		if err := json.Unmarshal(in, &input); err != nil {
			return actool.Errorf("请输入有效的 URL 和已获得的 HTTP 响应"), nil
		}
		if len(input.Results) == 0 {
			return actool.Errorf("请在 results 中提供已获得的 HTTP 响应；此工具不会发送请求"), nil
		}
		captures := make([]controlplane.ProbeResult, len(input.Results))
		for i, result := range input.Results {
			if result.TrafficID != "" && !controlPlaneTrafficID.MatchString(result.TrafficID) {
				return actool.Errorf("traffic_id 必须为已核对的 HTTP 流量 ID；否则请省略"), nil
			}
			captures[i] = result.ProbeResult
		}
		report, err := controlplane.Classify(input.URL, captures)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.ts == nil {
			return jsonResult(report)
		}
		labels := make([]string, 0, len(report.Outcomes))
		for _, outcome := range report.Outcomes {
			labels = append(labels, string(outcome))
		}
		observation, _ := json.Marshal(report)

		writeback.Lock()
		defer writeback.Unlock()
		factID, err := t.recordOneFact(factItem{
			Summary:  "控制面响应观察: " + strings.Join(labels, ", "),
			Evidence: string(observation), Confidence: "observed",
		}, t.ownerNode)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		type findingProof struct {
			controlplane.Evidence
			TrafficID string `json:"traffic_id,omitempty"`
		}
		var proof []findingProof
		for i, e := range report.Evidence {
			if e.Outcome == controlplane.UnauthExposed && e.Sensitive {
				proof = append(proof, findingProof{e, input.Results[i].TrafficID})
			}
		}
		var recorded db.RecordedFinding
		if len(proof) != 0 {
			snippets, _ := json.Marshal(proof)
			payload, _ := json.Marshal(map[string]any{
				"vulnclass": "控制面匿名访问", "severity": "medium",
				"summary":  "已有响应证明敏感控制面数据可匿名访问",
				"evidence": string(snippets), "intent_id": t.ownerNode,
			})
			result, err := actool.CallResult(ctx, t.addFinding(), payload, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if result.IsError {
				return result, nil
			}
			_, detail, _ := strings.Cut(result.Flatten(), "\n")
			if err := json.Unmarshal([]byte(detail), &recorded); err != nil {
				return actool.Errorf("finding 已登记，但无法读取返回的编号；请用 list_findings 核对"), nil
			}
		}
		return jsonResult(struct {
			controlplane.Report
			FactID          int64 `json:"fact_id"`
			FindingRecorded bool  `json:"finding_recorded"`
			FindingID       int64 `json:"finding_id,string,omitempty"`
			FindingNodeID   int64 `json:"finding_node_id,string,omitempty"`
		}{report, factID, len(proof) != 0, recorded.FindingID, recorded.NodeID})
	})
}
