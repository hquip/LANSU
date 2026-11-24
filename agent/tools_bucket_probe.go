package agent

import (
	"context"
	"encoding/json"
	"strings"
	"sync"

	"lansu/recon/bucketprobe"
	actool "xbai/tool"
)

func (t *ToolSet) analyzeStorageBucket() actool.Tool {
	headerMap := func(description string) map[string]any {
		return map[string]any{"type": "object", "description": description, "additionalProperties": map[string]any{"type": "string"}}
	}
	var writeback sync.Mutex
	return readTool("analyze_storage_bucket", "离线分析已获得的 OSS/S3/COS HTTP 响应并记录观察；不生成探测计划，不发送请求。只有现有流量证明匿名访问时才登记暴露线索。", obj(map[string]any{
		"url": str("存储桶基础 URL"),
		"results": map[string]any{"type": "array", "items": obj(map[string]any{
			"method":          str("已捕获的 GET 或 HEAD 方法"),
			"url":             str("已捕获的请求 URL"),
			"status":          intp("响应状态码"),
			"headers":         headerMap("已捕获的响应头"),
			"request_headers": headerMap("已捕获的完整请求头；仅在确知原始请求无任何请求头时传 {}。无法核对完整请求时省略；认证字段的值请脱敏但不要删除其字段名。"),
			"body":            str("已获得的响应正文片段，请先脱敏"),
		}, "method", "url", "status")},
	}, "url", "results"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var input struct {
			URL     string                    `json:"url"`
			Results []bucketprobe.ProbeResult `json:"results"`
		}
		if err := json.Unmarshal(in, &input); err != nil {
			return actool.Errorf("请输入有效的 URL 和已获得的 HTTP 响应"), nil
		}
		if len(input.Results) == 0 {
			return actool.Errorf("请在 results 中提供已获得的 HTTP 响应；此工具不会发送请求"), nil
		}
		if t.ts == nil {
			return actool.Errorf("analyze_storage_bucket 需要任务上下文（探索图）"), nil
		}
		report, err := bucketprobe.Classify(input.URL, input.Results)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		evidence, _ := json.Marshal(report)
		labels := make([]string, 0, len(report.Classifications))
		for _, c := range report.Classifications {
			labels = append(labels, string(c))
		}
		writeback.Lock()
		defer writeback.Unlock()
		factID, err := t.recordOneFact(factItem{
			Summary:  "存储桶响应观察: " + strings.Join(labels, ", "),
			Evidence: string(evidence), Confidence: "observed",
		}, t.ownerNode)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}

		var proof []bucketprobe.Evidence
		for _, e := range report.Evidence {
			switch e.Classification {
			case bucketprobe.PublicList, bucketprobe.PublicRead, bucketprobe.PolicyReadable:
				proof = append(proof, e)
			}
		}
		if len(proof) != 0 {
			snippets, _ := json.Marshal(proof)
			payload, _ := json.Marshal(map[string]any{
				"vulnclass": "存储桶匿名访问", "severity": "medium",
				"summary":  "已捕获的响应显示存储桶允许匿名访问",
				"evidence": string(snippets), "intent_id": t.ownerNode,
			})
			result, err := actool.CallResult(ctx, t.addFinding(), payload, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if result.IsError {
				return result, nil
			}
		}
		return jsonResult(struct {
			bucketprobe.Report
			FactID          int64 `json:"fact_id"`
			FindingRecorded bool  `json:"finding_recorded"`
		}{report, factID, len(proof) != 0})
	})
}
