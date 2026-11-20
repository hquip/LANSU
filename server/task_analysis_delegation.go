package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"lansu/db"
	actool "xbai/tool"
	"xbai/transcript"
)

func (s *Server) delegateTaskAnalysisTool() actool.Tool {
	return wrTool("delegate_task_analysis", "把自己正式任务内已保存的 JS/功能材料交给顶级 js_analyst 或 component_analyst 分析。只复制当前任务的捕获响应和研究记录，助手不发目标请求、不读平台配置、不再委派。先取得真实 traffic_ids 或 record_ids；不空派、不为了展示协作增加探测。立即返回委派 ID，之后 wait_agent_result/get_agent_result 收取，再把具体工作包反馈给原任务。", objSchema(map[string]any{
		"task_id":            strParam("当前总控拥有的真实任务 ID"),
		"agent_key":          map[string]any{"type": "string", "enum": []string{"js_analyst", "component_analyst"}},
		"instruction":        strParam("分析目标、功能范围、所需结论及交付工作包"),
		"request_key":        strParam("可选稳定重试标识；省略时按任务、角色、材料版本和要求自动去重"),
		"new_round":          map[string]any{"type": "boolean", "description": "明确需要重新分析已检查过的交付时为true，同时提供新的稳定request_key；普通重试复用原分析"},
		"traffic_ids":        map[string]any{"type": "array", "maxItems": 8, "items": map[string]any{"type": "string"}},
		"record_ids":         map[string]any{"type": "array", "maxItems": 12, "items": map[string]any{"type": "integer", "minimum": 1}},
		"executor_intent_id": map[string]any{"type": "integer", "minimum": 1, "description": "可选关联当前运行的执行意图；省略且只有一个明确运行意图时自动关联，结果同时返回执行者"},
	}, "task_id", "agent_key", "instruction"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var args struct {
			RequestKey       string   `json:"request_key"`
			TaskID           string   `json:"task_id"`
			AgentKey         string   `json:"agent_key"`
			Instruction      string   `json:"instruction"`
			TrafficIDs       []string `json:"traffic_ids"`
			RecordIDs        []int64  `json:"record_ids"`
			ExecutorIntentID *int64   `json:"executor_intent_id"`
			NewRound         bool     `json:"new_round"`
		}
		if json.Unmarshal(raw, &args) != nil || len(args.TrafficIDs) > 8 || len(args.RecordIDs) > 12 || len(args.TrafficIDs)+len(args.RecordIDs) == 0 {
			return actool.Errorf("先提供当前任务真实的保存流量或研究记录，不能空派分析"), nil
		}
		if args.AgentKey != "js_analyst" && args.AgentKey != "component_analyst" {
			return actool.Errorf("任务材料分析只支持 JS/组件顶级角色"), nil
		}
		if args.NewRound && strings.TrimSpace(args.RequestKey) == "" {
			return actool.Errorf("重新分析需提供新的稳定request_key，普通读取不要重派"), nil
		}
		sort.Strings(args.TrafficIDs)
		sort.Slice(args.RecordIDs, func(i, j int) bool { return args.RecordIDs[i] < args.RecordIDs[j] })
		args.TrafficIDs = slices.Compact(args.TrafficIDs)
		args.RecordIDs = slices.Compact(args.RecordIDs)
		row, task, err := s.ownedAgentTask(ctx, args.TaskID)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		origin, _ := ctx.Value(executorAnalysisOriginKey{}).(executorAnalysisOrigin)
		fingerprintOrigin := origin
		if origin.IntentID > 0 && args.ExecutorIntentID != nil && origin.IntentID != *args.ExecutorIntentID {
			return actool.Errorf("执行者不能变更分析请求归属"), nil
		}
		if origin.IntentID == 0 {
			origin, err = s.analysisExecutorOrigin(row, task, args.ExecutorIntentID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if args.ExecutorIntentID != nil {
				fingerprintOrigin = origin
			}
		}
		caller, _, err := s.delegationCaller(ctx)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if strings.TrimSpace(args.Instruction) == "" || len(args.Instruction) > 24000 {
			return actool.Errorf("请提供简洁明确的材料分析要求"), nil
		}
		materialDir := filepath.Join("task-materials", args.TaskID, transcript.NewID())
		parentDir := filepath.Join(s.m.dir, "sessions", s.convBusyKey(caller.ID))
		if err = os.MkdirAll(filepath.Join(parentDir, materialDir), 0700); err != nil {
			return actool.Errorf("材料工作目录创建失败"), nil
		}
		inputs := []string{}
		sources := []map[string]any{}
		total := 0
		write := func(name string, body []byte) error {
			total += len(body)
			if total > 8<<20 {
				return fmt.Errorf("材料批次超过8 MiB，请分批分析")
			}
			rel := filepath.Join(materialDir, name)
			if e := os.WriteFile(filepath.Join(parentDir, rel), body, 0600); e != nil {
				return e
			}
			inputs = append(inputs, filepath.ToSlash(rel))
			return nil
		}
		seenTraffic := map[string]bool{}
		var jsBundle *jsAnalysisManifest
		if args.AgentKey == "js_analyst" {
			bundle, paths, e := s.prepareJSMaterials(ctx, row.TaskID, parentDir, materialDir, args.TrafficIDs, args.RecordIDs)
			if e != nil {
				return actool.Errorf("JS材料准备失败：" + e.Error()), nil
			}
			jsBundle, inputs = &bundle, paths
			for _, source := range bundle.Sources {
				sources = append(sources, map[string]any{"source_id": source.ID, "sha256": source.SHA256, "bytes": source.Bytes, "capture_truncated": source.CaptureTruncated})
			}
		} else {
			for i, id := range args.TrafficIDs {
				if seenTraffic[id] {
					continue
				}
				seenTraffic[id] = true
				if s.m.traffic == nil {
					return actool.Errorf("任务采集存储不可用"), nil
				}
				body, meta, e := s.m.traffic.TaskResponseMaterial(ctx, row.TaskID, id)
				if e != nil {
					return actool.Errorf("保存流量交接失败：" + e.Error()), nil
				}
				name := fmt.Sprintf("response-%d.txt", i+1)
				if e = write(name, body); e != nil {
					return actool.Errorf(e.Error()), nil
				}
				meta["file"] = name
				meta["body_sha256"] = jsHash(body)
				sources = append(sources, meta)
			}
			seenRecords := map[int64]bool{}
			for _, id := range args.RecordIDs {
				if seenRecords[id] {
					continue
				}
				seenRecords[id] = true
				item, e := s.m.pg.ResearchItem(ctx, row.TaskID, id)
				if e != nil {
					return actool.Errorf("研究记录不存在或不属于本任务"), nil
				}
				body, _ := json.MarshalIndent(item, "", "  ")
				name := fmt.Sprintf("record-%d.json", id)
				if e = write(name, body); e != nil {
					return actool.Errorf(e.Error()), nil
				}
				sources = append(sources, map[string]any{"record_id": id, "version": item.Version, "file": name})
			}
		}
		manifest, _ := json.MarshalIndent(map[string]any{"task_id": args.TaskID, "sources": sources, "scope": "saved_material_only", "network_requests_allowed": false, "task_ledger_context": false}, "", "  ")
		if jsBundle != nil {
			manifest, _ = json.MarshalIndent(jsBundle, "", "  ")
		}
		if err = write("manifest.json", manifest); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		stem := "js-analysis"
		if args.AgentKey == "component_analyst" {
			stem = "component-analysis"
		}
		outputs := []string{stem + ".json", stem + ".md"}
		instruction := "本次只分析交接文件，材料来自正式任务 #" + args.TaskID + "；当前是普通材料子会话，没有任务账本写入上下文。按 manifest.json 核对来源和 capture_truncated，只做静态分析，不发目标请求、不读平台配置、不再委派。按指定输出文件交付可用工作包；最终摘要必须能让 Auto 把下一步反馈给原任务。\n\n" + args.Instruction
		if jsBundle != nil {
			instruction += "\n" + jsAnalysisDeliveryInstruction
		}
		instruction += "\n【交付节奏】分析深度按实际材料规模和调用方要求决定。简单功能直接给事实、依据和未知，不为填满风险分类编造候选；同一结论只写一次，Markdown不重复JSON。优先publish_material_analysis(analysis,markdown)一次保存并校验两份交付，不用Shell生成/检查JSON，不做无变化的反复读取。组件analysis使用{summary,features:[{purpose,entrypoints:[],components:[],data_flow:[],risks:[],validation_tasks:[],unknowns:[]}]}，组件项保留用途、来源和置信度，风险/任务只写有材料依据的项。"
		ctx, err = withDelegationRequest(ctx, args.RequestKey, map[string]any{"task_id": row.TaskID, "role": args.AgentKey, "sources": sources, "instruction": args.Instruction, "origin": fingerprintOrigin})
		if err != nil {
			return delegationFailure(err), nil
		}
		request := ctx.Value(delegationRequestKey{}).(db.DelegationRequest)
		sharedMaterial := map[string]any{"task": row.TaskID, "role": args.AgentKey, "sources": sources, "instruction": strings.TrimSpace(args.Instruction)}
		if jsBundle != nil {
			sharedMaterial["relations"] = jsBundle.Relations
		}
		sharedBody, _ := json.Marshal(sharedMaterial)
		request.SharedFingerprint = jsHash(sharedBody)
		request.NewAnalysisRound = args.NewRound
		taskID := row.TaskID
		request.AnalysisTaskID = &taskID
		if origin.IntentID > 0 {
			intent := origin.IntentID
			request.RequestedByIntentID = &intent
			request.RequestedByAgent = origin.AgentKey
		}
		ctx = context.WithValue(ctx, delegationRequestKey{}, request)
		job, err := s.startAgentDelegation(ctx, args.AgentKey, "agent", instruction, inputs, outputs)
		if err != nil {
			return delegationFailure(err), nil
		}
		if job.Reused && origin.IntentID > 0 && job.State != "queued" && job.State != "running" {
			s.notifyExecutorAnalysis(job, job.State)
		}
		value, e := s.delegationResult(ctx, job)
		if e != nil || value.IsError {
			return value, e
		}
		if origin.IntentID > 0 {
			receipts, e := s.m.pg.AnalysisReceipts(ctx, job.ID)
			if e != nil {
				return actool.Errorf("分析已创建，但收取索引暂不可读；用原request_key重试"), nil
			}
			var result map[string]any
			if json.Unmarshal([]byte(value.Output), &result) != nil {
				return actool.Errorf("分析响应编码失败"), nil
			}
			result["recipients"] = receipts
			result["current_intent_id"] = origin.IntentID
			for _, receipt := range receipts {
				if receipt.IntentID == origin.IntentID {
					result["executor_collected"] = receipt.Collected
				}
			}
			result["next"] = "同任务相同材料版本与要求会复用分析，各意图独立get_task_analysis_result收取。reused=true不表示当前意图已经读取；查看executor_collected和recipients，不重复派发。"
			return jsonResult(result)
		}
		return value, nil
	})
}

func delegationInputPrompt(instruction string, inputs, outputs []string, parentDir string) string {
	paths := []string{}
	for _, name := range inputs {
		if rel, e := delegationLocalPath(parentDir, name); e == nil {
			paths = append(paths, filepath.ToSlash(filepath.Join("inputs", rel)))
		}
	}
	manifest, _ := json.Marshal(map[string]any{"input_paths": paths, "output_paths": outputs})
	return "【委派任务】仅执行以下子任务，使用当前子会话工作目录。输入交接保留完整嵌套路径，以下实际路径优先于指令里猜测的扁平文件名：\n" + string(manifest) + "\n按 output_paths 原样交付，不另加 outputs/ 等前缀。完成后返回可核验摘要、证据来源、产物与限制。\n\n" + instruction
}
