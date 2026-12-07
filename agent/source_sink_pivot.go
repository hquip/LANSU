package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"lansu/db"
	actool "xbai/tool"
)

// Graybox source-sink -> dynamic validation dispatch (PR2). These hooks are
// wired by the server to the DB so the planner/main can turn statically located
// sinks into scope-enforced dynamic-validation intents. Dispatch creates intents
// through the SAME path as add_intent (addOneIntent), so every existing asset
// gate / URLInScope check applies unchanged; this layer never widens
// authorization and never executes a request itself.
var (
	SourceSinkProbeDerive   func(context.Context, int64) ([]*db.SourceSinkProbeCandidate, error)
	SourceSinkProbeExisting func(context.Context, int64) (map[string]bool, error)
	SourceSinkProbeRecord   func(context.Context, int64, int64, int64, int64, string, string) (bool, error)
)

func sourceSinkProbeEnabled() bool {
	return sourceSinkEnabled() && SourceSinkProbeDerive != nil && SourceSinkProbeExisting != nil && SourceSinkProbeRecord != nil
}

func sourceSinkProbeSchema() map[string]any {
	return obj(map[string]any{
		"source_sink_id": map[string]any{"type": "integer", "description": "可选：只针对该源码 sink 派发；省略则对本任务全部未验证 sink 派发"},
		"max":            map[string]any{"type": "integer", "description": "可选：本次最多派发的意图数（默认 20，上限 50）"},
	})
}

func sourceSinkProbeParamText(params []db.SourceSinkParam) string {
	if len(params) == 0 {
		return "无显式参数"
	}
	parts := make([]string, 0, len(params))
	for _, p := range params {
		seg := p.Name + "(" + p.In
		if p.Shape != "" {
			seg += "," + p.Shape
		}
		seg += ")"
		parts = append(parts, seg)
	}
	return strings.Join(parts, " ")
}

// probeIntentItem turns a candidate into a well-formed validation intent. The
// target asset is the only anchor; addOneIntent validates it against the task's
// authorized assets and intercept rules before any node is created.
func probeIntentItem(c *db.SourceSinkProbeCandidate) intentItem {
	priority := 5
	if c.Confidence == "observed" {
		priority = 7
	}
	params := sourceSinkProbeParamText(c.ParamSpec)
	method := c.HTTPMethod
	if method == "" {
		method = "按源码推断的方法"
	}
	hypo := fmt.Sprintf("源码静态定位的 %s sink 在路由 %s(鉴权盲区:%s)上,可在同任务已授权资产 #%d(%s)上动态证真。参数构造:%s。", c.SinkType, c.RoutePath, c.AuthGap, c.TargetAssetID, c.TargetLabel, params)
	if strings.TrimSpace(c.AuthGapNote) != "" {
		hypo += "鉴权盲区依据:" + c.AuthGapNote + "。"
	}
	hypo += fmt.Sprintf("实测证真/排除后,由 pentest/retester 用 record_source_sink_result 回写台账 sink #%d 的结论(判实则关联 finding 留证)。", c.SourceSinkID)
	return intentItem{
		Summary:          c.Rationale,
		Hypothesis:       hypo,
		SecurityBoundary: "严格遵守 URLInScope 与资产闸门,只针对本任务已授权资产,不越权、不放大范围；源码定位仅用于构造最小必要请求,不直接重放攻击 payload。",
		VerificationPlan: []string{
			fmt.Sprintf("按源码定位的路由发起最小必要请求(%s %s,参数:%s),在授权范围内验证该 %s sink 是否真实可达/可利用", method, c.RoutePath, params, c.SinkType),
			fmt.Sprintf("验证鉴权盲区(%s):确认拦截器/中间件缺失在运行时是否成立(如未授权即可访问该路由)", c.AuthGap),
			"命中则按现有流程登记 finding 并保留请求/响应等证据",
			"越出 URLInScope 或命中资产拦截立即停止",
		},
		CompletionCriteria: []string{"确认该 sink 在授权目标上可利用并留证,或排除该方向并说明依据"},
		AssetIDs:           []json.RawMessage{json.RawMessage(strconv.FormatInt(c.TargetAssetID, 10))},
		Priority:           priority,
	}
}

func (t *ToolSet) dispatchSourceSinkProbes() actool.Tool {
	return writeTool("dispatch_source_sink_probes",
		"把灰盒/白盒源码审计里静态定位的危险 sink 派发为授权范围内的动态验证意图(写入 frontier)：对每条未验证 sink 在【同任务已授权资产】上生成一个带精确路由 + 参数构造的证真方向,严格复用现有资产闸门与 URLInScope,不越权、不放大范围、保留证据。重复的(sink,资产)自动去重。候选目标仅来自本任务自有资产。发现不等于确认漏洞,实测由 pentest/retester 走不变的执行路径完成。",
		sourceSinkProbeSchema(),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if !sourceSinkProbeEnabled() {
				return actool.Errorf("源码 sink 动态验证派发已关闭"), nil
			}
			var args struct {
				SourceSinkID int64 `json:"source_sink_id"`
				Max          int   `json:"max"`
			}
			if len(raw) > 0 {
				if err := json.Unmarshal(raw, &args); err != nil {
					return actool.Errorf("无效的源码 sink 派发参数"), nil
				}
			}
			taskID := t.taskID
			if taskID <= 0 {
				taskID = RunInfoFrom(ctx).TaskID
			}
			if taskID <= 0 {
				return actool.Errorf("源码 sink 派发需要当前任务上下文"), nil
			}
			if t.ts == nil {
				return actool.Errorf("源码 sink 派发需要任务探索上下文"), nil
			}
			max := args.Max
			if max <= 0 {
				max = 20
			}
			if max > 50 {
				max = 50
			}
			cands, err := SourceSinkProbeDerive(ctx, taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			existing, err := SourceSinkProbeExisting(ctx, taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if existing == nil {
				existing = map[string]bool{}
			}
			created, skipped := 0, 0
			var failures []string
			for _, c := range cands {
				if created >= max {
					break
				}
				if args.SourceSinkID > 0 && c.SourceSinkID != args.SourceSinkID {
					continue
				}
				key := fmt.Sprintf("%d:%d", c.SourceSinkID, c.TargetAssetID)
				if existing[key] {
					skipped++
					continue
				}
				intentID, err := t.addOneIntent(probeIntentItem(c))
				if err != nil {
					if len(failures) < 5 {
						failures = append(failures, fmt.Sprintf("sink#%d→资产#%d：%s", c.SourceSinkID, c.TargetAssetID, err.Error()))
					}
					continue
				}
				if _, err := SourceSinkProbeRecord(ctx, taskID, c.SourceSinkID, c.TargetAssetID, intentID, c.SinkType, t.worker); err != nil {
					failures = append(failures, fmt.Sprintf("记录 probe 失败 sink#%d：%s", c.SourceSinkID, err.Error()))
				}
				existing[key] = true
				created++
			}
			msg := fmt.Sprintf("已派发 %d 条授权范围内源码 sink 动态验证意图，跳过 %d 条(已存在)", created, skipped)
			if len(failures) > 0 {
				msg += "；未派发：\n - " + strings.Join(failures, "\n - ")
			}
			return actool.Text(msg), nil
		})
}
