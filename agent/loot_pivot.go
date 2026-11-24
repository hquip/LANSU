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

// Attack-chain pivot dispatch (PR3). These hooks are wired by the server to the
// DB so the planner can turn stored loot into scope-enforced deepening intents.
// Dispatch creates intents through the SAME path as add_intent (addOneIntent),
// so every existing asset gate / URLInScope check applies unchanged; this layer
// never widens authorization.
var (
	// LootPivotDerive returns the read-only pivot candidates for a task.
	LootPivotDerive func(context.Context, int64) ([]*db.LootPivotCandidate, error)
	// LootPivotExisting returns already-dispatched "lootID:assetID" pairs.
	LootPivotExisting func(context.Context, int64) (map[string]bool, error)
	// LootPivotRecord persists provenance for a dispatched pivot intent.
	LootPivotRecord func(context.Context, int64, int64, int64, int64, string, string) (bool, error)
)

func lootPivotEnabled() bool {
	return lootEnabled() && LootPivotDerive != nil && LootPivotExisting != nil && LootPivotRecord != nil
}

func lootPivotSchema() map[string]any {
	return obj(map[string]any{
		"loot_id": map[string]any{"type": "integer", "description": "可选：只针对该战利品派发；省略则对本任务全部可复用战利品派发"},
		"max":     map[string]any{"type": "integer", "description": "可选：本次最多派发的意图数（默认 20，上限 50）"},
	})
}

// pivotIntentItem turns a candidate into a well-formed intent. Target asset is
// the only anchor; addOneIntent validates it against the task's authorized
// assets and intercept rules before any node is created.
func pivotIntentItem(c *db.LootPivotCandidate) intentItem {
	priority := 5
	if c.LootStatus == "verified" {
		priority = 7
	}
	return intentItem{
		Summary:          c.Rationale,
		Hypothesis:       fmt.Sprintf("战利品「%s」(%s)可在同任务已授权资产 #%d(%s)上复用或到达，构成利用链的一环。", c.LootLabel, c.LootType, c.TargetAssetID, c.TargetLabel),
		SecurityBoundary: "严格遵守 URLInScope 与资产闸门，只针对本任务已授权资产，不越权、不放大范围。",
		VerificationPlan: []string{
			"在授权范围内用该战利品对目标发起最小必要的复用/可达性验证",
			"命中则按现有流程登记 finding 并保留请求/响应等证据",
			"越出 URLInScope 或命中资产拦截立即停止",
		},
		CompletionCriteria: []string{"确认可复用/可达并留证，或排除该方向并说明依据"},
		AssetIDs:           []json.RawMessage{json.RawMessage(strconv.FormatInt(c.TargetAssetID, 10))},
		Priority:           priority,
	}
}

func (t *ToolSet) dispatchLootPivots() actool.Tool {
	return writeTool("dispatch_loot_pivots",
		"把本任务已留存的战利品派发为授权范围内的纵深验证意图(写入 frontier)：对每条凭据在【同任务已授权资产】上生成一个凭据复用/纵深验证方向，严格复用现有资产闸门与 URLInScope，不越权、不放大范围、保留证据。重复的(战利品,资产)自动去重。候选目标仅来自本任务自有资产。",
		lootPivotSchema(),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if !lootPivotEnabled() {
				return actool.Errorf("任务战利品攻击链派发已关闭"), nil
			}
			var args struct {
				LootID int64 `json:"loot_id"`
				Max    int   `json:"max"`
			}
			if len(raw) > 0 {
				_ = json.Unmarshal(raw, &args)
			}
			taskID := t.taskID
			if taskID <= 0 {
				taskID = RunInfoFrom(ctx).TaskID
			}
			if taskID <= 0 {
				return actool.Errorf("攻击链派发需要当前任务上下文"), nil
			}
			max := args.Max
			if max <= 0 {
				max = 20
			}
			if max > 50 {
				max = 50
			}
			cands, err := LootPivotDerive(ctx, taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			existing, err := LootPivotExisting(ctx, taskID)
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
				if args.LootID > 0 && c.LootID != args.LootID {
					continue
				}
				key := fmt.Sprintf("%d:%d", c.LootID, c.TargetAssetID)
				if existing[key] {
					skipped++
					continue
				}
				intentID, err := t.addOneIntent(pivotIntentItem(c))
				if err != nil {
					if len(failures) < 5 {
						failures = append(failures, fmt.Sprintf("战利品#%d→资产#%d：%s", c.LootID, c.TargetAssetID, err.Error()))
					}
					continue
				}
				if _, err := LootPivotRecord(ctx, taskID, c.LootID, c.TargetAssetID, intentID, c.PivotKind, t.worker); err != nil {
					failures = append(failures, fmt.Sprintf("记录 pivot 失败 战利品#%d：%s", c.LootID, err.Error()))
				}
				existing[key] = true
				created++
			}
			msg := fmt.Sprintf("已派发 %d 条授权范围内纵深验证意图，跳过 %d 条(已存在)", created, skipped)
			if len(failures) > 0 {
				msg += "；未派发：\n - " + strings.Join(failures, "\n - ")
			}
			return actool.Text(msg), nil
		})
}
