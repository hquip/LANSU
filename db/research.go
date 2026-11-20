package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

type ResearchPayload struct {
	Title            string         `json:"title"`
	State            string         `json:"state"`
	Purpose          string         `json:"purpose,omitempty"`
	Actors           []string       `json:"actors,omitempty"`
	NormalFlow       []string       `json:"normal_flow,omitempty"`
	Constraints      []string       `json:"constraints,omitempty"`
	Sources          []string       `json:"sources,omitempty"`
	FeatureID        int64          `json:"feature_id,omitempty"`
	IntentID         int64          `json:"intent_id,omitempty"`
	FindingID        int64          `json:"finding_id,omitempty"`
	FactIDs          []int64        `json:"fact_ids,omitempty"`
	Hypothesis       string         `json:"hypothesis,omitempty"`
	Expected         string         `json:"expected,omitempty"`
	Observed         string         `json:"observed,omitempty"`
	Unknowns         []string       `json:"unknowns,omitempty"`
	Blocker          string         `json:"blocker,omitempty"`
	ResumeCondition  string         `json:"resume_condition,omitempty"`
	NextAction       string         `json:"next_action,omitempty"`
	Steps            []ResearchStep `json:"steps,omitempty"`
	Action           string         `json:"action,omitempty"`
	Destination      string         `json:"destination,omitempty"`
	SideEffect       string         `json:"side_effect,omitempty"`
	RollbackPlan     string         `json:"rollback_plan,omitempty"`
	CleanupStatus    string         `json:"cleanup_status,omitempty"`
	RemainingBilling string         `json:"remaining_billing,omitempty"`
	CommandIDs       []int64        `json:"command_ids,omitempty"`
	CleanupDueAt     *time.Time     `json:"cleanup_due_at,omitempty"`
}
type ResearchStep struct {
	CaseID   int64  `json:"case_id"`
	Provides string `json:"provides"`
	Consumer string `json:"consumer"`
}
type ResearchItem struct {
	ID                int64           `json:"id"`
	TaskID            int64           `json:"task_id"`
	Kind              string          `json:"kind"`
	Key               string          `json:"key"`
	Version           int64           `json:"version"`
	Payload           ResearchPayload `json:"payload"`
	VerificationState string          `json:"verification_state,omitempty"`
	VerifiedSteps     int             `json:"verified_steps,omitempty"`
	TotalSteps        int             `json:"total_steps,omitempty"`
	UpdatedAt         time.Time       `json:"updated_at"`
}

var researchKey = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$`)

func ValidResearchKind(kind string) bool {
	return kind == "feature" || kind == "case" || kind == "chain" || kind == "service_change"
}
func validateResearchPayload(kind, key string, value ResearchPayload) error {
	if !ValidResearchKind(kind) || !researchKey.MatchString(key) {
		return errors.New("研究类型或稳定 key 无效")
	}
	if kind != "case" && value.FindingID > 0 {
		return errors.New("只有 case 可以关联 finding_id；链路本身没有漏洞确认状态")
	}
	if kind != "chain" && len(value.Steps) > 0 {
		return errors.New("steps 仅用于链路")
	}
	if strings.TrimSpace(value.Title) == "" {
		return errors.New("title 必填")
	}
	states := "|open|testing|blocked|reviewed|closed|"
	if kind == "chain" {
		states = "|hypothetical|testing|blocked|reviewed|retracted|"
	}
	if kind == "service_change" {
		if value.State == "closed" && (value.CleanupStatus != "closed" || value.RemainingBilling != "no") {
			return errors.New("关闭变更必须确认清理完成并且没有剩余计费")
		}
		states = "|planned|applied|unknown|blocked|restored|closed|"
	}
	if !strings.Contains(states, "|"+value.State+"|") {
		return errors.New("状态无效；技能不能自行声明漏洞或整条利用链已证实")
	}
	if value.State == "blocked" && (strings.TrimSpace(value.Blocker) == "" || strings.TrimSpace(value.ResumeCondition) == "") {
		return errors.New("受阻项须写明 blocker 和 resume_condition")
	}
	if kind == "feature" && (strings.TrimSpace(value.Purpose) == "" || len(value.NormalFlow) == 0) {
		return errors.New("功能须记录业务目的与正常流程")
	}
	if kind == "case" && (value.FeatureID <= 0 || strings.TrimSpace(value.Hypothesis) == "" || strings.TrimSpace(value.Expected) == "") {
		return errors.New("case 须关联功能并记录假设与正常预期")
	}
	if (kind == "case" && (value.State == "closed" || value.State == "reviewed")) || (kind == "chain" && (value.State == "reviewed" || value.State == "retracted")) {
		if strings.TrimSpace(value.Observed) == "" {
			return errors.New("结清或撤回研究分支需记录实际结果或明确理由，不能空白关闭")
		}
		if value.State != "retracted" && len(value.Unknowns) > 0 {
			return errors.New("仍有已登记未知问题，请继续验证或在未结清单中明确暂缓")
		}
	}
	if kind == "chain" {
		if len(value.Steps) < 2 || len(value.Steps) > 20 {
			return errors.New("链路需要 2..20 个已存在 case")
		}
		seen := map[int64]bool{}
		for _, step := range value.Steps {
			if step.CaseID <= 0 || seen[step.CaseID] || step.Provides == "" || step.Consumer == "" {
				return errors.New("链路步骤重复或缺少输入/消费者")
			}
			seen[step.CaseID] = true
		}
	}
	if kind == "service_change" {
		if value.Action == "" || value.Destination == "" || value.SideEffect == "" || value.RollbackPlan == "" {
			return errors.New("业务变更须记录动作、对象、副作用与恢复计划")
		}
		if value.State == "applied" || value.State == "restored" || value.State == "closed" {
			if len(value.CommandIDs) == 0 || value.Observed == "" {
				return errors.New("终态需引用实际执行记录并说明观察结果")
			}
		}
	}
	body, _ := json.Marshal(value)
	if len(body) > 65536 || len(value.FactIDs) > 32 || len(value.CommandIDs) > 16 || len(value.Unknowns) > 50 {
		return errors.New("研究记录超出大小预算")
	}
	return nil
}
func (d *DB) SaveResearchItem(ctx context.Context, taskID int64, kind, key string, version int64, value ResearchPayload) (ResearchItem, error) {
	var result ResearchItem
	if err := validateResearchPayload(kind, key, value); err != nil {
		return result, err
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	if err = LockTaskEvidenceTx(tx, taskID); err != nil {
		return result, err
	}
	var expID int64
	var taskStatus string
	if err = tx.QueryRowContext(ctx, "SELECT exploration_id,status FROM tasks WHERE id=$1", taskID).Scan(&expID, &taskStatus); err != nil {
		return result, err
	}
	if IsTerminal(taskStatus) && kind != "feature" && value.State != "closed" && value.State != "reviewed" && value.State != "retracted" {
		return result, errors.New("任务已结束，请先恢复任务再新增或更新未结研究事项")
	}
	checkResearch := func(id int64, expected string) error {
		var ok bool
		err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM research_items WHERE id=$1 AND task_id=$2 AND kind=$3)", id, taskID, expected).Scan(&ok)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("研究引用不属于当前任务或类型不符")
		}
		return nil
	}
	if value.FeatureID > 0 {
		if err = checkResearch(value.FeatureID, "feature"); err != nil {
			return result, err
		}
	}
	if value.IntentID > 0 {
		var ok bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent')", value.IntentID, expID).Scan(&ok); err != nil || !ok {
			return result, errors.New("intent_id 必须属于当前任务")
		}
	}
	for _, id := range value.FactIDs {
		var ok bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='fact')", id, expID).Scan(&ok); err != nil || !ok {
			return result, errors.New("fact_ids 必须引用当前任务的事实")
		}
	}
	if value.FindingID > 0 {
		var ok bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1 AND task_id=$2)", value.FindingID, taskID).Scan(&ok); err != nil || !ok {
			return result, errors.New("finding_id 必须属于当前任务")
		}
	}
	for _, step := range value.Steps {
		if err = checkResearch(step.CaseID, "case"); err != nil {
			return result, err
		}
	}
	for _, id := range value.CommandIDs {
		var ok bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM activity u JOIN activity r ON r.exploration_id=u.exploration_id AND r.worker IS NOT DISTINCT FROM u.worker AND r.tool_use_id=u.tool_use_id AND r.kind='tool_result' AND r.id>u.id WHERE u.id=$1 AND u.exploration_id=$2 AND u.kind='tool_use' AND u.tool_use_id<>'' AND NOT r.is_error)`, id, expID).Scan(&ok); err != nil || !ok {
			return result, errors.New("变更终态须引用本任务真实且成功返回的执行记录；结果仍需核对业务终态")
		}
	}
	raw, _ := json.Marshal(value)
	query := `INSERT INTO research_items(task_id,kind,item_key,payload) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING RETURNING id,version,updated_at`
	if version == 0 {
		err = tx.QueryRowContext(ctx, query, taskID, kind, key, string(raw)).Scan(&result.ID, &result.Version, &result.UpdatedAt)
	} else {
		err = tx.QueryRowContext(ctx, `UPDATE research_items SET payload=$4,version=version+1,updated_at=now() WHERE task_id=$1 AND kind=$2 AND item_key=$3 AND version=$5 RETURNING id,version,updated_at`, taskID, kind, key, string(raw), version).Scan(&result.ID, &result.Version, &result.UpdatedAt)
	}
	if err != nil {
		return result, fmt.Errorf("记录不存在或版本冲突，请先读取最新记录: %w", err)
	}
	result.TaskID = taskID
	result.Kind = kind
	result.Key = key
	result.Payload = value
	if err = tx.Commit(); err != nil {
		return result, err
	}
	return d.ResearchItem(ctx, taskID, result.ID)
}
func (d *DB) ResearchItem(ctx context.Context, taskID, id int64) (ResearchItem, error) {
	var result ResearchItem
	var raw []byte
	err := d.QueryRowContext(ctx, "SELECT id,task_id,kind,item_key,version,payload,updated_at FROM research_items WHERE task_id=$1 AND id=$2", taskID, id).Scan(&result.ID, &result.TaskID, &result.Kind, &result.Key, &result.Version, &raw, &result.UpdatedAt)
	if err != nil {
		return result, err
	}
	if err = json.Unmarshal(raw, &result.Payload); err != nil {
		return result, err
	}
	if result.Payload.FindingID > 0 {
		err = d.QueryRowContext(ctx, "SELECT verification_state FROM findings WHERE id=$1 AND task_id=$2", result.Payload.FindingID, taskID).Scan(&result.VerificationState)
		if err != nil {
			result.VerificationState = "unavailable"
		}
	}
	if result.Kind == "chain" {
		result.TotalSteps = len(result.Payload.Steps)
		for _, step := range result.Payload.Steps {
			var verified bool
			err = d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM research_items i JOIN findings f ON f.id=(i.payload->>'finding_id')::bigint AND f.task_id=i.task_id WHERE i.id=$1 AND i.task_id=$2 AND i.kind='case' AND f.verification_state='confirmed')`, step.CaseID, taskID).Scan(&verified)
			if err != nil {
				return result, err
			}
			if verified {
				result.VerifiedSteps++
			}
		}
	}
	return result, nil
}
func (d *DB) ListResearchItems(ctx context.Context, taskID int64, kind string, offset, limit int) ([]ResearchItem, int, error) {
	if kind != "" && !ValidResearchKind(kind) {
		return nil, 0, errors.New("无效研究类型")
	}
	if offset < 0 || limit < 1 || limit > 100 {
		return nil, 0, errors.New("分页范围无效")
	}
	var count int
	if err := d.QueryRowContext(ctx, "SELECT count(*) FROM research_items WHERE task_id=$1 AND ($2='' OR kind=$2)", taskID, kind).Scan(&count); err != nil {
		return nil, 0, err
	}
	rows, err := d.QueryContext(ctx, "SELECT id FROM research_items WHERE task_id=$1 AND ($2='' OR kind=$2) ORDER BY CASE WHEN payload->>'state'='blocked' THEN 0 ELSE 1 END,updated_at DESC,id DESC LIMIT $3 OFFSET $4", taskID, kind, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	ids := []int64{}
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return nil, 0, err
		}
		ids = append(ids, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, 0, err
	}
	out := []ResearchItem{}
	for _, id := range ids {
		item, err := d.ResearchItem(ctx, taskID, id)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, item)
	}
	return out, count, nil
}
