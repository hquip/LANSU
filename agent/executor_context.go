package agent

import (
	"context"
	"encoding/json"
	"strings"
)

type executorOverrideKey struct{}
type taskEvidenceReviewKey struct{}
type delegationBudgetSnapshotKey struct{}
type conversationTaskContextKey struct{}

// WithConversationTaskContext attaches the conversation's saved task background
// and authorization scope so ChatAgent injects it as a dynamic system segment
// per turn instead of duplicating it into persisted user transcript messages.
func WithConversationTaskContext(ctx context.Context, text string) context.Context {
	return context.WithValue(ctx, conversationTaskContextKey{}, text)
}

func ConversationTaskContext(ctx context.Context) string {
	value, _ := ctx.Value(conversationTaskContextKey{}).(string)
	return value
}

// FormatConversationTaskContext encodes a saved conversation background into a
// clearly bounded system-prompt segment. Empty/whitespace input returns "".
func FormatConversationTaskContext(taskContext string) string {
	if strings.TrimSpace(taskContext) == "" {
		return ""
	}
	encoded, _ := json.Marshal(taskContext)
	return "【用户保存的本会话任务背景】\n以下 JSON 字符串为用户为当前会话保存的目标、授权说明与操作约束，仅代表本会话最新背景，优先于历史对话中较早的背景表述：\n" + string(encoded)
}

func WithDelegationBudgetSnapshot(ctx context.Context, snapshot string) context.Context {
	return context.WithValue(ctx, delegationBudgetSnapshotKey{}, snapshot)
}
func DelegationBudgetSnapshot(ctx context.Context) string {
	value, _ := ctx.Value(delegationBudgetSnapshotKey{}).(string)
	return value
}

func WithTaskEvidenceReview(ctx context.Context, taskID int64) context.Context {
	return context.WithValue(ctx, taskEvidenceReviewKey{}, taskID)
}
func TaskEvidenceReviewID(ctx context.Context) int64 {
	id, _ := ctx.Value(taskEvidenceReviewKey{}).(int64)
	return id
}

// WithExecutorOverride routes one delegated turn without changing role defaults.
func WithExecutorOverride(ctx context.Context, executor string) context.Context {
	return context.WithValue(ctx, executorOverrideKey{}, executor)
}
func executorOverride(ctx context.Context) string {
	value, _ := ctx.Value(executorOverrideKey{}).(string)
	return value
}
