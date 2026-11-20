package cliapp

import (
	"context"
	"xbai/permission"
	"xbai/tool"
)

func (a *App) planHandler(f *flags) permission.PlanApprover {
	if a.HostRuntime.PlanApprove != nil {
		return a.HostRuntime.PlanApprove
	}
	ask := a.questionHandler(f)
	if ask == nil {
		return nil
	}
	return func(ctx context.Context, plan string) (bool, error) {
		answer, err := ask(ctx, tool.Question{Header: "执行计划审批", Text: "批准后将离开只读规划；目标范围和操作审批仍然有效。\n\n" + plan, Options: []tool.QuestionOption{{Label: "批准执行"}, {Label: "继续规划"}}})
		if err != nil {
			return false, err
		}
		return len(answer.Selected) == 1 && answer.Selected[0] == "批准执行", nil
	}
}
func (a *App) skillGates(st *state) map[string][]string {
	out := map[string][]string{}
	if st.skills != nil {
		for name, keys := range st.skills.ToolGates(st.mcpToolNames) {
			out[name] = append([]string(nil), keys...)
		}
	}
	for name, keys := range st.cfg.Runtime.SkillToolGates {
		out[name] = append([]string(nil), keys...)
	}
	for name, keys := range a.HostRuntime.SkillToolGates {
		out[name] = append([]string(nil), keys...)
	}
	return out
}
