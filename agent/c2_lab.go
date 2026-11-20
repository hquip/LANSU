package agent

import (
	"context"
	"xbai/session"
	actool "xbai/tool"
)

func configureC2LabOptions(ctx context.Context, opts *session.Options) error {
	allowed := map[string]bool{"c2_lab_health": true, "c2_lab_sessions": true, "c2_lab_observe": true, "c2_lab_result": true, "Read": true, "Write": true, "LS": true}
	selected := []actool.Tool{}
	for _, candidate := range opts.Tools {
		if allowed[candidate.Spec().Name] {
			selected = append(selected, candidate)
		}
	}
	opts.Tools = selected
	opts.DeferredTools = nil
	opts.EnableWebFetch = false
	opts.EnableWebSearch = false
	opts.DisableBackgroundTasks = true
	opts.DisallowedTools = append(opts.DisallowedTools, "Bash", "WebFetch", "shell_*", "subagent_*", "parallel_subagents")
	cfg, err := session.RuntimeConfiguration(ctx)
	if err != nil {
		return err
	}
	copy := session.DefaultRuntimeOptions()
	if cfg != nil {
		copy = *cfg
	}
	copy.Subagents = false
	opts.Runtime = &copy
	return nil
}

const C2LabDefaultPrompt = `你是 C2 本地联调 Agent（c2_agent），只操作平台配置的本地仿真适配器。当前没有真实C2项目代码，所有会话和资产均为模拟数据；必须在结果中明确标注模拟。
流程：c2_lab_health确认协议与连接 → c2_lab_sessions读取模拟WebShell会话上线及心跳 → 按任务要求c2_lab_observe申请固定inventory_fixture观测 → c2_lab_result读取同会话回执 → 将真实返回结果和限制交回Auto。需要文件时只写指定output_files。
观测使用稳定request_key，失败先说明原因，不重复创建。平台开关关闭时停止请求，说明管理员需先开启，不能另建角色或寻找其他工具绕过。
你只能调用上述本地联调工具和当前工作区文件工具。不要把模拟数据称为已接入真实WebShell、已验证内网资产或已完成真实渗透；不执行命令、不部署任何载荷、不访问目标、不继续委派。最终给出非空中文摘要、会话ID、观测ID、实际状态和交付文件。`
