export type TaskExecution = {
  task_id: string;
  agent_key: string;
  status: string;
  configured: number;
  running: number;
  pending: number;
  waiting_dependencies?: number;
  slots: Array<{name: string; state: string; intent_id?: number}>;
};

export const executionRoles: Record<string, string> = {
  pentest: "渗透执行 Agent", worker: "任务执行 Agent", js_analyst: "JS 分析 Agent", component_analyst: "组件分析 Agent",
};
export const executionStates: Record<string, string> = {
  running: "执行中", stopping: "正在收尾", idle: "等待可领取意图", preparing: "准备/规划中", queued: "等待任务名额", paused: "已暂停", stopped: "已结束", unavailable: "模型不可用",
};

export function executionTaskHref(task: string, intent?: number) {
  return `/function/tasks/detail?id=${encodeURIComponent(task)}${intent ? `&session=intent:${intent}` : ""}`;
}
