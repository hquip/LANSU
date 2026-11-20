"use client";

import Link from "next/link";
import type { TaskExecution } from "@/lib/task-execution";
import { executionRoles, executionStates, executionTaskHref } from "@/lib/task-execution";
import type { Agent, Conversation } from "@/lib/types";

export function TaskExecutors({execution}: {execution: TaskExecution}) {
  return <div className="mt-2 space-y-1" aria-label={`${executionRoles[execution.agent_key] ?? execution.agent_key}执行槽`}>
    <p className="font-medium">{executionRoles[execution.agent_key] ?? execution.agent_key} · 并发 {execution.configured} · 正在执行 {execution.running} · 可领取 {execution.pending}{execution.waiting_dependencies ? ` · 等待前置 ${execution.waiting_dependencies}` : ""}</p>
    <div className="grid gap-1 sm:grid-cols-2">
      {execution.slots.map(slot => <Link key={slot.name} className="rounded border px-2 py-1 hover:bg-muted" href={executionTaskHref(execution.task_id, slot.intent_id)}>
        {slot.name} · {executionStates[slot.state] ?? slot.state}{slot.intent_id ? ` · 意图 #${slot.intent_id}` : ""}
      </Link>)}
    </div>
  </div>;
}

export function TaskExecutionRail({conversations, agents, agentFilter, onSelect}: {conversations: Conversation[]; agents: Agent[]; agentFilter: string | null; onSelect: (id: number) => void}) {
  const entries = conversations.flatMap(c => (c.executions ?? []).filter(e => !agentFilter || e.agent_key === agentFilter || c.agent_key === agentFilter).map(execution => ({conversation: c.id, execution})));
  if (!entries.length) return null;
  return <section aria-label="任务执行 Agent" className="mb-2 space-y-2 border-b pb-2">
    <p className="px-2 text-xs font-medium">任务执行 Agent</p>
    {entries.map(({conversation, execution}) => <div key={`${conversation}:${execution.task_id}`} className="rounded-lg border bg-muted/20 p-2 text-xs">
      <div className="flex items-start justify-between gap-1">
        <span className="font-medium">{executionRoles[execution.agent_key] ?? execution.agent_key}</span>
        <span className="shrink-0 tabular-nums">{execution.running}/{execution.configured}</span>
      </div>
      <p className="text-muted-foreground">任务 #{execution.task_id} · {execution.pending} 项可领取{execution.waiting_dependencies ? ` · ${execution.waiting_dependencies} 项等待前置` : ""}</p>
      <div className="mt-1 space-y-1">
        {execution.slots.map(slot => <Link key={slot.name} href={executionTaskHref(execution.task_id, slot.intent_id)} className="block rounded px-1 py-1 hover:bg-muted" title="打开任务执行过程">
          <span className={`mr-1 inline-block size-1.5 rounded-full ${slot.state === "running" ? "animate-pulse bg-primary" : "bg-muted-foreground/40"}`} />
          {slot.name} · {executionStates[slot.state] ?? slot.state}
          {slot.intent_id ? <span className="block pl-3 text-muted-foreground">意图 #{slot.intent_id}</span> : null}
        </Link>)}
      </div>
      <button type="button" className="mt-1 text-primary hover:underline" onClick={() => onSelect(conversation)}>返回 Auto 总控 #{conversation}</button>
    </div>)}
    <p className="px-2 text-[10px] text-muted-foreground">任务执行槽独立于聊天会话；执行助手的文件工作仍显示在对话列表。</p>
    <div className="space-y-1 px-2 text-[11px] text-muted-foreground" aria-label="协作助手状态">
      {[{key: "component_analyst", label: "组件分析"}, {key: "execution_assistant", label: "执行助手（代码/文件）"}].map(role => {
        const agent = agents.find(a => a.key === role.key);
        const active = conversations.filter(c => c.agent_key === role.key && c.running && c.run_state !== "queued").length;
        const queued = conversations.filter(c => c.agent_key === role.key && c.run_state === "queued").length;
        return <p key={role.key}>{role.label} · {!agent?.enabled ? "未启用" : active ? `${active} 个执行中` : queued ? `${queued} 个排队中` : "待分配"}</p>;
      })}
    </div>
  </section>;
}
