"use client";

import * as React from "react";
import Link from "next/link";
import { ChevronDownIcon, ChevronUpIcon } from "lucide-react";
import { toast } from "sonner";
import { Badge } from "@/components/ui/badge";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import { TaskWorkflowStatus } from "@/components/task-workflow-status";
import { TaskExecutors } from "@/components/task-executors";

type Executor = "agent" | "native" | "claude_sdk";
type DelegationData = Awaited<ReturnType<typeof api.agentDelegations>>;
const states: Record<string, string> = {
  queued: "等待执行",
  running: "执行中",
  completed: "已完成",
  failed: "失败",
  cancelled: "已取消",
  interrupted: "已中断",
};

export function AgentDelegationsPanel({
  conversationId,
  running,
  onReadonly,
  onSelectConversation,
}: {
  conversationId: number;
  running: boolean;
  onReadonly: (readonly: boolean) => void;
  onSelectConversation?: (id: number) => void;
}) {
  const handleConversationLink = React.useCallback(
    (e: React.MouseEvent<HTMLAnchorElement>, targetId: number) => {
      if (!onSelectConversation) return;
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
      e.preventDefault();
      onSelectConversation(targetId);
    },
    [onSelectConversation],
  );
  const [data, setData] = React.useState<DelegationData | null>(null);
  const [saving, setSaving] = React.useState(false);
  const [collapsed, setCollapsed] = React.useState(false);
  React.useEffect(() => {
    if (typeof window !== "undefined" && window.innerWidth < 768) {
      setCollapsed(true);
    }
  }, []);
  const runningRef = React.useRef(running);
  runningRef.current = running;
  React.useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let sig = "";
    function schedule() {
      if (!active || document.hidden) return;
      clearTimeout(timer);
      timer = setTimeout(() => void refresh(), runningRef.current ? 3000 : 12000);
    }
    async function refresh() {
      if (!active || document.hidden) return;
      try {
        const next = await api.agentDelegations(conversationId);
        if (active) {
          const nextSig = JSON.stringify(next);
          if (nextSig !== sig) {
            sig = nextSig;
            setData(next);
          }
          onReadonly(!!next.parent);
        }
      } catch {
        /* The transcript remains usable during a transient status failure. */
      } finally {
        schedule();
      }
    }
    const onVisibility = () => {
      if (document.hidden) clearTimeout(timer);
      else void refresh();
    };
    document.addEventListener("visibilitychange", onVisibility);
    void refresh();
    return () => {
      active = false;
      document.removeEventListener("visibilitychange", onVisibility);
      clearTimeout(timer);
    };
  }, [conversationId, onReadonly]);
  if (!data) return null;
  if (data.parent)
    return (
      <div className="border-b bg-muted/30 px-4 py-2 text-muted-foreground text-xs">
        这是委派执行记录。{data.parent.state === "queued" ? "正在排队，等待子 Agent 执行名额。" : ""}
        {data.parent.requested_by_intent_id
          ? `由${data.parent.requested_by_agent === "pentest" ? "渗透执行 Agent" : "执行 Agent"}的意图 #${data.parent.requested_by_intent_id} 发起，结果回传总控与原执行者。`
          : ""}
        <Link
          className="ml-2 text-primary hover:underline"
          href={`/chat?c=${data.parent.parent_conversation_id}`}
          onClick={(e) => handleConversationLink(e, data.parent!.parent_conversation_id)}
        >
          返回父会话继续协作
        </Link>
      </div>
    );
  if (!data.can_delegate && data.items.length === 0 && !data.tasks?.length) return null;
  async function choose(value: Executor) {
    setSaving(true);
    try {
      await api.setDelegationExecutor(conversationId, value);
      setData((current) => (current ? { ...current, executor: value } : current));
      toast.success("下游执行器已保存，下次委派生效");
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setSaving(false);
    }
  }
  async function chooseMode(mode: "collaborative" | "single") {
    setSaving(true);
    try {
      const saved = await api.setTaskMode(conversationId, mode);
      setData((current) => (current ? { ...current, task_mode: mode, task_workers: saved.task_workers } : current));
      toast.success("后续新任务的执行模式已保存");
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setSaving(false);
    }
  }
  async function chooseWorkers(workers: number) {
    setSaving(true);
    try {
      const saved = await api.setTaskMode(conversationId, data?.task_mode ?? "collaborative", workers);
      setData(current => current ? {...current, task_workers: saved.task_workers} : current);
      toast.success("已保存新任务执行并发；已有任务保持原并发");
    } catch (error) { toast.error((error as Error).message); } finally { setSaving(false); }
  }
  const runningCount = data.items.filter((item) => item.state === "running").length;
  const queuedCount = data.items.filter((item) => item.state === "queued").length;
  const pendingCollectCount = data.items.filter((item) => !["running", "queued"].includes(item.state) && !item.delivered).length;
  const taskCount = data.tasks?.length ?? 0;
  return (
    <div className="shrink-0 border-b bg-muted/20 px-3 py-1.5 sm:px-4 sm:py-2">
      <div className="flex min-w-0 items-center justify-between gap-2">
        <button
          type="button"
          onClick={() => setCollapsed((v) => !v)}
          className="flex min-w-0 flex-1 items-center gap-1.5 text-left"
          aria-expanded={!collapsed}
        >
          <span className="shrink-0 font-medium text-xs">Agent 协作</span>
          <span className="min-w-0 truncate text-[11px] text-muted-foreground">
            {data.task_mode === "single" ? "单体执行" : "协作执行"}
            {taskCount > 0 ? ` · 任务 ${taskCount}` : ""}
            {runningCount > 0 ? ` · 执行 ${runningCount}` : ""}
            {queuedCount > 0 ? ` · 排队 ${queuedCount}` : ""}
            {pendingCollectCount > 0 ? ` · 待收取 ${pendingCollectCount}` : ""}
            {!taskCount && !runningCount && !queuedCount && !pendingCollectCount && data.items.length > 0
              ? ` · 委派 ${data.items.length}`
              : ""}
          </span>
        </button>
        <button
          type="button"
          onClick={() => setCollapsed((v) => !v)}
          className="inline-flex shrink-0 items-center gap-0.5 rounded px-1.5 py-0.5 text-[11px] text-muted-foreground hover:bg-muted hover:text-foreground"
          aria-label={collapsed ? "展开 Agent 协作面板" : "收起 Agent 协作面板"}
        >
          <span>{collapsed ? "展开" : "收起"}</span>
          {collapsed ? <ChevronDownIcon className="size-3.5" /> : <ChevronUpIcon className="size-3.5" />}
        </button>
      </div>
      {!collapsed && (
        <div className="mt-2 max-h-[26dvh] overflow-y-auto sm:max-h-none sm:overflow-visible">
          <div className="flex flex-wrap items-center gap-2">
        {data.can_delegate ? (
          <Select
            value={data.task_mode ?? "collaborative"}
            disabled={running || saving}
            onValueChange={(value) => void chooseMode(value as "collaborative" | "single")}
          >
            <SelectTrigger className="h-7 w-full sm:w-56" aria-label="后续新任务的执行模式">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="collaborative">新任务：协作执行（推荐）</SelectItem>
              <SelectItem value="single">新任务：单体执行</SelectItem>
            </SelectContent>
          </Select>
        ) : null}
        {data.can_delegate ? (
          <Select
            value={data.executor ?? "agent"}
            disabled={running || saving}
            onValueChange={(value) => void choose(value as Executor)}
          >
            <SelectTrigger className="h-7 w-full sm:w-56" aria-label="下游执行器">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="agent">按子 Agent 配置选择</SelectItem>
              <SelectItem value="native">自研 Agent（原生执行器）</SelectItem>
              <SelectItem value="claude_sdk">Claude Agent SDK（官方）</SelectItem>
            </SelectContent>
          </Select>
        ) : null}
        <span className="text-muted-foreground text-xs">
          全局 {data.concurrency?.global_limit ?? 4}、本会话 {data.concurrency?.per_controller_limit ?? 2}{" "}
          个助手并发；结果由总控收取。
        </span>
        {data.can_delegate ? <Select value={String(data.task_workers ?? 0)} disabled={running || saving || data.task_mode === "single"} onValueChange={value => void chooseWorkers(Number(value))}>
          <SelectTrigger className="h-7 w-full sm:w-48" aria-label="后续新任务的执行并发"><SelectValue /></SelectTrigger>
          <SelectContent>{[0, 1, 2, 3, 4, 8, ...(![0, 1, 2, 3, 4, 8].includes(data.task_workers ?? 0) ? [data.task_workers] : [])].map(n => <SelectItem key={n} value={String(n)}>{n === 0 ? "新任务：按角色默认并发" : `新任务：${n} 个执行槽`}</SelectItem>)}</SelectContent>
        </Select> : null}
      </div>
      {data.items.length ? (
        <p className="mt-1 text-muted-foreground text-xs">
          执行 {runningCount} · 排队 {queuedCount} · 待收取 {pendingCollectCount} · 历史累计 {data.items.length}
        </p>
      ) : null}
      {data.tasks?.length ? (
        <div className="mt-2 grid min-w-0 gap-2 text-xs">
          {data.tasks.map((task) => (
            <div key={task.task_id} className="min-w-0 overflow-hidden rounded-lg border bg-background px-3 py-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="min-w-0 break-words font-medium">
                  正式任务 #{task.task_id} · {task.name}
                </span>
                <Badge variant="outline">
                  {task.execution_agent === "pentest" && task.executor_analysis_enabled
                    ? "渗透执行与分派"
                    : ({
                        worker: "规划与执行",
                        pentest: "单体执行",
                        js_analyst: "JS 分析",
                        component_analyst: "组件分析",
                        auth_logic_tester: "鉴权逻辑测试",
                        injection_tester: "注入与命令测试",
                        client_xss_tester: "前端 XSS 测试",
                        asset_mapper: "资产测绘",
                        retester: "独立复核",
                        reporter: "报告生成",
                      }[task.execution_agent] ?? task.execution_agent)}
                </Badge>
                <span>
                  {task.queued
                    ? "排队中"
                    : task.paused
                      ? "已暂停"
                      : task.status === "done"
                        ? "执行已结束"
                        : task.status === "running"
                          ? "执行中"
                          : task.status}
                </span>
                <Link
                  className="ml-auto text-primary hover:underline"
                  href={`/function/tasks/detail?id=${encodeURIComponent(task.task_id)}`}
                >
                  查看任务
                </Link>
              </div>
              <p className="mt-1 text-muted-foreground">
                流量 {task.traffic_count} 条 · 验收：
                {task.review_verdict === "accepted"
                  ? task.collected
                    ? "已通过并收取"
                    : "已记录，等待收取"
                  : task.review_verdict === "incomplete"
                    ? "需修正"
                    : task.review_verdict === "blocked"
                      ? "存在阻塞"
                      : "待验收"}
              </p>
              {task.review_note ? <p className="mt-1 break-words">{task.review_note}</p> : null}
              {task.execution ? <TaskExecutors execution={task.execution} /> : null}
              {task.workflow ? <TaskWorkflowStatus taskId={task.task_id} workflow={task.workflow} /> : null}
            </div>
          ))}
        </div>
      ) : null}
      {data.items.length > 0 ? (
        <details
          className="mt-2 text-xs"
          open={data.items.some((item) => item.state === "running" || item.state === "queued") || undefined}
        >
          <summary className="cursor-pointer text-muted-foreground">委派记录（{data.items.length}）</summary>
          <div className="mt-2 grid max-h-64 gap-2 overflow-auto">
            {data.items.map((item) => (
              <div key={item.id} className="rounded-lg border bg-background px-3 py-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-medium">
                    #{item.id} {item.agent_name}
                  </span>
                  <Badge variant="outline">{item.executor === "claude_sdk" ? "Claude SDK" : "自研"}</Badge>
                  <span>{states[item.state] ?? item.state}</span>
                  <Link
                    className="ml-auto text-primary hover:underline"
                    href={`/chat?c=${item.child_conversation_id}`}
                    onClick={(e) => handleConversationLink(e, item.child_conversation_id)}
                  >
                    查看执行
                  </Link>
                </div>
                {item.requested_by_intent_id ? (
                  <p className="mt-1 text-muted-foreground">
                    来源：{item.requested_by_agent === "pentest" ? "渗透执行 Agent" : "执行 Agent"} · 意图 #
                    {item.requested_by_intent_id}；Auto {item.delivered ? "已收取" : "待收取"}，原执行者
                    {item.executor_collected ? "已读取" : "待读取"}。
                  </p>
                ) : null}
                {item.error ? <p className="mt-1 break-words text-destructive">{item.error}</p> : null}
                {item.artifacts?.map((artifact) => (
                  <code key={artifact.path} className="mt-1 block break-all text-muted-foreground">
                    产物：{artifact.path}
                  </code>
                ))}
                {item.result ? (
                  <details className="mt-1">
                    <summary className="cursor-pointer">查看返回结果</summary>
                    <pre className="mt-1 whitespace-pre-wrap break-words text-muted-foreground">{item.result}</pre>
                  </details>
                ) : null}
              </div>
            ))}
          </div>
        </details>
      ) : null}
        </div>
      )}
    </div>
  );
}
