"use client";
import Link from "next/link";
import { useState } from "react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import type { TaskWorkflowView } from "@/lib/task-workflow";
import { Button } from "@/components/ui/button";

const kinds: Record<string, string> = {
  assets: "资产梳理",
  reproduce: "漏洞复现",
  retest: "修复后复测",
  report: "漏洞报告",
};
const states: Record<string, string> = {
  queued: "等待前置/名额",
  running: "执行中",
  completed: "已交付",
  blocked: "受阻，需处理",
  failed: "失败",
  cancelled: "已取消",
  stopping: "正在停止",
  state_unconfirmed: "结束状态待确认",
  interrupted: "中断，未自动重跑",
};
export function TaskWorkflowStatus({ taskId, workflow }: { taskId: string; workflow: TaskWorkflowView }) {
  const [pending, setPending] = useState<string | null>(null);
  async function control(step: number, action: "retry" | "cancel") {
    setPending(`${step}:${action}`);
    try {
      const requestKey = globalThis.crypto?.randomUUID?.() ?? `ui-${step}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
      await api.controlTaskWorkflowStep(taskId, step, action, action === "retry" ? requestKey : undefined);
      toast.success(action === "retry" ? "已创建关联的新轮次" : "已提交停止请求");
    } catch (e) { toast.error((e as Error).message); } finally { setPending(null); }
  }
  async function probe() {
    setPending("probe");
    try { await api.probeTaskWorkflow(taskId); toast.success("正在检测模型和工具连接，结果将自动刷新"); }
    catch (e) { toast.error((e as Error).message); } finally { setPending(null); }
  }
  const duration = (ms: number | null | undefined) => ms == null ? "—" : `${(ms / 1000).toFixed(1)}秒`;
  const roles: Record<string, string> = {pentest:"渗透执行",asset_mapper:"资产梳理",js_analyst:"JS分析",component_analyst:"组件分析",retester:"复现/复核",reporter:"报告",review_assistant:"任务验收"};
  const probes: Record<string,string> = {ready:"可调用",failed:"调用失败",checking:"检测中",unverified:"未检测",unconfigured:"未配置"};
  if (!workflow.enabled) return null;
  return (
    <div className="mt-2 space-y-2 border-t pt-2 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium">全链路进度</span>
        <span className="text-muted-foreground">分析 → 复现 → 证据复核 → 报告/验收 → 交付</span>
        <Button className="h-6 px-2 text-xs" variant="outline" disabled={!!pending || workflow.preflight_running} onClick={() => void probe()}>
          {workflow.preflight_running ? "检测中…" : "检测运行条件"}
        </Button>
        {workflow.summary_available || workflow.summary ? (
          <Button
            className="ml-auto h-6 px-2 text-xs"
            variant="outline"
            onClick={() => void api.downloadTaskWorkflowSummary(taskId).catch((e) => toast.error((e as Error).message))}
          >
            下载任务总结
          </Button>
        ) : null}
      </div>
      {workflow.auth_waiting > 0 ? (
        <p className="text-amber-700">等待人工认证：{workflow.auth_waiting} 项，请处理认证卡片。</p>
      ) : null}
      {workflow.queue_fault || workflow.queue_blocked_reason ? (
        <p role="status" className="text-amber-700">
          {workflow.queue_fault?.reason ?? workflow.queue_blocked_reason}
          {workflow.queue_fault?.task_id ? ` · 任务 #${workflow.queue_fault.task_id}` : ""}
          {workflow.queue_fault?.step_id ? ` · 步骤 #${workflow.queue_fault.step_id}` : ""}
          {workflow.queue_fault ? ` · ${new Date(workflow.queue_fault.at).toLocaleString()}` : ""}
        </p>
      ) : null}
      {workflow.capabilities?.some((c) => !c.configuration_ready) ? (
        <p className="text-amber-700">
          执行条件缺失：
          {workflow.capabilities
            .filter((c) => !c.configuration_ready)
            .map((c) => `${roles[c.agent_key] ?? c.agent_key}：${[!c.enabled && "未启用",!c.model_configured && "模型未配置",!c.runtime_ready && "执行环境未就绪",c.missing_tools.length > 0 && `缺少工具 ${c.missing_tools.join("、")}`,c.missing_skills.length > 0 && `缺少技能 ${c.missing_skills.join("、")}`].filter(Boolean).join("，")}`)
            .join("；")}
          。请在 Agent/工具配置页检查，流程会保留受阻原因。
        </p>
      ) : null}
      <details className="text-muted-foreground">
        <summary className="cursor-pointer">各角色运行条件与最近连接检测</summary>
        <div className="mt-1 space-y-1">
          {workflow.capabilities?.map((c) => <p key={c.agent_key}>
            {roles[c.agent_key] ?? c.agent_key} · 配置{c.configuration_ready ? "齐全" : "有缺项"} · 模型直连{probes[c.model_probe.state] ?? c.model_probe.state}
            {c.model_probe.state === "ready" ? `（${duration(c.model_probe.duration_ms)}）` : ""}
            {c.executor === "claude_sdk" ? ` · SDK ${c.runtime_ready ? "文件已检查" : "配置或文件有缺项"}，实际运行${probes[c.runtime_probe?.state ?? "unverified"]}` : ""}
            {c.mcps.map((m) => ` · ${m.name} ${m.enabled ? probes[m.probe.state] ?? m.probe.state : "未启用"}`).join("")}
          </p>)}
          <p>连接检测只请求模型简短回复和工具列表。检测结果有时效，不代表已完成目标操作。</p>
        </div>
      </details>
      {workflow.pending_evidence_reviews > 0 ? (
        <p className="text-muted-foreground">独立证据复核进行中：{workflow.pending_evidence_reviews} 项；尚未确认。</p>
      ) : null}
      <div className="grid gap-1 sm:grid-cols-2">
        {["js_analyst", "component_analyst"].filter(role => !workflow.analyses?.some(a => a.agent === role)).map(role => <div key={`not-dispatched-${role}`} className="rounded border border-dashed px-2 py-1 text-muted-foreground">{roles[role]} · 未派发</div>)}
        {workflow.analyses?.map((a) => (
          <div key={`analysis-${a.id}`} className="rounded border px-2 py-1">
            {a.agent === "js_analyst" ? "JS分析" : "组件分析"} #{a.id} · {states[a.state] ?? a.state} · Auto{" "}
            {a.auto_collected ? "已收取" : "待收取"}
            {a.requested_by_intent_id ? ` / 执行者${a.executor_collected ? "已读取" : "待读取"}` : ""}
            {(a.recipients?.length ?? 0)>1 ? ` · 共用分析：${a.recipients?.filter(r=>r.collected).length}/${a.recipients?.length} 个执行意图已读取` : ""}
          </div>
        ))}
        {workflow.steps.map((s) => (
          <div key={s.id} className="rounded border px-2 py-1">
            <span>
              {kinds[s.kind] ?? s.kind} #{s.id} · {s.state === "running" && !s.started_at ? "等待执行名额" : states[s.state] ?? s.state}
              {s.retry_of ? ` · 重试自 #${s.retry_of}` : ""}
            </span>
            {s.can_retry ? <Button variant="outline" className="ml-2 h-6 px-2 text-xs" disabled={!!pending} onClick={() => void control(s.id,"retry")}>重试此步骤</Button> : null}
            {s.can_cancel ? <Button variant="outline" className="ml-2 h-6 px-2 text-xs" disabled={!!pending} onClick={() => void control(s.id,"cancel")}>取消步骤</Button> : null}
            <span className="text-muted-foreground">
              {" "}
              · Auto {s.auto_collected ? "已收取" : "待收取"}
              {s.requested_by_intent_id ? ` / 执行者${s.executor_collected ? "已读取" : "待读取"}` : ""}
            </span>
            {s.conversation_id ? (
              <Link className="ml-2 text-primary hover:underline" href={`/chat?c=${s.conversation_id}`}>
                过程
              </Link>
            ) : null}
            {s.reason ? <p className="mt-1 whitespace-pre-wrap text-amber-700">{s.reason}</p> : null}
            {s.timing ? <p className="mt-1 text-muted-foreground">排队 {duration(s.timing.queue_ms)} · 首响应 {duration(s.timing.first_response_ms)} · 工具累计 {duration(s.timing.tool_ms)} · 总耗时 {duration(s.timing.elapsed_ms)}</p> : null}
            {s.kind === "report" && s.state === "completed" && s.resource_id > 0 ? (
              <Link
                className="ml-2 text-primary hover:underline"
                href={`/function/findings/detail?id=${s.resource_id}`}
              >
                报告与下载
              </Link>
            ) : null}
          </div>
        ))}
      </div>
      {workflow.findings?.length ? (
        <p className="text-muted-foreground">
          漏洞/线索 {workflow.findings.length} 项；已确认{" "}
          {workflow.findings.filter((f) => f.state === "confirmed").length} 项；当前版本报告{" "}
          {workflow.findings.filter((f) => f.report_current).length} 份。
        </p>
      ) : null}
    </div>
  );
}
