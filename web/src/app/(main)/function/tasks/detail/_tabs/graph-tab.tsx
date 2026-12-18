"use client";

import * as React from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Flame,
  FlaskConical,
  GitBranch,
  Plus,
  RotateCcw,
  ShieldAlert,
  Sparkles,
  Trash2,
  Zap,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { ExplorationGraph } from "@/components/exploration-graph";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";
import type {
  BranchHealth,
  Edge,
  ExplorationStrategyConfig,
  TaskNode,
  TaskReflection,
} from "@/lib/types";

const CATEGORY_LABEL: Record<TaskReflection["category"], string> = {
  waf_blocked: "WAF / 限流拦截",
  false_positive: "误报教训",
  dead_end: "死胡同",
  assumption_failed: "假设推翻",
  tool_error: "工具/环境阻塞",
  pivot: "方向切换",
};

const SOURCE_LABEL: Record<TaskReflection["source"], string> = {
  worker: "Worker",
  planner: "Planner",
  retester: "独立复核",
  human: "人工",
  system: "系统自动",
};

function cleanBranchTitle(raw?: string): { tag?: string; title: string } {
  const s = (raw ?? "").replace(/\s+/g, " ").trim();
  if (!s) return { title: "顶层探索分支" };
  const m = s.match(/^【([^】]{2,56})】\s*(.*)$/);
  if (m) {
    const parts = m[1].split(/[·｜|]/).map((p) => p.trim()).filter(Boolean);
    if (parts.length >= 2 && parts[0].length <= 6) {
      return { tag: parts[0], title: parts.slice(1).join(" · ") || m[2] };
    }
    return { title: m[1] };
  }
  return { title: s };
}

export function GraphTab({ taskId }: { taskId: string }) {
  const [nodes, setNodes] = React.useState<TaskNode[]>([]);
  const [edges, setEdges] = React.useState<Edge[]>([]);
  const [reflections, setReflections] = React.useState<TaskReflection[]>([]);
  const [reflectionTotals, setReflectionTotals] = React.useState<{ active: number; total: number } | null>(null);
  const [showArchivedRefl, setShowArchivedRefl] = React.useState(false);
  const [branches, setBranches] = React.useState<BranchHealth[]>([]);
  const [strategy, setStrategy] = React.useState<ExplorationStrategyConfig | null>(null);
  const [showAdd, setShowAdd] = React.useState(false);
  const [category, setCategory] = React.useState<TaskReflection["category"]>("dead_end");
  const [target, setTarget] = React.useState("");
  const [failedAction, setFailedAction] = React.useState("");
  const [rootCause, setRootCause] = React.useState("");
  const [nextStrategy, setNextStrategy] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  const sigRef = React.useRef("");

  const loadReflexion = React.useCallback(() => {
    api
      .taskReflections(taskId, !showArchivedRefl, 200)
      .then((res) => {
        const list = res.reflections ?? [];
        setReflections(list);
        setReflectionTotals({
          active: typeof res.active_total === "number" ? res.active_total : list.filter((r) => r.active).length,
          total: typeof res.total === "number" ? res.total : list.length,
        });
        setBranches(res.branch_health ?? []);
        if (res.strategy) setStrategy(res.strategy);
      })
      .catch(() => {
        /* ignore transient fetch errors */
      });
  }, [taskId, showArchivedRefl]);

  React.useEffect(() => {
    let cancelled = false;
    sigRef.current = "";
    const load = () => {
      api
        .explorationGraph(taskId, true)
        .then((g) => {
          if (cancelled) return;
          const ns = g.nodes ?? [];
          const es = g.edges ?? [];
          const sig =
            ns
              .map((n) => `${n.id}:${n.type}:${n.state}:${n.priority}:${n.content_version ?? 0}:${(n.payload ?? "").length}`)
              .join("|") +
            "#" +
            es.map((e) => `${e.src}>${e.rel}>${e.dst}`).join(",");
          if (sig === sigRef.current) return;
          sigRef.current = sig;
          setNodes(ns);
          setEdges(es);
        })
        .catch(() => {
          /* keep last good data */
        });
      loadReflexion();
    };
    load();
    const timer = setInterval(load, 20000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [taskId, loadReflexion]);

  async function handleAddReflection(e: React.FormEvent) {
    e.preventDefault();
    if (!failedAction.trim() && !rootCause.trim()) {
      toast.error("请至少填写失败动作或根因说明");
      return;
    }
    setSaving(true);
    try {
      await api.createTaskReflection(taskId, {
        category,
        target: target.trim(),
        failed_action: failedAction.trim() || rootCause.trim(),
        root_cause: rootCause.trim() || failedAction.trim(),
        next_strategy: nextStrategy.trim(),
        severity: category === "waf_blocked" || category === "false_positive" ? "high" : "medium",
      });
      toast.success("已写入在线反思板并通知规划者");
      setTarget("");
      setFailedAction("");
      setRootCause("");
      setNextStrategy("");
      setShowAdd(false);
      loadReflexion();
    } catch (err) {
      toast.error("写入失败：" + (err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function handleToggleActive(r: TaskReflection) {
    try {
      await api.toggleTaskReflection(taskId, r.id, !r.active);
      loadReflexion();
    } catch (err) {
      toast.error("更新失败：" + (err as Error).message);
    }
  }

  async function handleDelete(rid: number) {
    try {
      await api.deleteTaskReflection(taskId, rid);
      loadReflexion();
    } catch (err) {
      toast.error("删除失败：" + (err as Error).message);
    }
  }

  async function handleToggleGlobalBootstrap() {
    if (!strategy) return;
    try {
      const updated = await api.updateExplorationStrategy({
        ...strategy,
        bootstrap_fast_path: !strategy.bootstrap_fast_path,
      });
      setStrategy(updated);
      toast.success(
        updated.bootstrap_fast_path
          ? "已全局开启 Bootstrap 首探快车道（新建单目标任务自动生效）"
          : "已关闭全局 Bootstrap 首探快车道",
      );
    } catch (err) {
      toast.error("更新策略失败：" + (err as Error).message);
    }
  }

  const activeCount = reflectionTotals?.active ?? reflections.filter((r) => r.active).length;
  const archivedCount = Math.max(0, (reflectionTotals?.total ?? reflections.length) - activeCount);
  const productiveCount = branches.filter((b) => b.status === "productive").length;
  const prunedCount = branches.filter((b) => b.status === "pruned").length;

  return (
    <div className="space-y-4">
      <Card className="overflow-hidden border-slate-200/80 py-0 shadow-xs dark:border-neutral-800">
        <CardContent className="p-0">
          <ExplorationGraph taskId={taskId} nodes={nodes} edges={edges} className="h-[58dvh] md:h-[70dvh]" />
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        {/* LATS-Lite Branch Health */}
        <Card className="gap-0 overflow-hidden py-0 shadow-xs">
          <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 space-y-0 border-b bg-muted/20 px-4 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="flex size-6 items-center justify-center rounded-md bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                <GitBranch className="size-3.5" />
              </span>
              <CardTitle className="text-sm font-semibold">LATS 分支健康度</CardTitle>
              {branches.length > 0 && (
                <span className="text-muted-foreground text-xs tabular-nums">
                  {productiveCount} 健康 · {prunedCount} 剪枝 / 共 {branches.length} 支
                </span>
              )}
            </div>
            {strategy && (
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge variant="outline" className="h-6 text-[11px] font-normal">
                  停滞阈值 {strategy.branch_stall_limit} 轮
                </Badge>
                <Button
                  size="sm"
                  variant={strategy.bootstrap_fast_path ? "default" : "outline"}
                  className="h-6 gap-1 px-2 text-[11px]"
                  onClick={handleToggleGlobalBootstrap}
                  title="开启后新建单目标任务默认走有界 Bootstrap 首探快车道"
                >
                  <Zap className="size-3" />
                  Bootstrap {strategy.bootstrap_fast_path ? "开" : "关"}
                </Button>
              </div>
            )}
          </CardHeader>
          <CardContent className="p-3">
            {branches.length === 0 ? (
              <p className="text-muted-foreground py-6 text-center text-xs">
                暂无顶层探索分支；任务派发意图后将自动追踪各分支产出与停滞止损。
              </p>
            ) : (
              <div className="max-h-80 space-y-2 overflow-y-auto pr-1">
                {branches.map((b) => {
                  const parsed = cleanBranchTitle(b.root_summary);
                  return (
                    <div
                      key={b.root_intent_id}
                      className={cn(
                        "hover:bg-accent/30 flex flex-col gap-2 rounded-xl border border-l-[3px] p-3 text-xs transition-colors",
                        b.status === "pruned"
                          ? "border-l-rose-500 bg-rose-500/[0.02]"
                          : b.status === "cooling"
                            ? "border-l-amber-500 bg-amber-500/[0.02]"
                            : "border-l-emerald-500",
                      )}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex min-w-0 items-center gap-1.5">
                          <code className="bg-muted text-muted-foreground shrink-0 rounded px-1.5 py-0.5 font-mono text-[10.5px]">
                            #{b.root_intent_id}
                          </code>
                          {parsed.tag && (
                            <span className="bg-muted shrink-0 rounded px-1.5 py-0.5 text-[10px] font-medium">
                              {parsed.tag}
                            </span>
                          )}
                          <span className="truncate font-medium" title={b.root_summary}>
                            {parsed.title}
                          </span>
                        </div>
                        <div className="shrink-0">
                          {b.status === "pruned" && (
                            <span className="inline-flex items-center gap-1 rounded-full bg-rose-500/15 px-2 py-0.5 text-[10.5px] font-medium text-rose-700 dark:text-rose-300">
                              <AlertTriangle className="size-3" />
                              已止损降权
                            </span>
                          )}
                          {b.status === "cooling" && (
                            <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-2 py-0.5 text-[10.5px] font-medium text-amber-700 dark:text-amber-300">
                              <Flame className="size-3" />
                              冷却观察
                            </span>
                          )}
                          {b.status === "productive" && (
                            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2 py-0.5 text-[10.5px] font-medium text-emerald-700 dark:text-emerald-300">
                              <CheckCircle2 className="size-3" />
                              健康推进
                            </span>
                          )}
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5 text-[11px] tabular-nums">
                        <span className="bg-muted/70 text-muted-foreground rounded-md px-2 py-0.5">
                          意图 {b.total_intents}（待跑 {b.open_intents} / 运行 {b.running_intents}）
                        </span>
                        <span className="bg-amber-500/10 text-amber-700 dark:text-amber-300 inline-flex items-center gap-1 rounded-md px-2 py-0.5">
                          <FlaskConical className="size-2.5" />
                          事实 {b.facts_yielded}
                        </span>
                        {b.findings_yielded > 0 && (
                          <span className="bg-rose-500/15 text-rose-700 dark:text-rose-300 rounded-md px-2 py-0.5 font-semibold">
                            漏洞 {b.findings_yielded}
                          </span>
                        )}
                        {b.consecutive_stalls > 0 && (
                          <span
                            className={cn(
                              "rounded-md px-2 py-0.5",
                              b.consecutive_stalls >= 2
                                ? "bg-amber-500/15 font-medium text-amber-800 dark:text-amber-300"
                                : "bg-muted/70 text-muted-foreground",
                            )}
                          >
                            连续停滞 {b.consecutive_stalls}
                          </span>
                        )}
                        {b.pruned_intents > 0 && (
                          <span className="text-muted-foreground px-1">已降权 {b.pruned_intents} 条</span>
                        )}
                      </div>

                      {b.latest_reflection && (
                        <div className="text-muted-foreground line-clamp-1 rounded-lg bg-muted/40 px-2.5 py-1 text-[11px]">
                          避坑摘要：{b.latest_reflection}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </CardContent>
        </Card>

        {/* Online Reflexion Shared Blackboard */}
        <Card className="gap-0 overflow-hidden py-0 shadow-xs">
          <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 space-y-0 border-b bg-muted/20 px-4 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="flex size-6 items-center justify-center rounded-md bg-amber-500/15 text-amber-600 dark:text-amber-400">
                <Sparkles className="size-3.5" />
              </span>
              <CardTitle className="text-sm font-semibold">在线共享黑板（Reflexion）</CardTitle>
              <Badge variant="secondary" className="h-5 px-1.5 text-[10.5px] tabular-nums">
                活跃 {activeCount}
              </Badge>
              {archivedCount > 0 && (
                <button
                  type="button"
                  onClick={() => setShowArchivedRefl((v) => !v)}
                  className="text-muted-foreground hover:text-foreground rounded-md px-1.5 py-0.5 text-[10.5px] tabular-nums underline-offset-2 hover:underline"
                >
                  {showArchivedRefl ? `隐藏已归档 (${archivedCount})` : `含已归档 +${archivedCount}`}
                </button>
              )}
            </div>
            <Button
              size="sm"
              variant={showAdd ? "secondary" : "outline"}
              className="h-6 gap-1 px-2 text-[11px]"
              onClick={() => setShowAdd((v) => !v)}
            >
              <Plus className="size-3" />
              人工录入避坑
            </Button>
          </CardHeader>
          <CardContent className="p-3">
            {showAdd && (
              <form
                onSubmit={handleAddReflection}
                className="mb-3 space-y-2 rounded-xl border bg-muted/25 p-3 text-xs"
              >
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <select
                    value={category}
                    onChange={(e) => setCategory(e.target.value as TaskReflection["category"])}
                    className="h-8 rounded-lg border bg-background px-2 text-xs"
                  >
                    <option value="dead_end">死胡同</option>
                    <option value="waf_blocked">WAF / 限流拦截</option>
                    <option value="false_positive">误报教训</option>
                    <option value="assumption_failed">假设推翻</option>
                    <option value="tool_error">工具/环境阻塞</option>
                    <option value="pivot">方向切换</option>
                  </select>
                  <Input
                    className="h-8 rounded-lg text-base md:text-xs"
                    placeholder="目标接口 / 参数（可选）"
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                  />
                </div>
                <Input
                  className="h-8 rounded-lg text-base md:text-xs"
                  placeholder="已尝试/失效动作（如：/api/export SQLi 注入触发 WAF）"
                  value={failedAction}
                  onChange={(e) => setFailedAction(e.target.value)}
                />
                <Input
                  className="h-8 rounded-lg text-base md:text-xs"
                  placeholder="客观根因（为什么失败或误报）"
                  value={rootCause}
                  onChange={(e) => setRootCause(e.target.value)}
                />
                <Input
                  className="h-8 rounded-lg text-base md:text-xs"
                  placeholder="给并发 Worker/Planner 的替代策略或避坑规则"
                  value={nextStrategy}
                  onChange={(e) => setNextStrategy(e.target.value)}
                />
                <div className="flex justify-end gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="h-7 text-xs"
                    onClick={() => setShowAdd(false)}
                  >
                    取消
                  </Button>
                  <Button type="submit" size="sm" className="h-7 text-xs" disabled={saving}>
                    {saving ? "写入中…" : "写入黑板"}
                  </Button>
                </div>
              </form>
            )}

            {reflections.length === 0 ? (
              <p className="text-muted-foreground py-6 text-center text-xs">
                暂无避坑记录。Worker 遇 WAF/死胡同或独立复核驳回误报时将自动沉淀并实时广播。
              </p>
            ) : (
              <div className="max-h-80 space-y-2 overflow-y-auto pr-1">
                {reflections.map((r) => (
                  <div
                    key={r.id}
                    className={cn(
                      "rounded-xl border border-l-[3px] p-3 text-xs transition-opacity",
                      r.severity === "high" ? "border-l-rose-500" : "border-l-amber-500",
                      r.active ? "bg-card" : "bg-muted/30 opacity-60",
                    )}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span
                          className={cn(
                            "inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[10.5px] font-medium",
                            r.severity === "high"
                              ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                              : "bg-amber-500/15 text-amber-800 dark:text-amber-300",
                          )}
                        >
                          <ShieldAlert className="size-3" />
                          {CATEGORY_LABEL[r.category] ?? r.category}
                        </span>
                        <span className="bg-muted text-muted-foreground rounded px-1.5 py-0.5 text-[10.5px]">
                          {SOURCE_LABEL[r.source] ?? r.source}
                        </span>
                        {r.hit_count > 1 && (
                          <span className="bg-muted text-foreground rounded px-1.5 py-0.5 text-[10.5px] font-medium tabular-nums">
                            命中 ×{r.hit_count}
                          </span>
                        )}
                        {r.branch_root_id ? (
                          <code className="text-muted-foreground font-mono text-[10.5px]">
                            分支 #{r.branch_root_id}
                          </code>
                        ) : null}
                      </div>
                      <div className="flex items-center gap-0.5">
                        <Button
                          size="icon"
                          variant="ghost"
                          className="size-6"
                          title={r.active ? "标记已解决（停止注入提示）" : "重新激活"}
                          onClick={() => handleToggleActive(r)}
                        >
                          {r.active ? (
                            <CheckCircle2 className="size-3.5 text-emerald-600" />
                          ) : (
                            <RotateCcw className="size-3.5" />
                          )}
                        </Button>
                        <Button
                          size="icon"
                          variant="ghost"
                          className="size-6 text-destructive"
                          title="删除记录"
                          onClick={() => handleDelete(r.id)}
                        >
                          <Trash2 className="size-3.5" />
                        </Button>
                      </div>
                    </div>

                    {r.target && (
                      <div className="mt-1.5">
                        <code className="bg-muted/70 text-muted-foreground inline-block max-w-full truncate rounded px-1.5 py-0.5 font-mono text-[10.5px]">
                          {r.target}
                        </code>
                      </div>
                    )}

                    <div className="mt-1.5 leading-relaxed font-medium text-foreground">{r.failed_action}</div>
                    {r.root_cause && r.root_cause !== r.failed_action && (
                      <div className="text-muted-foreground mt-0.5 leading-relaxed">根因：{r.root_cause}</div>
                    )}
                    {r.next_strategy && (
                      <div className="mt-2 rounded-lg border border-emerald-500/20 bg-emerald-500/[0.08] px-2.5 py-1.5 text-[11px] leading-relaxed text-emerald-800 dark:text-emerald-300">
                        策略：{r.next_strategy}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
