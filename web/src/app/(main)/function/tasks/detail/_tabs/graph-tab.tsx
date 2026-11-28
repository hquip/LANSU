"use client";

import * as React from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Flame,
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

export function GraphTab({ taskId }: { taskId: string }) {
  const [nodes, setNodes] = React.useState<TaskNode[]>([]);
  const [edges, setEdges] = React.useState<Edge[]>([]);
  const [reflections, setReflections] = React.useState<TaskReflection[]>([]);
  const [branches, setBranches] = React.useState<BranchHealth[]>([]);
  const [strategy, setStrategy] = React.useState<ExplorationStrategyConfig | null>(null);
  const [showAdd, setShowAdd] = React.useState(false);
  const [category, setCategory] = React.useState<TaskReflection["category"]>("dead_end");
  const [target, setTarget] = React.useState("");
  const [failedAction, setFailedAction] = React.useState("");
  const [rootCause, setRootCause] = React.useState("");
  const [nextStrategy, setNextStrategy] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  // 上一次图数据的签名:轮询拿到相同数据时跳过 setState,避免整图无谓重建(拖动时
  // 才不会被 20s 轮询打断而顿挫)。只取影响渲染的字段。
  const sigRef = React.useRef("");

  const loadReflexion = React.useCallback(() => {
    api
      .taskReflections(taskId, false)
      .then((res) => {
        setReflections(res.reflections ?? []);
        setBranches(res.branch_health ?? []);
        if (res.strategy) setStrategy(res.strategy);
      })
      .catch(() => {
        /* ignore transient fetch errors */
      });
  }, [taskId]);

  React.useEffect(() => {
    let cancelled = false;
    sigRef.current = ""; // 换任务:强制下一次刷新
    const load = () => {
      api
        .explorationGraph(taskId)
        .then((g) => {
          if (cancelled) return;
          const ns = g.nodes ?? [];
          const es = g.edges ?? [];
          const sig = JSON.stringify([
            ns.map((n) => [n.id, n.type, n.state, n.priority, n.payload]),
            es.map((e) => [e.src, e.dst, e.rel]),
          ]);
          if (sig === sigRef.current) return; // 无变化 → 不重建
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

  const activeCount = reflections.filter((r) => r.active).length;

  return (
    <div className="space-y-4">
      <Card>
        <CardContent className="p-0">
          <ExplorationGraph nodes={nodes} edges={edges} className="h-[62vh]" />
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        {/* LATS-Lite Branch Health */}
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-3">
            <CardTitle className="flex items-center gap-2 text-sm font-medium">
              <GitBranch className="size-4 text-emerald-600" />
              LATS 分支健康度与自动止损
            </CardTitle>
            {strategy && (
              <div className="flex items-center gap-2">
                <Badge variant="outline" className="text-xs font-normal">
                  连续停滞阈值 {strategy.branch_stall_limit} 轮
                </Badge>
                <Button
                  size="sm"
                  variant={strategy.bootstrap_fast_path ? "default" : "outline"}
                  className="h-7 gap-1 text-xs"
                  onClick={handleToggleGlobalBootstrap}
                  title="开启后新建单目标任务默认走有界 Bootstrap 首探快车道"
                >
                  <Zap className="size-3" />
                  Bootstrap {strategy.bootstrap_fast_path ? "已开" : "关闭"}
                </Button>
              </div>
            )}
          </CardHeader>
          <CardContent className="space-y-2">
            {branches.length === 0 ? (
              <p className="text-muted-foreground text-xs">
                暂无顶层探索分支；任务派发意图后将自动追踪各分支进展、发现提权与停滞降权。
              </p>
            ) : (
              branches.map((b) => (
                <div
                  key={b.root_intent_id}
                  className="flex flex-col gap-1.5 rounded-md border p-2.5 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium truncate">
                      #{b.root_intent_id} {b.root_summary || "顶层探索分支"}
                    </span>
                    <div className="flex shrink-0 items-center gap-1.5">
                      {b.status === "pruned" && (
                        <Badge variant="destructive" className="gap-1 text-[11px]">
                          <AlertTriangle className="size-3" />
                          已剪枝降权
                        </Badge>
                      )}
                      {b.status === "cooling" && (
                        <Badge
                          variant="secondary"
                          className="gap-1 bg-amber-100 text-amber-800 text-[11px]"
                        >
                          <Flame className="size-3" />
                          冷却预警
                        </Badge>
                      )}
                      {b.status === "productive" && (
                        <Badge
                          variant="secondary"
                          className="gap-1 bg-emerald-100 text-emerald-800 text-[11px]"
                        >
                          <CheckCircle2 className="size-3" />
                          健康推进
                        </Badge>
                      )}
                    </div>
                  </div>
                  <div className="text-muted-foreground flex flex-wrap gap-x-3 gap-y-1">
                    <span>意图 {b.total_intents}（待跑 {b.open_intents} / 运行 {b.running_intents}）</span>
                    <span>事实 {b.facts_yielded}</span>
                    <span className={b.findings_yielded > 0 ? "font-medium text-emerald-700" : ""}>
                      漏洞 {b.findings_yielded}
                    </span>
                    <span className={b.consecutive_stalls >= 2 ? "font-medium text-amber-700" : ""}>
                      连续停滞 {b.consecutive_stalls}
                    </span>
                    {b.pruned_intents > 0 && <span>已降权 {b.pruned_intents} 条</span>}
                  </div>
                  {b.latest_reflection && (
                    <div className="text-muted-foreground truncate rounded bg-muted/50 px-2 py-1">
                      最新反思：{b.latest_reflection}
                    </div>
                  )}
                </div>
              ))
            )}
          </CardContent>
        </Card>

        {/* Online Reflexion Shared Board */}
        <Card>
          <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-3">
            <CardTitle className="flex items-center gap-2 text-sm font-medium">
              <Sparkles className="size-4 text-amber-600" />
              在线反思板（Online Reflexion · 活跃 {activeCount}）
            </CardTitle>
            <Button
              size="sm"
              variant="outline"
              className="h-7 gap-1 text-xs"
              onClick={() => setShowAdd((v) => !v)}
            >
              <Plus className="size-3" />
              人工录入避坑
            </Button>
          </CardHeader>
          <CardContent className="space-y-3">
            {showAdd && (
              <form
                onSubmit={handleAddReflection}
                className="space-y-2 rounded-md border bg-muted/30 p-3 text-xs"
              >
                <div className="grid grid-cols-2 gap-2">
                  <select
                    value={category}
                    onChange={(e) => setCategory(e.target.value as TaskReflection["category"])}
                    className="h-8 rounded-md border bg-background px-2 text-xs"
                  >
                    <option value="dead_end">死胡同</option>
                    <option value="waf_blocked">WAF / 限流拦截</option>
                    <option value="false_positive">误报教训</option>
                    <option value="assumption_failed">假设推翻</option>
                    <option value="tool_error">工具/环境阻塞</option>
                    <option value="pivot">方向切换</option>
                  </select>
                  <Input
                    className="h-8 text-xs"
                    placeholder="目标接口 / 参数（可选）"
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                  />
                </div>
                <Input
                  className="h-8 text-xs"
                  placeholder="已尝试/失效动作（如：/api/export SQLi 注入触发 WAF）"
                  value={failedAction}
                  onChange={(e) => setFailedAction(e.target.value)}
                />
                <Input
                  className="h-8 text-xs"
                  placeholder="客观根因（为什么失败或误报）"
                  value={rootCause}
                  onChange={(e) => setRootCause(e.target.value)}
                />
                <Input
                  className="h-8 text-xs"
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
                    {saving ? "写入中…" : "写入反思板"}
                  </Button>
                </div>
              </form>
            )}

            {reflections.length === 0 ? (
              <p className="text-muted-foreground text-xs">
                暂无反思记录。Worker 遇 WAF/死胡同、系统检测到耗尽阻塞、或 Retester 驳回误报时会自动实时同步到这里，并广播给所有并发 Worker 与 Planner。
              </p>
            ) : (
              <div className="max-h-72 space-y-2 overflow-y-auto pr-1">
                {reflections.map((r) => (
                  <div
                    key={r.id}
                    className={`rounded-md border p-2.5 text-xs ${
                      r.active ? "bg-background" : "bg-muted/40 opacity-65"
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge
                          variant={r.severity === "high" ? "destructive" : "secondary"}
                          className="text-[11px]"
                        >
                          <ShieldAlert className="mr-1 size-3" />
                          {CATEGORY_LABEL[r.category] ?? r.category}
                        </Badge>
                        <Badge variant="outline" className="text-[11px]">
                          {SOURCE_LABEL[r.source] ?? r.source}
                        </Badge>
                        {r.hit_count > 1 && (
                          <Badge variant="outline" className="text-[11px]">
                            命中 ×{r.hit_count}
                          </Badge>
                        )}
                        {r.branch_root_id && (
                          <span className="text-muted-foreground">分支 #{r.branch_root_id}</span>
                        )}
                      </div>
                      <div className="flex items-center gap-1">
                        <Button
                          size="icon"
                          variant="ghost"
                          className="size-6"
                          title={r.active ? "标记已解决（不再注入提示）" : "重新激活"}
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
                          title="删除反思"
                          onClick={() => handleDelete(r.id)}
                        >
                          <Trash2 className="size-3.5" />
                        </Button>
                      </div>
                    </div>
                    {r.target && (
                      <div className="mt-1 font-mono text-[11px] text-muted-foreground">
                        目标：{r.target}
                      </div>
                    )}
                    <div className="mt-1 font-medium">失效动作：{r.failed_action}</div>
                    <div className="mt-0.5 text-muted-foreground">归因：{r.root_cause}</div>
                    {r.next_strategy && (
                      <div className="mt-1 rounded bg-emerald-500/10 px-2 py-1 text-emerald-800 dark:text-emerald-300">
                        替代策略：{r.next_strategy}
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
