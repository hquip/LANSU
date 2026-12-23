"use client";

import * as React from "react";

import { ActivityIcon, LayersIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Separator } from "@/components/ui/separator";
import { api } from "@/lib/api";
import type { SwarmQuotaConfig, SwarmQuotaSnapshot } from "@/lib/types";

const GLOBAL_PRESETS = [
  { label: "0（不限制）", value: 0 },
  { label: "6", value: 6 },
  { label: "10", value: 10 },
  { label: "16", value: 16 },
];

export function SwarmQuotaCard({ className }: { className?: string }) {
  const [cfg, setCfg] = React.useState<SwarmQuotaConfig | null>(null);
  const [snap, setSnap] = React.useState<SwarmQuotaSnapshot | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.swarmQuota();
      setCfg(res.config);
      setSnap(res.snapshot);
      setError("");
    } catch (e) {
      setError((e as Error).message || "加载蜂群调度配置失败");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const handleSave = async () => {
    if (!cfg) return;
    setSaving(true);
    try {
      const res = await api.saveSwarmQuota(cfg);
      setCfg(res.config);
      setSnap(res.snapshot);
      setError("");
      toast.success(
        res.config.global_max_workers > 0
          ? `蜂群全局上限已生效（${res.config.global_max_workers} 槽，每 ${res.config.reconcile_seconds}s 对账）`
          : "已切回不限制模式（各任务按自身静态 Worker 数运行）",
      );
    } catch (e) {
      const msg = (e as Error).message || "保存失败";
      setError(msg);
      toast.error(`保存蜂群调度失败：${msg}`);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Card className={className ? `${className} mb-4 break-inside-avoid md:mb-6` : "mb-4 break-inside-avoid md:mb-6"}>
      <CardHeader>
        <div className="flex items-start justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <LayersIcon className="size-4 text-primary" />
              蜂群调度 · 全局 Worker 动态配额
              {snap ? (
                <Badge variant={snap.enabled ? "default" : "secondary"} className="text-[11px] font-normal">
                  {snap.enabled ? `全局限额 ${snap.global_max_workers} 槽` : "未限额（旧行为）"}
                </Badge>
              ) : null}
            </CardTitle>
            <CardDescription className="mt-1">
              双层蜂群：每个任务内部是一个蜂群（1 个 Planner + N 个 Worker 并发领取共享探索图里的意图），此处是跨任务的全局调度层——把全局
              Worker 配额按「积压（open + running 意图数）+ 每任务保底」动态分配给所有正在跑的任务，暂停/排队/收尾/终态任务不占槽。全局上限为{" "}
              <b>0</b> 时不做限制（旧行为）；默认每 10 秒对账一次，保存后立即生效。
            </CardDescription>
          </div>
          <Button variant="ghost" size="icon" onClick={() => void load()} disabled={loading} title="立即刷新对账快照">
            <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} />
          </Button>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        {error ? (
          <p role="alert" className="text-destructive text-sm break-all">
            {error}
          </p>
        ) : null}

        {!cfg ? (
          !error ? <p className="text-muted-foreground text-sm">加载蜂群调度配置…</p> : null
        ) : (
          <>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="space-y-1.5">
                <Label htmlFor="swarm-global-max" className="text-xs text-muted-foreground">
                  全局 Worker 上限（0=不限）
                </Label>
                <Input
                  id="swarm-global-max"
                  type="number"
                  min={0}
                  max={128}
                  className="font-mono text-sm"
                  value={cfg.global_max_workers}
                  disabled={saving}
                  onChange={(e) => setCfg({ ...cfg, global_max_workers: Math.max(0, Number(e.target.value) || 0) })}
                />
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="swarm-min-task" className="text-xs text-muted-foreground">
                  每任务保底槽位
                </Label>
                <Input
                  id="swarm-min-task"
                  type="number"
                  min={0}
                  max={32}
                  className="font-mono text-sm"
                  value={cfg.min_per_task}
                  disabled={saving}
                  onChange={(e) => setCfg({ ...cfg, min_per_task: Math.max(0, Number(e.target.value) || 0) })}
                />
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="swarm-max-task" className="text-xs text-muted-foreground">
                  单任务软上限（0=不额外封顶）
                </Label>
                <Input
                  id="swarm-max-task"
                  type="number"
                  min={0}
                  max={32}
                  className="font-mono text-sm"
                  value={cfg.max_per_task}
                  disabled={saving}
                  onChange={(e) => setCfg({ ...cfg, max_per_task: Math.max(0, Number(e.target.value) || 0) })}
                />
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="swarm-reconcile-sec" className="text-xs text-muted-foreground">
                  对账间隔（秒，5–120）
                </Label>
                <Input
                  id="swarm-reconcile-sec"
                  type="number"
                  min={5}
                  max={120}
                  className="font-mono text-sm"
                  value={cfg.reconcile_seconds}
                  disabled={saving}
                  onChange={(e) => setCfg({ ...cfg, reconcile_seconds: Math.max(5, Number(e.target.value) || 10) })}
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-muted-foreground text-xs">快捷上限：</span>
                {GLOBAL_PRESETS.map((p) => (
                  <Button
                    key={p.value}
                    type="button"
                    size="sm"
                    variant={cfg.global_max_workers === p.value ? "secondary" : "outline"}
                    className="h-7 px-2.5 text-xs"
                    disabled={saving}
                    onClick={() => setCfg({ ...cfg, global_max_workers: p.value })}
                  >
                    {p.label}
                  </Button>
                ))}
              </div>
              <Button onClick={() => void handleSave()} disabled={saving}>
                {saving ? "保存并生效中…" : "保存并立即对账"}
              </Button>
            </div>

            {snap ? (
              <>
                <Separator />
                <div className="space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
                    <span className="flex items-center gap-1.5 font-medium text-foreground">
                      <ActivityIcon className="size-3.5 text-primary" />
                      实时跨任务配额快照（活跃任务 {snap.active_tasks} · 已分配 {snap.total_allocated} 槽 · 在跑 {snap.total_running} 槽）
                    </span>
                    {snap.reconciled_at ? <span className="font-mono">最近对账：{snap.reconciled_at.slice(11, 19)}</span> : null}
                  </div>
                  {snap.tasks.length === 0 ? (
                    <p className="rounded-md border border-dashed p-3 text-center text-xs text-muted-foreground">
                      当前没有运行中的任务（暂停/排队/收尾/终态任务不占用全局配额）。
                    </p>
                  ) : (
                    <div className="overflow-x-auto rounded-md border">
                      <table className="w-full text-left text-xs">
                        <thead className="bg-muted/50 text-muted-foreground">
                          <tr>
                            <th className="px-3 py-2 font-medium">任务</th>
                            <th className="px-3 py-2 font-medium text-right">积压 (open / running)</th>
                            <th className="px-3 py-2 font-medium text-right">静态配置</th>
                            <th className="px-3 py-2 font-medium text-right">在跑槽位</th>
                            <th className="px-3 py-2 font-medium text-right">当前配额</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y">
                          {snap.tasks.map((t) => (
                            <tr key={t.task_id}>
                              <td className="max-w-[240px] truncate px-3 py-2 font-medium">
                                #{t.task_id} {t.task_name}
                              </td>
                              <td className="px-3 py-2 text-right font-mono">
                                {t.backlog} ({t.open_intents} / {t.running_intents})
                              </td>
                              <td className="px-3 py-2 text-right font-mono text-muted-foreground">{t.static_workers}</td>
                              <td className="px-3 py-2 text-right font-mono">{t.running_workers}</td>
                              <td className="px-3 py-2 text-right font-mono font-semibold text-primary">
                                {t.allocated_workers}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </div>
              </>
            ) : null}
          </>
        )}
      </CardContent>
    </Card>
  );
}
