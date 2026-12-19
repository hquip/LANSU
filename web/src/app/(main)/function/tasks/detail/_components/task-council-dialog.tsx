"use client";

import * as React from "react";

import Link from "next/link";

import { ChevronDownIcon, Loader2Icon, SparklesIcon, UsersIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Separator } from "@/components/ui/separator";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { CouncilConfig, CouncilRecord } from "@/lib/types";
import { cn } from "@/lib/utils";

function formatTime(iso: string) {
  if (!iso) return "";
  try {
    return new Date(iso).toLocaleString("zh-CN", {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
  } catch {
    return iso;
  }
}

export function TaskCouncilDialog({ taskId }: { taskId: string }) {
  const [open, setOpen] = React.useState(false);
  const [items, setItems] = React.useState<CouncilRecord[]>([]);
  const [cfg, setCfg] = React.useState<CouncilConfig | null>(null);
  const [running, setRunning] = React.useState(false);
  const [triggering, setTriggering] = React.useState(false);
  const [focus, setFocus] = React.useState("");
  const [loading, setLoading] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.taskCouncilHistory(taskId);
      setItems(res.items);
      setRunning(res.running);
      setCfg(res.config);
    } catch {
      // Ignore silent background errors when dialog closed.
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    if (!open) return;
    void load();
    const timer = setInterval(() => void load(), 8000);
    return () => clearInterval(timer);
  }, [open, load]);

  const handleTrigger = async () => {
    if (triggering || running) return;
    setTriggering(true);
    try {
      const rec = await api.triggerTaskCouncil(taskId, focus.trim());
      setItems((prev) => [rec, ...prev.filter((x) => x.id !== rec.id)]);
      setFocus("");
      toast.success("多模型合议已完成，结论已自动交给规划者（Planner）");
    } catch (e) {
      toast.error(`合议失败：${(e as Error).message}`);
    } finally {
      setTriggering(false);
      void load();
    }
  };

  const busy = running || triggering;

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button variant="outline" size="sm" className="h-7 gap-1.5 px-2 text-xs">
          {busy ? (
            <Loader2Icon className="size-3.5 animate-spin text-primary" />
          ) : (
            <UsersIcon className="size-3.5 text-primary" />
          )}
          <span>多模型合议</span>
          {items.length > 0 && (
            <Badge variant="secondary" className="h-4 px-1 text-[10px]">
              {items.length}
            </Badge>
          )}
        </Button>
      </DialogTrigger>
      <DialogContent className="flex max-h-[85vh] w-[95vw] max-w-3xl flex-col gap-4 overflow-hidden">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-base">
            <UsersIcon className="size-4 text-primary" />
            多模型联合合议 · 任务 #{taskId}
          </DialogTitle>
          <DialogDescription>
            让所有上桌模型并行诊断当前任务卡点，由首席高级模型汇总定案，结论直接作为高优先级战略提示交给规划者（Planner）拆解执行。
          </DialogDescription>
        </DialogHeader>

        {/* Manual trigger panel */}
        <div className="space-y-2.5 rounded-lg border bg-muted/20 p-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
            <div className="flex flex-wrap items-center gap-2">
              <Badge variant={cfg?.auto_council_enabled ? "default" : "outline"} className="text-[11px]">
                自动合议：{cfg?.auto_council_enabled ? "已开启" : "未开启"}
              </Badge>
              <Badge variant={cfg?.expert_escalation_enabled ? "default" : "outline"} className="text-[11px]">
                遇难升阶：{cfg?.expert_escalation_enabled ? "已开启" : "未开启"}
              </Badge>
            </div>
            <Link href="/system/llm" className="text-primary hover:underline">
              配置上桌模型与高级模型 →
            </Link>
          </div>

          <Textarea
            rows={2}
            value={focus}
            onChange={(e) => setFocus(e.target.value)}
            placeholder="可选：填写本次合议重点（留空则自动根据任务目标、近期事实、已发现漏洞与失败反思全盘会诊）"
            className="resize-none bg-background text-xs"
            disabled={busy}
          />
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground text-[11px]">
              手动发起不受冷却期限制，约 10–40 秒出裁决。
            </span>
            <Button size="sm" disabled={busy} onClick={() => void handleTrigger()}>
              {busy ? (
                <>
                  <Loader2Icon className="mr-1.5 size-3.5 animate-spin" />
                  合议进行中…
                </>
              ) : (
                <>
                  <SparklesIcon className="mr-1.5 size-3.5" />
                  立即发起合议
                </>
              )}
            </Button>
          </div>
        </div>

        <Separator />

        {/* History records */}
        <div className="min-h-0 flex-1 space-y-3 overflow-y-auto pr-1">
          {loading && items.length === 0 ? (
            <p className="py-8 text-center text-muted-foreground text-sm">加载历史合议记录…</p>
          ) : items.length === 0 ? (
            <div className="rounded-lg border border-dashed py-10 text-center text-muted-foreground text-xs">
              该任务尚未进行过合议或高阶模型升阶。点击上方「立即发起合议」，或在「系统 → LLM 配置」开启自动合议。
            </div>
          ) : (
            items.map((rec) => {
              const isExpert = rec.mode === "expert_escalation";
              return (
                <div key={rec.id} className="space-y-2.5 rounded-lg border p-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge variant={isExpert ? "secondary" : "default"} className="text-[11px]">
                        {rec.trigger_label || (isExpert ? "高难意图升阶" : "多模型合议")}
                      </Badge>
                      <span className="text-muted-foreground text-xs">
                        {isExpert ? "方案模型" : "首席裁决"}：
                        <code className="font-mono text-foreground">{rec.chair_model || rec.chair_name}</code>
                      </span>
                    </div>
                    <span className="text-muted-foreground text-[11px]">
                      {formatTime(rec.created_at)} · {(rec.duration_ms / 1000).toFixed(1)}s
                    </span>
                  </div>

                  {rec.reason && <p className="text-muted-foreground text-xs">触发原因：{rec.reason}</p>}
                  {rec.focus && (
                    <p className="text-xs">
                      <span className="text-muted-foreground">指定焦点：</span>
                      {rec.focus}
                    </p>
                  )}

                  <div
                    className={cn(
                      "rounded-md border p-2.5 text-xs leading-relaxed whitespace-pre-wrap",
                      isExpert
                        ? "border-amber-500/30 bg-amber-500/5"
                        : "border-primary/30 bg-primary/5",
                    )}
                  >
                    <div className="mb-1 font-semibold text-foreground">
                      {isExpert ? "高阶模型破局方案（SOP，已交规划者）" : "首席最终决议（已交规划者）"}
                    </div>
                    {rec.verdict}
                  </div>

                  {!isExpert && rec.opinions.length > 0 && (
                    <Collapsible>
                      <CollapsibleTrigger className="flex items-center gap-1 text-muted-foreground text-xs hover:text-foreground">
                        <ChevronDownIcon className="size-3.5" />
                        查看 {rec.opinions.length} 位上桌模型独立意见
                      </CollapsibleTrigger>
                      <CollapsibleContent className="mt-2 space-y-2">
                        {rec.opinions.map((op, idx) => (
                          <div key={`${rec.id}-${op.profile_id}-${idx}`} className="rounded-md border bg-muted/30 p-2.5 text-xs">
                            <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                              <span className="font-medium">
                                {op.profile_name}{" "}
                                <code className="font-mono text-[11px] text-muted-foreground">{op.model}</code>
                              </span>
                              <span className="text-muted-foreground text-[11px]">
                                {(op.latency_ms / 1000).toFixed(1)}s
                              </span>
                            </div>
                            {op.error ? (
                              <p className="text-destructive">{op.error}</p>
                            ) : (
                              <p className="whitespace-pre-wrap text-muted-foreground leading-relaxed">{op.opinion}</p>
                            )}
                          </div>
                        ))}
                      </CollapsibleContent>
                    </Collapsible>
                  )}
                </div>
              );
            })
          )}
        </div>
      </DialogContent>
    </Dialog>
  );
}
