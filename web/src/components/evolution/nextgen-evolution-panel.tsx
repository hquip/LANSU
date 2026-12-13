"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  Activity,
  Brain,
  CheckCircle2,
  FlaskConical,
  Gauge,
  Layers,
  Play,
  RefreshCw,
  RotateCcw,
  Sparkles,
  Wrench,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type {
  CounterfactualReplayReport,
  CounterfactualSlice,
  EvolutionPromptPatch,
  MetacognitionReport,
  SynthesizedMacro,
  TrajectoryProcessReport,
} from "@/lib/types";

interface NextGenEvolutionPanelProps {
  promptPatches: EvolutionPromptPatch[];
}

function fmtTime(ts?: string) {
  if (!ts) return "-";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function macroStatusBadge(status: string) {
  switch (status) {
    case "active":
      return <Badge className="bg-emerald-600 text-white hover:bg-emerald-600">已激活</Badge>;
    case "draft":
      return (
        <Badge variant="secondary" className="bg-amber-500/15 text-amber-600 dark:text-amber-400">
          待审批草稿
        </Badge>
      );
    case "reverted":
      return (
        <Badge variant="outline" className="text-muted-foreground">
          已回退
        </Badge>
      );
    default:
      return <Badge variant="outline">{status}</Badge>;
  }
}

export function NextGenEvolutionPanel({ promptPatches }: NextGenEvolutionPanelProps) {
  const [loading, setLoading] = React.useState(true);
  const [busy, setBusy] = React.useState<string | null>(null);

  const [macroStatusFilter, setMacroStatusFilter] = React.useState<string>("all");
  const [macros, setMacros] = React.useState<SynthesizedMacro[]>([]);
  const [allowedTools, setAllowedTools] = React.useState<string[]>([]);
  const [processReports, setProcessReports] = React.useState<TrajectoryProcessReport[]>([]);
  const [metacog, setMetacog] = React.useState<MetacognitionReport | null>(null);
  const [slices, setSlices] = React.useState<CounterfactualSlice[]>([]);

  const [selectedPatchId, setSelectedPatchId] = React.useState<string>("");
  const [useLLMReplay, setUseLLMReplay] = React.useState<boolean>(false);
  const [replayReport, setReplayReport] = React.useState<CounterfactualReplayReport | null>(null);

  React.useEffect(() => {
    if (!selectedPatchId && promptPatches.length > 0) {
      setSelectedPatchId(promptPatches[0].id);
    }
  }, [promptPatches, selectedPatchId]);

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [macroResp, prResp, mcResp, slResp] = await Promise.all([
        api.evolutionMacros(macroStatusFilter === "all" ? undefined : macroStatusFilter),
        api.evolutionProcessRewards(undefined, 20),
        api.evolutionMetacognition(),
        api.evolutionCounterfactualSlices(undefined, 30),
      ]);
      setMacros(macroResp.macros ?? []);
      setAllowedTools(macroResp.allowed_tools ?? []);
      setProcessReports(prResp.reports ?? []);
      setMetacog(mcResp);
      setSlices(slResp.slices ?? []);
    } catch (err) {
      toast.error(`加载元认知/宏管道数据失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setLoading(false);
    }
  }, [macroStatusFilter]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const handleMineMacros = async () => {
    setBusy("mine");
    try {
      const res = await api.evolutionMacrosMine({ min_occurrences: 2 });
      toast.success(
        res.count > 0
          ? `已从高产出轨迹挖掘 ${res.count} 条新宏草稿（需审批后激活）`
          : "未发现新的高频可复用只读链路草稿",
      );
      await loadAll();
    } catch (err) {
      toast.error(`挖掘宏草稿失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(null);
    }
  };

  const handleApproveMacro = async (id: string) => {
    setBusy(`approve:${id}`);
    try {
      await api.evolutionMacroApprove(id, "operator");
      toast.success("宏管道已审批激活，Worker 可单轮调用 run_macro_playbook");
      await loadAll();
    } catch (err) {
      toast.error(`审批宏失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(null);
    }
  };

  const handleRevertMacro = async (id: string) => {
    setBusy(`revert:${id}`);
    try {
      await api.evolutionMacroRevert(id, "operator");
      toast.success("宏管道已回退停用");
      await loadAll();
    } catch (err) {
      toast.error(`回退宏失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(null);
    }
  };

  const handleReplayCounterfactual = async () => {
    if (!selectedPatchId) {
      toast.error("请先在下方选择一条 Prompt 补丁提案");
      return;
    }
    setBusy("replay");
    try {
      const rep = await api.evolutionCounterfactualReplay({
        patch_id: selectedPatchId,
        max_slices: 20,
        use_llm: useLLMReplay,
      });
      setReplayReport(rep);
      toast.success(
        `反事实回放完成：${rep.slices_total} 条切片，改善 ${rep.flipped_to_correct} / 倒退 ${rep.regressed}`,
      );
    } catch (err) {
      toast.error(`反事实回放失败：${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="space-y-4">
      {/* 1. 元认知校准 & System 1/2 阈值 */}
      <Card className="border-indigo-500/30">
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <CardTitle className="flex items-center gap-2 text-base">
                <Brain className="h-4 w-4 text-indigo-500" />
                元认知概率校准 & System 1 → System 2 自适应收紧
              </CardTitle>
              <CardDescription>
                按角色追踪真实核验样本的 Brier Score、5-bin ECE 与高置信度误报率；当 Brier &gt; 0.25 或过度自信率 &gt; 30% 时自动将慢思考介入阈值从 step 4 收紧到 step 2。
              </CardDescription>
            </div>
            <Button variant="outline" size="sm" onClick={() => void loadAll()} disabled={loading}>
              <RefreshCw className={`mr-1.5 h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              刷新
            </Button>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-4">
            <div className="rounded-md border p-3">
              <div className="text-xs text-muted-foreground">总校准样本</div>
              <div className="mt-1 text-xl font-semibold">{metacog?.total_samples ?? 0}</div>
            </div>
            <div className="rounded-md border p-3">
              <div className="text-xs text-muted-foreground">全局 Brier Score（越低越好）</div>
              <div className="mt-1 text-xl font-semibold">{(metacog?.overall_brier ?? 0).toFixed(4)}</div>
            </div>
            <div className="rounded-md border p-3">
              <div className="text-xs text-muted-foreground">全局 ECE 校准误差</div>
              <div className="mt-1 text-xl font-semibold">{(metacog?.overall_ece ?? 0).toFixed(4)}</div>
            </div>
            <div className="rounded-md border p-3">
              <div className="text-xs text-muted-foreground">高置信度过度自信率</div>
              <div className="mt-1 text-xl font-semibold">
                {((metacog?.overall_overconfidence ?? 0) * 100).toFixed(1)}%
              </div>
            </div>
          </div>

          {!metacog || metacog.agents.length === 0 ? (
            <div className="rounded-md border border-dashed p-4 text-center text-sm text-muted-foreground">
              暂无校准样本（漏洞经复测或人工确认为 confirmed / false_positive 后自动写入）。
            </div>
          ) : (
            <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
              {metacog.agents.map((ag) => (
                <div key={ag.agent_key} className="rounded-md border p-3 text-sm space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-medium">{ag.agent_key}</span>
                    {ag.system2_bias_active ? (
                      <Badge variant="destructive">System 2 收紧 (step {ag.escalate_after_step})</Badge>
                    ) : (
                      <Badge variant="secondary">默认 (step {ag.escalate_after_step})</Badge>
                    )}
                  </div>
                  <div className="grid grid-cols-2 gap-x-3 gap-y-1 text-xs text-muted-foreground">
                    <span>样本：{ag.samples}（真 {ag.confirmed} / 误 {ag.false_positives}）</span>
                    <span>准确率：{(ag.accuracy * 100).toFixed(1)}%</span>
                    <span>Brier：{ag.brier_score.toFixed(4)}</span>
                    <span>ECE：{ag.ece.toFixed(4)}</span>
                    <span>平均置信：{(ag.mean_confidence * 100).toFixed(1)}%</span>
                    <span>过度自信：{(ag.overconfidence_rate * 100).toFixed(1)}%</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 2. Layer-2.5 只读宏管道（Synthesized Macro Playbooks） */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <CardTitle className="flex items-center gap-2 text-base">
                <Wrench className="h-4 w-4 text-emerald-500" />
                Layer-2.5 只读宏管道（Synthesized Macro Playbooks）
              </CardTitle>
              <CardDescription>
                仅允许白名单只读/探测工具（共 {allowedTools.length} 个），草稿需人工审批激活后才供 Worker 单轮调用 run_macro_playbook。
              </CardDescription>
            </div>
            <div className="flex items-center gap-2">
              <Select value={macroStatusFilter} onValueChange={setMacroStatusFilter}>
                <SelectTrigger className="h-8 w-[120px] text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">全部状态</SelectItem>
                  <SelectItem value="draft">待审批草稿</SelectItem>
                  <SelectItem value="active">已激活</SelectItem>
                  <SelectItem value="reverted">已回退</SelectItem>
                </SelectContent>
              </Select>
              <Button size="sm" onClick={() => void handleMineMacros()} disabled={busy === "mine"}>
                <Sparkles className="mr-1.5 h-3.5 w-3.5" />
                {busy === "mine" ? "挖掘中..." : "从轨迹挖掘草稿"}
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          {macros.length === 0 ? (
            <div className="rounded-md border border-dashed p-4 text-center text-sm text-muted-foreground">
              暂无合成宏草稿。点击「从轨迹挖掘草稿」或等待自动进化周期从高产出只读轨迹提取。
            </div>
          ) : (
            <div className="space-y-2.5">
              {macros.map((m) => (
                <div key={m.id} className="rounded-md border p-3 text-sm space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-medium">{m.name}</span>
                      {macroStatusBadge(m.status)}
                      <Badge variant="outline" className="font-mono text-xs">
                        {m.signature}
                      </Badge>
                      {m.domain_tag && (
                        <Badge variant="secondary" className="text-xs">
                          domain: {m.domain_tag}
                        </Badge>
                      )}
                    </div>
                    <div className="flex items-center gap-1.5">
                      {m.status !== "active" && (
                        <Button
                          size="sm"
                          variant="default"
                          className="h-7 text-xs"
                          disabled={busy === `approve:${m.id}`}
                          onClick={() => void handleApproveMacro(m.id)}
                        >
                          <CheckCircle2 className="mr-1 h-3.5 w-3.5" />
                          审批激活
                        </Button>
                      )}
                      {m.status === "active" && (
                        <Button
                          size="sm"
                          variant="outline"
                          className="h-7 text-xs"
                          disabled={busy === `revert:${m.id}`}
                          onClick={() => void handleRevertMacro(m.id)}
                        >
                          <RotateCcw className="mr-1 h-3.5 w-3.5" />
                          回退停用
                        </Button>
                      )}
                    </div>
                  </div>
                  <div className="text-xs text-muted-foreground">{m.description}</div>
                  <div className="flex flex-wrap items-center gap-4 text-xs text-muted-foreground">
                    <span>命中频次：{m.win_count}</span>
                    <span>线上调用：{m.applied_runs}</span>
                    <span>效用分：{m.utility_score.toFixed(2)}</span>
                    <span>更新：{fmtTime(m.updated_at)}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 3. 步骤级过程奖励（Process Reward） */}
      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-base">
            <Gauge className="h-4 w-4 text-sky-500" />
            步骤级过程奖励与信用归因（Process Rewards · 最近 {processReports.length} 条）
          </CardTitle>
          <CardDescription>
            对每次结算轨迹按步骤计算正向发现/负向死循环奖惩，并将有效收益按比例归因至参考 L1 记忆与活跃 Harness² 插件。
          </CardDescription>
        </CardHeader>
        <CardContent>
          {processReports.length === 0 ? (
            <div className="rounded-md border border-dashed p-4 text-center text-sm text-muted-foreground">
              暂无过程奖励记录（Worker 意图结算后自动评分落盘）。
            </div>
          ) : (
            <div className="space-y-2">
              {processReports.slice(0, 10).map((rep) => (
                <div key={rep.run_id} className="rounded-md border p-3 text-xs space-y-1.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="outline" className="font-mono">
                        {rep.agent_key}
                      </Badge>
                      {rep.task_id ? <span>Task #{rep.task_id}</span> : null}
                      {rep.intent_id ? <span>Intent #{rep.intent_id}</span> : null}
                      <span className={rep.total_score >= 0 ? "font-semibold text-emerald-600" : "font-semibold text-rose-600"}>
                        总分 {rep.total_score >= 0 ? "+" : ""}
                        {rep.total_score.toFixed(3)}
                      </span>
                      <span className="text-muted-foreground">
                        效率 {(rep.efficiency_ratio * 100).toFixed(0)}%（+{rep.positive_steps} / -{rep.negative_steps} / 0:{rep.neutral_steps}）
                      </span>
                    </div>
                    <span className="text-muted-foreground">{fmtTime(rep.recorded_at)}</span>
                  </div>
                  {(rep.attributed_memories?.length || rep.attributed_plugins?.length) ? (
                    <div className="flex flex-wrap gap-2 text-muted-foreground">
                      {rep.attributed_memories?.length ? (
                        <span>归因记忆：{rep.attributed_memories.join(", ")}</span>
                      ) : null}
                      {rep.attributed_plugins?.length ? (
                        <span>归因插件：{rep.attributed_plugins.join(", ")}</span>
                      ) : null}
                    </div>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* 4. 反事实历史失败切片与离线回放 */}
      <Card>
        <CardHeader className="pb-3">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="space-y-1">
              <CardTitle className="flex items-center gap-2 text-base">
                <FlaskConical className="h-4 w-4 text-amber-500" />
                反事实历史失败切片 & 补丁离线回放（{slices.length} 条切片）
              </CardTitle>
              <CardDescription>
                自动从零产出停滞意图与误报漏洞中提取脱敏失败现场，支持对 Layer-3 Prompt 补丁做离线反事实回放，并已接入自动 A/B 门禁防止历史倒退。
              </CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Select value={selectedPatchId} onValueChange={setSelectedPatchId}>
                <SelectTrigger className="h-8 w-[240px] text-xs">
                  <SelectValue placeholder="选择待回放 Prompt 补丁" />
                </SelectTrigger>
                <SelectContent>
                  {promptPatches.map((p) => (
                    <SelectItem key={p.id} value={p.id}>
                      [{p.target_agent}] {p.title}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <div className="flex items-center gap-1.5">
                <Switch id="cf-use-llm" checked={useLLMReplay} onCheckedChange={setUseLLMReplay} />
                <Label htmlFor="cf-use-llm" className="text-xs">
                  LLM 真实回放
                </Label>
              </div>
              <Button
                size="sm"
                onClick={() => void handleReplayCounterfactual()}
                disabled={busy === "replay" || !selectedPatchId}
              >
                <Play className="mr-1.5 h-3.5 w-3.5" />
                {busy === "replay" ? "回放中..." : "执行反事实回放"}
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-3">
          {replayReport && (
            <div className="rounded-md border border-amber-500/40 bg-amber-500/5 p-3 text-xs space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2 font-medium">
                  <Activity className="h-3.5 w-3.5 text-amber-600" />
                  <span>回放结果（{replayReport.mode} · {replayReport.target_agent}）</span>
                  <Badge variant={replayReport.passed ? "default" : "destructive"}>
                    {replayReport.passed ? "通过" : "存在倒退/未达标"}
                  </Badge>
                </div>
                <span className="text-muted-foreground">{fmtTime(replayReport.evaluated_at)}</span>
              </div>
              <div className="flex flex-wrap gap-4">
                <span>切片数：{replayReport.slices_total}</span>
                <span>基线通过率：{(replayReport.baseline_pass_rate * 100).toFixed(1)}%</span>
                <span>候选通过率：{(replayReport.candidate_pass_rate * 100).toFixed(1)}%</span>
                <span className="text-emerald-600">反事实纠正：+{replayReport.flipped_to_correct}</span>
                <span className={replayReport.regressed > 0 ? "text-rose-600 font-semibold" : "text-muted-foreground"}>
                  倒退：{replayReport.regressed}
                </span>
              </div>
            </div>
          )}

          {slices.length === 0 ? (
            <div className="rounded-md border border-dashed p-4 text-center text-sm text-muted-foreground">
              暂无历史失败切片（任务出现误报核验或零产出停滞意图时自动脱敏收割）。
            </div>
          ) : (
            <div className="space-y-2">
              {slices.slice(0, 8).map((sl) => (
                <div key={sl.id} className="rounded-md border p-3 text-xs space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <Layers className="h-3.5 w-3.5 text-muted-foreground" />
                      <Badge variant="outline" className="font-mono">
                        {sl.agent_key}
                      </Badge>
                      <Badge variant="secondary">{sl.category}</Badge>
                      {sl.task_id ? <span className="text-muted-foreground">Task #{sl.task_id}</span> : null}
                    </div>
                    <span className="text-muted-foreground">{fmtTime(sl.created_at)}</span>
                  </div>
                  <div>
                    <span className="text-muted-foreground">失败原因：</span>
                    {sl.root_cause}
                  </div>
                  <div>
                    <span className="text-muted-foreground">期望转向：</span>
                    {sl.expected_pivot}
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
