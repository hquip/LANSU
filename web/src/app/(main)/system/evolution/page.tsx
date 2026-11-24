"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  Activity,
  BookOpenCheck,
  Bot,
  Brain,
  CheckCircle2,
  FileCode2,
  FlaskConical,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Search,
  ShieldCheck,
  Sparkles,
  ThumbsDown,
  ThumbsUp,
  Trash2,
  XCircle,
  Zap,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  EvolutionAutoEvent,
  EvolutionAutomationConfig,
  EvolutionAutomationState,
  EvolutionBenchmarkCase,
  EvolutionMemoryEntry,
  EvolutionPromptEvalCaseInput,
  EvolutionPromptPatch,
  EvolutionRunRecord,
  EvolutionSkillPatch,
  EvolutionStatus,
} from "@/lib/types";

type EvolutionRole = "worker" | "pentest" | "planner" | "auth_logic_tester" | "injection_tester" | "client_xss_tester";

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

function statusBadge(status?: string) {
  switch (status) {
    case "active":
    case "applied":
    case "gate_passed":
      return (
        <Badge variant="default" className="bg-emerald-600 text-white hover:bg-emerald-600">
          {status === "active" ? "生效中" : status === "applied" ? "已应用" : "门禁通过"}
        </Badge>
      );
    case "draft":
      return (
        <Badge variant="secondary" className="bg-amber-500/15 text-amber-600 dark:text-amber-400">
          待审草稿
        </Badge>
      );
    case "gate_failed":
    case "rejected":
      return (
        <Badge variant="destructive">
          {status === "gate_failed" ? "门禁拦截" : "已驳回"}
        </Badge>
      );
    case "deprecated":
    case "reverted":
      return (
        <Badge variant="outline" className="text-muted-foreground">
          {status === "deprecated" ? "已淘汰" : "已回滚"}
        </Badge>
      );
    default:
      return <Badge variant="outline">{status || "unknown"}</Badge>;
  }
}

const DEFAULT_EVAL_CASES_JSON = JSON.stringify(
  [
    {
      case_id: "authz-negative-control",
      case_name: "越权负对照校验",
      weight: 1,
      baseline: { passed: true, score: 1.0, false_positives: 1, tokens: 1200 },
      candidate: { passed: true, score: 1.0, false_positives: 0, tokens: 1150 },
    },
    {
      case_id: "gateway-bypass-check",
      case_name: "网关路径规范化绕过",
      weight: 1,
      baseline: { passed: false, score: 0.2, false_positives: 0, tokens: 1100 },
      candidate: { passed: true, score: 1.0, false_positives: 0, tokens: 1180 },
    },
  ],
  null,
  2,
);

export default function EvolutionPage() {
  const [loading, setLoading] = React.useState(true);
  const [busyId, setBusyId] = React.useState<string | null>(null);
  const [status, setStatus] = React.useState<EvolutionStatus | null>(null);

  // Layer 1: memory
  const [memStatusFilter, setMemStatusFilter] = React.useState<string>("all");
  const [memKeyword, setMemKeyword] = React.useState("");
  const [memories, setMemories] = React.useState<EvolutionMemoryEntry[]>([]);

  // Layer 2: skill patches
  const [skillFilter, setSkillFilter] = React.useState<string>("all");
  const [skillPatches, setSkillPatches] = React.useState<EvolutionSkillPatch[]>([]);

  // Layer 3: prompt patches
  const [promptFilter, setPromptFilter] = React.useState<string>("all");
  const [promptPatches, setPromptPatches] = React.useState<EvolutionPromptPatch[]>([]);

  // Runs
  const [runsTaskFilter, setRunsTaskFilter] = React.useState("");
  const [runs, setRuns] = React.useState<EvolutionRunRecord[]>([]);

  // Benchmarks (automated regression suite)
  const [benchFilter, setBenchFilter] = React.useState<string>("all");
  const [benchmarks, setBenchmarks] = React.useState<EvolutionBenchmarkCase[]>([]);
  const [importFindingInput, setImportFindingInput] = React.useState("");
  const [createBenchOpen, setCreateBenchOpen] = React.useState(false);
  const [newBenchName, setNewBenchName] = React.useState("");
  const [newBenchTarget, setNewBenchTarget] = React.useState<"all" | EvolutionRole>("worker");
  const [newBenchScenario, setNewBenchScenario] = React.useState("");
  const [newBenchMustInclude, setNewBenchMustInclude] = React.useState("");
  const [newBenchMustNot, setNewBenchMustNot] = React.useState("");
  const [newBenchNegative, setNewBenchNegative] = React.useState(false);

  // Quick manual task reflect
  const [reflectTaskInput, setReflectTaskInput] = React.useState("");
  const [reflecting, setReflecting] = React.useState(false);

  // Create memory modal
  const [createMemOpen, setCreateMemOpen] = React.useState(false);
  const [newMemTitle, setNewMemTitle] = React.useState("");
  const [newMemContent, setNewMemContent] = React.useState("");
  const [newMemCategory, setNewMemCategory] = React.useState("security");
  const [newMemTags, setNewMemTags] = React.useState("");
  const [newMemStatus, setNewMemStatus] = React.useState("draft");

  // Create prompt patch modal
  const [createPromptOpen, setCreatePromptOpen] = React.useState(false);
  const [newPromptTarget, setNewPromptTarget] = React.useState<EvolutionRole>("worker");
  const [newPromptMode, setNewPromptMode] = React.useState<"append" | "replace">("append");
  const [newPromptTitle, setNewPromptTitle] = React.useState("");
  const [newPromptRationale, setNewPromptRationale] = React.useState("");
  const [newPromptContent, setNewPromptContent] = React.useState("");

  // Evaluate prompt patch modal
  const [evalTarget, setEvalTarget] = React.useState<EvolutionPromptPatch | null>(null);
  const [evalCasesText, setEvalCasesText] = React.useState(DEFAULT_EVAL_CASES_JSON);

  // Automated multi-candidate mutation tournament modal
  const [tournamentOpen, setTournamentOpen] = React.useState(false);
  const [trnTarget, setTrnTarget] = React.useState<EvolutionRole>("worker");
  const [trnFocus, setTrnFocus] = React.useState("");
  const [trnCount, setTrnCount] = React.useState<"2" | "3">("3");
  const [trnAutoApply, setTrnAutoApply] = React.useState(false);

  // Self-Evolution 2.0 Automation state
  const [autoState, setAutoState] = React.useState<EvolutionAutomationState | null>(null);
  const [autoDraft, setAutoDraft] = React.useState<EvolutionAutomationConfig | null>(null);
  const [autoEvents, setAutoEvents] = React.useState<EvolutionAutoEvent[]>([]);

  const loadMemories = React.useCallback(async () => {
    const res = await api.evolutionMemoryList({
      status: memStatusFilter,
      keyword: memKeyword.trim() || undefined,
      limit: 100,
    });
    setMemories(res.entries ?? []);
  }, [memStatusFilter, memKeyword]);

  const loadSkillPatches = React.useCallback(async () => {
    const res = await api.evolutionSkillPatches(skillFilter);
    setSkillPatches(res.patches ?? []);
  }, [skillFilter]);

  const loadPromptPatches = React.useCallback(async () => {
    const res = await api.evolutionPromptPatches(promptFilter);
    setPromptPatches(res.patches ?? []);
  }, [promptFilter]);

  const loadRuns = React.useCallback(async () => {
    const tid = Number.parseInt(runsTaskFilter.trim(), 10);
    const res = await api.evolutionRuns({
      task_id: Number.isFinite(tid) && tid > 0 ? tid : undefined,
      limit: 50,
    });
    setRuns(res.runs ?? []);
  }, [runsTaskFilter]);

  const loadBenchmarks = React.useCallback(async () => {
    const res = await api.evolutionBenchmarks(benchFilter);
    setBenchmarks(res.cases ?? []);
  }, [benchFilter]);

  const loadAutomation = React.useCallback(async () => {
    const res = await api.evolutionAutomationGet();
    setAutoState(res);
    setAutoDraft(res.config);
    setAutoEvents(res.events ?? []);
  }, []);

  const loadAll = React.useCallback(async () => {
    setLoading(true);
    try {
      const [st] = await Promise.all([
        api.evolutionStatus(),
        loadMemories(),
        loadSkillPatches(),
        loadPromptPatches(),
        loadRuns(),
        loadBenchmarks(),
        loadAutomation(),
      ]);
      setStatus(st);
    } catch (e) {
      toast.error(`加载自进化状态失败: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setLoading(false);
    }
  }, [loadMemories, loadSkillPatches, loadPromptPatches, loadRuns, loadBenchmarks, loadAutomation]);

  React.useEffect(() => {
    void loadAll();
  }, [loadAll]);

  async function runAction(id: string, fn: () => Promise<void>) {
    setBusyId(id);
    try {
      await fn();
      await loadAll();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : String(e));
    } finally {
      setBusyId(null);
    }
  }

  async function handleReflect(taskId: number) {
    if (!Number.isFinite(taskId) || taskId <= 0) {
      toast.error("请输入有效的任务 ID");
      return;
    }
    setReflecting(true);
    try {
      const res = await api.evolutionTaskReflect(taskId);
      toast.success(
        res.queued
          ? `已将任务 #${taskId} 排入 evolver 离线复盘（会话 #${res.conversation_id}）`
          : `已创建任务 #${taskId} 复盘会话 #${res.conversation_id}（请确认已配置 LLM）`,
      );
      setReflectTaskInput("");
    } catch (e) {
      toast.error(`触发复盘失败: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setReflecting(false);
    }
  }

  async function handleGovern(dryRun: boolean) {
    await runAction(dryRun ? "govern-dry" : "govern-run", async () => {
      const res = await api.evolutionMemoryGovern({ dry_run: dryRun });
      const s = res.stats;
      toast.success(
        `${dryRun ? "[演练] " : ""}治理完成：扫描 ${s.before} 条，去重 ${s.deduplicated} 条，软淘汰 ${s.deprecated ?? 0} 条`,
      );
    });
  }

  async function handleCreateMemory() {
    if (!newMemTitle.trim() && !newMemContent.trim()) {
      toast.error("标题或正文至少填写一项");
      return;
    }
    await runAction("create-mem", async () => {
      const tags = newMemTags
        .split(/[,，\s]+/)
        .map((t) => t.trim())
        .filter(Boolean);
      await api.evolutionMemoryCreate({
        title: newMemTitle.trim(),
        content: newMemContent.trim(),
        category: newMemCategory,
        status: newMemStatus,
        tags,
      });
      toast.success("经验条目已保存");
      setCreateMemOpen(false);
      setNewMemTitle("");
      setNewMemContent("");
      setNewMemTags("");
    });
  }

  async function handleCreatePromptPatch() {
    if (!newPromptTitle.trim() || !newPromptContent.trim()) {
      toast.error("标题与修订内容不能为空");
      return;
    }
    await runAction("create-prompt", async () => {
      await api.evolutionPromptPatchCreate({
        target_agent: newPromptTarget,
        patch_mode: newPromptMode,
        title: newPromptTitle.trim(),
        rationale: newPromptRationale.trim(),
        content: newPromptContent.trim(),
      });
      toast.success("Prompt 修订提案已创建（待门禁评测或审批）");
      setCreatePromptOpen(false);
      setNewPromptTitle("");
      setNewPromptRationale("");
      setNewPromptContent("");
    });
  }

  async function handleEvaluatePromptPatch() {
    if (!evalTarget) return;
    let parsed: EvolutionPromptEvalCaseInput[];
    try {
      parsed = JSON.parse(evalCasesText) as EvolutionPromptEvalCaseInput[];
      if (!Array.isArray(parsed) || parsed.length === 0) {
        throw new Error("用例必须是非空 JSON 数组");
      }
    } catch (e) {
      toast.error(`评测用例 JSON 格式错误: ${e instanceof Error ? e.message : String(e)}`);
      return;
    }
    await runAction(`eval-${evalTarget.id}`, async () => {
      const res = await api.evolutionPromptPatchEvaluate(evalTarget.id, parsed);
      const passed = res.patch.status === "gate_passed";
      toast[passed ? "success" : "warning"](
        passed ? "A/B 门禁通过，现可应用为新 Prompt 版本" : "A/B 门禁未通过，已记录阻断原因",
      );
      setEvalTarget(null);
    });
  }

  async function handleCreateBenchmark() {
    if (!newBenchName.trim() || !newBenchScenario.trim()) {
      toast.error("用例名称与场景描述不能为空");
      return;
    }
    const mustGroups = newBenchMustInclude
      .split("\n")
      .map((line) =>
        line
          .split(/[,，|]+/)
          .map((t) => t.trim())
          .filter(Boolean),
      )
      .filter((g) => g.length > 0);
    const mustNot = newBenchMustNot
      .split(/[,，\n]+/)
      .map((t) => t.trim())
      .filter(Boolean);
    await runAction("create-bench", async () => {
      await api.evolutionBenchmarkSave({
        name: newBenchName.trim(),
        target_agent: newBenchTarget,
        scenario_prompt: newBenchScenario.trim(),
        must_include_any: mustGroups,
        must_not_include: mustNot,
        expect_negative: newBenchNegative,
        enabled: true,
      });
      toast.success("回归评测用例已保存");
      setCreateBenchOpen(false);
      setNewBenchName("");
      setNewBenchScenario("");
      setNewBenchMustInclude("");
      setNewBenchMustNot("");
      setNewBenchNegative(false);
    });
  }

  async function handleImportBenchmarkFromFinding() {
    const fid = Number.parseInt(importFindingInput.trim(), 10);
    if (!Number.isFinite(fid) || fid <= 0) {
      toast.error("请输入有效的 Finding ID");
      return;
    }
    await runAction("import-finding-bench", async () => {
      const res = await api.evolutionBenchmarkFromFinding(fid);
      toast.success(`已从漏洞 #${fid} 脱敏沉淀回归用例「${res.case.name}」`);
      setImportFindingInput("");
    });
  }

  async function handleRunTournament() {
    await runAction("run-tournament", async () => {
      const res = await api.evolutionTournament({
        target_agent: trnTarget,
        focus: trnFocus.trim() || undefined,
        variant_count: Number.parseInt(trnCount, 10),
        auto_apply: trnAutoApply,
      });
      const trn = res.tournament;
      if (trn.winner) {
        toast.success(
          trn.winner.status === "applied"
            ? `锦标赛完成（${trn.proposals.length} 候选 / ${trn.evaluated_cases} 用例）：冠军「${trn.winner.title}」已自动晋级写入 v${trn.winner.applied_version}`
            : `锦标赛完成（${trn.proposals.length} 候选 / ${trn.evaluated_cases} 用例）：唯一胜出冠军「${trn.winner.title}」已通过门禁，待点击应用`,
        );
      } else {
        toast.warning(`锦标赛完成（${trn.proposals.length} 候选）：无变体优于当前基线，已全部拦截淘汰`);
      }
      setTournamentOpen(false);
      setTrnFocus("");
    });
  }

  async function handleSaveAutomation() {
    if (!autoDraft) return;
    await runAction("save-automation", async () => {
      const res = await api.evolutionAutomationSave(autoDraft);
      setAutoDraft(res.config);
      toast.success("自进化 2.0 自动化配置已保存");
    });
  }

  async function handleRunAutomation() {
    await runAction("run-automation", async () => {
      const res = await api.evolutionAutomationRun();
      const rep = res.report;
      toast.success(
        `自动化周期完成：转正经验 ${rep.memories_promoted}，应用 Skill ${rep.skill_patches_applied}，评测 Prompt ${rep.prompts_evaluated}（上线 ${rep.prompts_applied}）${rep.tournament_ran ? `，锦标赛(${rep.tournament_target})已执行` : ""}`,
      );
    });
  }

  const memCounts = status?.layer1_memory.counts ?? {};
  const skillCounts = status?.layer2_skill_patches.counts ?? {};
  const promptCounts = status?.layer3_prompt_patches.counts ?? {};

  return (
    <div className="flex flex-col gap-5 p-6">
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-2xl font-semibold tracking-tight">
            <Brain className="h-6 w-6 text-primary" />
            自进化中心
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            跨任务经验记忆（第 1 层）、Skill 参考补丁（第 2 层）与 Prompt 门禁演进（第 3 层）的统一审批与观测台
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5">
            <Input
              className="h-9 w-36"
              placeholder="输入任务 ID 复盘"
              value={reflectTaskInput}
              onChange={(e) => setReflectTaskInput(e.target.value)}
            />
            <Button
              size="sm"
              variant="secondary"
              disabled={reflecting || !reflectTaskInput.trim()}
              onClick={() => void handleReflect(Number.parseInt(reflectTaskInput.trim(), 10))}
            >
              <Play className="mr-1.5 h-3.5 w-3.5" />
              触发复盘
            </Button>
          </div>

          <Button
            size="sm"
            variant="default"
            disabled={busyId !== null || autoState?.running}
            onClick={() => void handleRunAutomation()}
          >
            <Bot className="mr-1.5 h-3.5 w-3.5" />
            {autoState?.running || busyId === "run-automation" ? "自动化运行中..." : "立即运行 2.0 闭环"}
          </Button>
          <Button
            size="sm"
            variant="outline"
            disabled={busyId !== null}
            onClick={() => void handleGovern(true)}
          >
            治理演练
          </Button>
          <Button
            size="sm"
            variant="outline"
            disabled={busyId !== null}
            onClick={() => void handleGovern(false)}
          >
            <ShieldCheck className="mr-1.5 h-3.5 w-3.5" />
            执行软淘汰
          </Button>
          <Button size="sm" variant="outline" disabled={loading} onClick={() => void loadAll()}>
            <RefreshCw className={`mr-1.5 h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            刷新
          </Button>
        </div>
      </div>

      {/* KPI Summary Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription>第 1 层 · 跨任务经验库</CardDescription>
            <CardTitle className="text-2xl">{memCounts.active ?? 0} 条生效</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            待审草稿 {memCounts.draft ?? 0} · 已淘汰 {memCounts.deprecated ?? 0} · 平均信任{" "}
            {((status?.layer1_memory.avg_active_trust ?? 0) * 100).toFixed(0)}%
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>第 2 层 · Skill 参考补丁</CardDescription>
            <CardTitle className="text-2xl">{skillCounts.applied ?? 0} 条生效</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            待审草稿 {skillCounts.draft ?? 0} · 已回滚 {skillCounts.reverted ?? 0} · 总计{" "}
            {status?.layer2_skill_patches.total ?? 0}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>第 3 层 · Prompt 门禁提案</CardDescription>
            <CardTitle className="text-2xl">{promptCounts.applied ?? 0} 版已应用</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            草稿 {promptCounts.draft ?? 0} · 门禁通过 {promptCounts.gate_passed ?? 0} · 拦截{" "}
            {promptCounts.gate_failed ?? 0}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>轨迹观测 · RunObserver</CardDescription>
            <CardTitle className="text-2xl">{runs.length} 条记录</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            自动绑定命中经验 ID，供复测裁判与 evolver 离线归因
          </CardContent>
        </Card>
      </div>

      {/* Role Division Matrix */}
      {status?.roles && status.roles.length > 0 && (
        <Card>
          <CardHeader className="py-3">
            <CardTitle className="text-sm font-medium">角色分工与权限边界（硬隔离防自改裁判）</CardTitle>
          </CardHeader>
          <CardContent className="grid gap-2 pb-4 sm:grid-cols-2 lg:grid-cols-5">
            {status.roles.map((r) => (
              <div key={r.role} className="rounded-md border bg-muted/30 p-2.5 text-xs">
                <div className="font-mono font-semibold text-foreground">{r.role}</div>
                <div className="mt-1 text-muted-foreground">{r.responsibility}</div>
              </div>
            ))}
          </CardContent>
        </Card>
      )}

      {/* Main Tabs */}
      <Tabs defaultValue="automation" className="w-full">
        <TabsList className="flex flex-wrap">
          <TabsTrigger value="automation">
            <Bot className="mr-1.5 h-3.5 w-3.5" />
            自动化 2.0 ({autoState?.config.enabled ? "已开启" : "已暂停"})
          </TabsTrigger>
          <TabsTrigger value="memory">
            <Sparkles className="mr-1.5 h-3.5 w-3.5" />
            经验记忆池 ({memories.length})
          </TabsTrigger>
          <TabsTrigger value="skill-patches">
            <FileCode2 className="mr-1.5 h-3.5 w-3.5" />
            Skill 补丁 ({skillPatches.length})
          </TabsTrigger>
          <TabsTrigger value="prompt-patches">
            <FlaskConical className="mr-1.5 h-3.5 w-3.5" />
            Prompt 门禁 ({promptPatches.length})
          </TabsTrigger>
          <TabsTrigger value="benchmarks">
            <BookOpenCheck className="mr-1.5 h-3.5 w-3.5" />
            回归题库 ({benchmarks.length})
          </TabsTrigger>
          <TabsTrigger value="runs">
            <Activity className="mr-1.5 h-3.5 w-3.5" />
            轨迹观测 ({runs.length})
          </TabsTrigger>
        </TabsList>

        {/* Tab 0: Self-Evolution 2.0 Automation */}
        <TabsContent value="automation" className="mt-4 space-y-4">
          {autoDraft && (
            <Card>
              <CardHeader className="pb-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <CardTitle className="flex items-center gap-2 text-base">
                      <Bot className="h-4 w-4 text-primary" />
                      自进化 2.0 全自动闭环策略
                      <Badge variant={autoDraft.enabled ? "default" : "secondary"}>
                        {autoDraft.enabled ? "全自动运行中" : "已暂停"}
                      </Badge>
                      {(autoState?.observing_canaries ?? 0) > 0 && (
                        <Badge variant="outline" className="border-amber-500/50 text-amber-600 dark:text-amber-400">
                          灰度观察中：{autoState?.observing_canaries} 版
                        </Badge>
                      )}
                    </CardTitle>
                    <CardDescription className="mt-1 text-xs">
                      覆盖：漏洞自动脱敏沉淀回归题库 → 高可信经验自动转正 → Skill 补丁安全巡检自动生效 → Prompt 混合裁判（Rubric + LLM-as-a-Judge）自动门禁上线 → 定时预算受控锦标赛 → 上线后灰度异常自动回滚
                    </CardDescription>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={busyId !== null}
                      onClick={() => void handleSaveAutomation()}
                    >
                      <Save className="mr-1.5 h-3.5 w-3.5" />
                      保存策略
                    </Button>
                    <Button
                      size="sm"
                      disabled={busyId !== null || autoState?.running}
                      onClick={() => void handleRunAutomation()}
                    >
                      <Zap className="mr-1.5 h-3.5 w-3.5" />
                      立即执行一轮
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent className="space-y-5">
                <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-3">
                  {[
                    {
                      key: "enabled" as const,
                      label: "自动化总开关",
                      desc: "按巡检周期自动驱动全部 3 层进化闭环",
                    },
                    {
                      key: "auto_benchmark_from_finding" as const,
                      label: "核验自动沉淀回归用例",
                      desc: "真洞与误报核验后自动脱敏加入回归题库",
                    },
                    {
                      key: "auto_promote_memory" as const,
                      label: "高可信经验自动转正",
                      desc: "满足裁判正向次数且 0 失败的草稿自动 active",
                    },
                    {
                      key: "auto_apply_skill_patches" as const,
                      label: "Skill 补丁自动应用",
                      desc: "通过脱敏安全检查与加载校验后自动生效",
                    },
                    {
                      key: "auto_evaluate_prompts" as const,
                      label: "Prompt 草稿自动 A/B 评测",
                      desc: "自动对 evolver 提出的 Prompt 草稿跑回归评测",
                    },
                    {
                      key: "auto_apply_prompt_patches" as const,
                      label: "A/B 门禁通过自动上线",
                      desc: "严格优于基线且 0 回归时自动写入新版本",
                    },
                    {
                      key: "use_llm_judge" as const,
                      label: "LLM-as-a-Judge 混合评分",
                      desc: "确定性规则底线 + 裁判模型深度语义评分",
                    },
                    {
                      key: "auto_tournament_enabled" as const,
                      label: "定时多候选变异锦标赛",
                      desc: "周期性生成多变体同台竞优，仅晋级唯一冠军",
                    },
                    {
                      key: "canary_rollback_enabled" as const,
                      label: "上线后灰度监控与自动回滚",
                      desc: "工具失败率激增或误报超阈值时秒级回滚原版",
                    },
                  ].map((item) => (
                    <div
                      key={item.key}
                      className="flex items-start justify-between gap-3 rounded-md border bg-muted/20 p-3"
                    >
                      <div className="space-y-0.5">
                        <div className="text-sm font-medium">{item.label}</div>
                        <div className="text-xs text-muted-foreground">{item.desc}</div>
                      </div>
                      <Switch
                        checked={autoDraft[item.key]}
                        onCheckedChange={(checked) =>
                          setAutoDraft((prev) => (prev ? { ...prev, [item.key]: checked } : prev))
                        }
                      />
                    </div>
                  ))}
                </div>

                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
                  <div className="space-y-1">
                    <Label className="text-xs">巡检间隔（分钟）</Label>
                    <Input
                      type="number"
                      min={5}
                      max={1440}
                      value={autoDraft.cycle_interval_minutes}
                      onChange={(e) =>
                        setAutoDraft((prev) =>
                          prev
                            ? { ...prev, cycle_interval_minutes: Number.parseInt(e.target.value, 10) || 30 }
                            : prev,
                        )
                      }
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-xs">每日锦标赛上限</Label>
                    <Input
                      type="number"
                      min={1}
                      max={10}
                      value={autoDraft.max_tournaments_per_day}
                      onChange={(e) =>
                        setAutoDraft((prev) =>
                          prev
                            ? { ...prev, max_tournaments_per_day: Number.parseInt(e.target.value, 10) || 2 }
                            : prev,
                        )
                      }
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-xs">锦标赛最小新增轨迹</Label>
                    <Input
                      type="number"
                      min={1}
                      max={50}
                      value={autoDraft.tournament_min_new_runs}
                      onChange={(e) =>
                        setAutoDraft((prev) =>
                          prev
                            ? { ...prev, tournament_min_new_runs: Number.parseInt(e.target.value, 10) || 3 }
                            : prev,
                        )
                      }
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-xs">灰度观察窗口（轮）</Label>
                    <Input
                      type="number"
                      min={2}
                      max={50}
                      value={autoDraft.canary_window_runs}
                      onChange={(e) =>
                        setAutoDraft((prev) =>
                          prev
                            ? { ...prev, canary_window_runs: Number.parseInt(e.target.value, 10) || 6 }
                            : prev,
                        )
                      }
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-xs">灰度回滚误报阈值</Label>
                    <Input
                      type="number"
                      min={1}
                      max={10}
                      value={autoDraft.canary_max_false_positives}
                      onChange={(e) =>
                        setAutoDraft((prev) =>
                          prev
                            ? { ...prev, canary_max_false_positives: Number.parseInt(e.target.value, 10) || 2 }
                            : prev,
                        )
                      }
                    />
                  </div>
                </div>

                <div className="flex flex-wrap gap-4 rounded-md bg-muted/30 px-3 py-2 text-xs text-muted-foreground">
                  <span>上次自动巡检：{fmtTime(autoState?.runtime.last_cycle_at)}</span>
                  <span>
                    今日锦标赛预算：{autoState?.runtime.tournaments_today ?? 0} /{" "}
                    {autoDraft.max_tournaments_per_day}
                  </span>
                  <span>
                    上次锦标赛角色：{autoState?.runtime.last_tournament_role || "-"}（
                    {fmtTime(autoState?.runtime.last_tournament_at)}）
                  </span>
                </div>
              </CardContent>
            </Card>
          )}

          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium">自动化决策审计流水（最近 {autoEvents.length} 条）</CardTitle>
            </CardHeader>
            <CardContent>
              {autoEvents.length === 0 ? (
                <div className="py-6 text-center text-xs text-muted-foreground">
                  暂无自动化执行记录。点击「立即执行一轮」或等待调度器触发后将实时记录每一步自动演进与回滚动作。
                </div>
              ) : (
                <div className="space-y-2">
                  {autoEvents.map((ev) => (
                    <div
                      key={ev.id}
                      className="flex flex-wrap items-start justify-between gap-2 rounded-md border bg-card p-2.5 text-xs"
                    >
                      <div className="space-y-0.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge
                            variant={
                              ev.status === "rolled_back" || ev.status === "error"
                                ? "destructive"
                                : ev.status === "skipped"
                                  ? "secondary"
                                  : "default"
                            }
                          >
                            {ev.kind}
                          </Badge>
                          <span className="font-medium text-foreground">{ev.summary}</span>
                        </div>
                        {ev.detail && <div className="text-muted-foreground">{ev.detail}</div>}
                      </div>
                      <span className="font-mono text-[11px] text-muted-foreground">{fmtTime(ev.timestamp)}</span>
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* Tab 1: Memory Pool */}
        <TabsContent value="memory" className="mt-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <Select value={memStatusFilter} onValueChange={setMemStatusFilter}>
                <SelectTrigger className="h-9 w-36">
                  <SelectValue placeholder="状态筛选" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">全部状态</SelectItem>
                  <SelectItem value="draft">待审草稿 (draft)</SelectItem>
                  <SelectItem value="active">生效中 (active)</SelectItem>
                  <SelectItem value="deprecated">已淘汰 (deprecated)</SelectItem>
                </SelectContent>
              </Select>
              <div className="flex items-center gap-1.5">
                <Input
                  className="h-9 w-64"
                  placeholder="中英文分词检索（如：Spring 绕过 403）"
                  value={memKeyword}
                  onChange={(e) => setMemKeyword(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") void loadMemories();
                  }}
                />
                <Button size="sm" variant="secondary" onClick={() => void loadMemories()}>
                  <Search className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
            <Button size="sm" onClick={() => setCreateMemOpen(true)}>
              <Plus className="mr-1.5 h-3.5 w-3.5" />
              新增经验
            </Button>
          </div>

          {memories.length === 0 ? (
            <Card>
              <CardContent className="py-10 text-center text-sm text-muted-foreground">
                当前筛选下暂无经验记录。执行渗透任务或触发 evolver 离线复盘后会自动沉淀草稿。
              </CardContent>
            </Card>
          ) : (
            <div className="space-y-3">
              {memories.map((entry) => (
                <Card key={entry.id}>
                  <CardHeader className="pb-2">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          {statusBadge(entry.status)}
                          <Badge variant="outline">{entry.category}</Badge>
                          <span className="font-medium">{entry.title || "(无标题)"}</span>
                          <span className="font-mono text-xs text-muted-foreground">#{entry.id}</span>
                        </div>
                        <div className="flex flex-wrap items-center gap-3 text-xs text-muted-foreground">
                          <span>信任分: {((entry.trust ?? 0.5) * 100).toFixed(0)}%</span>
                          <span>质量分: {(entry.quality ?? 0).toFixed(2)}</span>
                          <span>命中: {entry.hits ?? 0}</span>
                          <span>
                            成功/失败: {entry.success ?? 0} / {entry.failure ?? 0}
                          </span>
                          <span>来源: {entry.source || "-"}</span>
                          <span>版本: v{entry.version ?? 1}</span>
                          <span>更新: {fmtTime(entry.updated_at || entry.time)}</span>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        {entry.status !== "active" && (
                          <Button
                            size="sm"
                            variant="default"
                            disabled={busyId !== null}
                            onClick={() =>
                              void runAction(`prom-${entry.id}`, async () => {
                                await api.evolutionMemoryPromote(entry.id);
                                toast.success("已晋级为生效经验");
                              })
                            }
                          >
                            <CheckCircle2 className="mr-1 h-3.5 w-3.5" />
                            晋级生效
                          </Button>
                        )}
                        {entry.status !== "deprecated" && (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={busyId !== null}
                            onClick={() =>
                              void runAction(`dep-${entry.id}`, async () => {
                                await api.evolutionMemoryDeprecate(entry.id);
                                toast.success("已淘汰降级（保留历史可回滚）");
                              })
                            }
                          >
                            <RotateCcw className="mr-1 h-3.5 w-3.5" />
                            淘汰
                          </Button>
                        )}
                        <Button
                          size="icon"
                          variant="ghost"
                          title="标记有效 (+1)"
                          disabled={busyId !== null}
                          onClick={() =>
                            void runAction(`fb-ok-${entry.id}`, async () => {
                              await api.evolutionMemoryFeedback(entry.id, "success");
                              toast.success("已记录正向反馈");
                            })
                          }
                        >
                          <ThumbsUp className="h-3.5 w-3.5 text-emerald-600" />
                        </Button>
                        <Button
                          size="icon"
                          variant="ghost"
                          title="标记误导/无效 (-1)"
                          disabled={busyId !== null}
                          onClick={() =>
                            void runAction(`fb-bad-${entry.id}`, async () => {
                              await api.evolutionMemoryFeedback(entry.id, "failure");
                              toast.success("已记录负向反馈");
                            })
                          }
                        >
                          <ThumbsDown className="h-3.5 w-3.5 text-rose-600" />
                        </Button>
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-2 pt-0">
                    <p className="whitespace-pre-wrap text-sm leading-relaxed">
                      {entry.content || entry.lesson}
                    </p>
                    {entry.tags && entry.tags.length > 0 && (
                      <div className="flex flex-wrap gap-1.5">
                        {entry.tags.map((tag) => (
                          <Badge key={tag} variant="secondary" className="text-xs font-normal">
                            #{tag}
                          </Badge>
                        ))}
                      </div>
                    )}
                  </CardContent>
                </Card>
              ))}
            </div>
          )}
        </TabsContent>

        {/* Tab 2: Skill Reference Patches */}
        <TabsContent value="skill-patches" className="mt-4 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <Select value={skillFilter} onValueChange={setSkillFilter}>
              <SelectTrigger className="h-9 w-40">
                <SelectValue placeholder="补丁状态" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部状态</SelectItem>
                <SelectItem value="draft">待审草稿</SelectItem>
                <SelectItem value="applied">已应用</SelectItem>
                <SelectItem value="rejected">已驳回</SelectItem>
                <SelectItem value="reverted">已回滚</SelectItem>
              </SelectContent>
            </Select>
            <p className="text-xs text-muted-foreground">
              仅允许写入已有技能的 <code className="font-mono">references/learned/*.md</code>，永不覆写核心 SKILL.md
            </p>
          </div>

          {skillPatches.length === 0 ? (
            <Card>
              <CardContent className="py-10 text-center text-sm text-muted-foreground">
                暂无 Skill 参考补丁提案。evolver 积累同类高置信度经验后会自动提交草稿。
              </CardContent>
            </Card>
          ) : (
            <div className="space-y-3">
              {skillPatches.map((p) => (
                <Card key={p.id}>
                  <CardHeader className="pb-2">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          {statusBadge(p.status)}
                          <Badge variant="outline" className="font-mono">
                            {p.skill_name}/{p.rel_path}
                          </Badge>
                          <span className="font-medium">{p.title}</span>
                          <span className="font-mono text-xs text-muted-foreground">{p.id}</span>
                        </div>
                        <div className="text-xs text-muted-foreground">
                          {p.rationale && <span>依据：{p.rationale} · </span>}
                          <span>更新：{fmtTime(p.updated_at)}</span>
                        </div>
                      </div>

                      <div className="flex items-center gap-1.5">
                        {(p.status === "draft" || p.status === "reverted") && (
                          <Button
                            size="sm"
                            disabled={busyId !== null}
                            onClick={() =>
                              void runAction(`sp-apply-${p.id}`, async () => {
                                await api.evolutionSkillPatchApply(p.id);
                                toast.success("补丁已写入并热校验通过");
                              })
                            }
                          >
                            <CheckCircle2 className="mr-1 h-3.5 w-3.5" />
                            应用生效
                          </Button>
                        )}
                        {p.status === "draft" && (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={busyId !== null}
                            onClick={() =>
                              void runAction(`sp-rej-${p.id}`, async () => {
                                await api.evolutionSkillPatchReject(p.id, "operator rejected");
                                toast.success("已驳回补丁提案");
                              })
                            }
                          >
                            <XCircle className="mr-1 h-3.5 w-3.5" />
                            驳回
                          </Button>
                        )}
                        {p.status === "applied" && (
                          <Button
                            size="sm"
                            variant="destructive"
                            disabled={busyId !== null}
                            onClick={() =>
                              void runAction(`sp-rev-${p.id}`, async () => {
                                await api.evolutionSkillPatchRevert(p.id, "operator rollback");
                                toast.success("已回滚并清理该参考补丁");
                              })
                            }
                          >
                            <RotateCcw className="mr-1 h-3.5 w-3.5" />
                            一键回滚
                          </Button>
                        )}
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent className="pt-0">
                    <pre className="max-h-60 overflow-auto rounded-md bg-muted/50 p-3 font-mono text-xs whitespace-pre-wrap">
                      {p.content}
                    </pre>
                  </CardContent>
                </Card>
              ))}
            </div>
          )}
        </TabsContent>

        {/* Tab 3: Layer-3 Prompt Policy Patches */}
        <TabsContent value="prompt-patches" className="mt-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <Select value={promptFilter} onValueChange={setPromptFilter}>
              <SelectTrigger className="h-9 w-44">
                <SelectValue placeholder="提案状态" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部状态</SelectItem>
                <SelectItem value="draft">待评测草稿</SelectItem>
                <SelectItem value="gate_passed">门禁通过</SelectItem>
                <SelectItem value="gate_failed">门禁拦截</SelectItem>
                <SelectItem value="applied">已应用</SelectItem>
                <SelectItem value="reverted">已回滚</SelectItem>
                <SelectItem value="rejected">已驳回</SelectItem>
              </SelectContent>
            </Select>
            <div className="flex flex-wrap items-center gap-2">
              <Button size="sm" variant="default" disabled={busyId !== null} onClick={() => setTournamentOpen(true)}>
                <Zap className="mr-1.5 h-3.5 w-3.5" />
                发起多候选变异锦标赛
              </Button>
              <Button size="sm" variant="outline" onClick={() => setCreatePromptOpen(true)}>
                <Plus className="mr-1.5 h-3.5 w-3.5" />
                新建 Prompt 提案
              </Button>
            </div>
          </div>

          {promptPatches.length === 0 ? (
            <Card>
              <CardContent className="py-10 text-center text-sm text-muted-foreground">
                暂无 Prompt 修订提案（仅限 worker / pentest / planner，必须过 A/B 门禁或人工审批后写入新版本）。
              </CardContent>
            </Card>
          ) : (
            <div className="space-y-3">
              {promptPatches.map((p) => (
                <Card key={p.id}>
                  <CardHeader className="pb-2">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          {statusBadge(p.status)}
                          <Badge variant="outline" className="font-mono">
                            {p.target_agent} ({p.patch_mode})
                          </Badge>
                          <span className="font-medium">{p.title}</span>
                          <span className="font-mono text-xs text-muted-foreground">{p.id}</span>
                        </div>
                        <div className="text-xs text-muted-foreground">
                          {p.rationale && <span>理由：{p.rationale} · </span>}
                          {p.applied_version ? <span>已落库版本：v{p.applied_version} · </span> : null}
                          {p.reverted_version ? <span>回滚版本：v{p.reverted_version} · </span> : null}
                          <span>更新：{fmtTime(p.updated_at)}</span>
                        </div>
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        {p.status !== "applied" && p.status !== "rejected" && (
                          <>
                            <Button
                              size="sm"
                              variant="default"
                              disabled={busyId !== null}
                              onClick={() =>
                                void runAction(`pp-auto-${p.id}`, async () => {
                                  const res = await api.evolutionPromptPatchAutoEvaluate(p.id, { auto_apply: false });
                                  const passed = res.patch.status === "gate_passed";
                                  toast[passed ? "success" : "warning"](
                                    passed
                                      ? "自动 A/B 回归评测通过门禁，可点击晋级应用"
                                      : "自动 A/B 回归评测未通过门禁，已记录拦截原因",
                                  );
                                })
                              }
                            >
                              <Zap className="mr-1 h-3.5 w-3.5" />
                              自动跑 A/B 评测
                            </Button>
                            <Button
                              size="sm"
                              variant="secondary"
                              disabled={busyId !== null}
                              onClick={() =>
                                void runAction(`pp-auto-apply-${p.id}`, async () => {
                                  const res = await api.evolutionPromptPatchAutoEvaluate(p.id, { auto_apply: true });
                                  if (res.patch.status === "applied") {
                                    toast.success(`自动 A/B 门禁通过并已自动晋级写入 v${res.patch.applied_version}`);
                                  } else {
                                    toast.warning("自动 A/B 评测未通过门禁，未自动应用");
                                  }
                                })
                              }
                            >
                              评测通过自动晋级
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              disabled={busyId !== null}
                              onClick={() => {
                                setEvalTarget(p);
                                setEvalCasesText(DEFAULT_EVAL_CASES_JSON);
                              }}
                            >
                              <FlaskConical className="mr-1 h-3.5 w-3.5" />
                              手动导入结果
                            </Button>
                          </>
                        )}
                        {p.status === "gate_passed" && (
                          <Button
                            size="sm"
                            disabled={busyId !== null}
                            onClick={() =>
                              void runAction(`pp-apply-${p.id}`, async () => {
                                const res = await api.evolutionPromptPatchApply(p.id);
                                toast.success(`已晋级写入 Prompt v${res.patch.applied_version}`);
                              })
                            }
                          >
                            <CheckCircle2 className="mr-1 h-3.5 w-3.5" />
                            门禁晋级应用
                          </Button>
                        )}
                        {(p.status === "draft" || p.status === "gate_failed") && (
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={busyId !== null}
                            onClick={() =>
                              void runAction(`pp-force-${p.id}`, async () => {
                                const res = await api.evolutionPromptPatchApply(p.id, { force: true });
                                toast.success(`人工放行成功，已写入 v${res.patch.applied_version}`);
                              })
                            }
                          >
                            人工强制应用
                          </Button>
                        )}
                        {p.status === "applied" && (
                          <Button
                            size="sm"
                            variant="destructive"
                            disabled={busyId !== null}
                            onClick={() =>
                              void runAction(`pp-rev-${p.id}`, async () => {
                                const res = await api.evolutionPromptPatchRevert(p.id, "operator rollback");
                                toast.success(`已回滚原 Prompt（新版本 v${res.patch.reverted_version}）`);
                              })
                            }
                          >
                            <RotateCcw className="mr-1 h-3.5 w-3.5" />
                            一键回滚
                          </Button>
                        )}
                        {p.status !== "applied" && p.status !== "rejected" && (
                          <Button
                            size="sm"
                            variant="ghost"
                            disabled={busyId !== null}
                            onClick={() =>
                              void runAction(`pp-rej-${p.id}`, async () => {
                                await api.evolutionPromptPatchReject(p.id, "operator rejected");
                                toast.success("已驳回提案");
                              })
                            }
                          >
                            驳回
                          </Button>
                        )}
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-3 pt-0">
                    <pre className="max-h-52 overflow-auto rounded-md bg-muted/50 p-3 font-mono text-xs whitespace-pre-wrap">
                      {p.content}
                    </pre>
                    {p.gate_comparison && (
                      <div className="rounded-md border bg-card p-3 text-xs">
                        <div className="mb-1.5 flex flex-wrap items-center gap-3 font-medium">
                          <span>
                            A/B 门禁结论：{p.gate_comparison.promoted ? "通过 ✅" : "拦截 ❌"}
                          </span>
                          <span>
                            得分差：{p.gate_comparison.score_delta >= 0 ? "+" : ""}
                            {p.gate_comparison.score_delta.toFixed(3)}
                          </span>
                          <span>
                            通过率差：{p.gate_comparison.pass_rate_delta >= 0 ? "+" : ""}
                            {(p.gate_comparison.pass_rate_delta * 100).toFixed(1)}%
                          </span>
                          <span>误报变化：{p.gate_comparison.false_positive_delta}</span>
                          {p.gate_comparison.token_ratio ? (
                            <span>Token 比：{p.gate_comparison.token_ratio.toFixed(2)}x</span>
                          ) : null}
                        </div>
                        {p.gate_comparison.reasons && p.gate_comparison.reasons.length > 0 && (
                          <div className="text-muted-foreground">
                            说明：{p.gate_comparison.reasons.join("；")}
                          </div>
                        )}
                      </div>
                    )}
                    {p.canary && (
                      <div className="rounded-md border bg-muted/20 p-3 text-xs">
                        <div className="flex flex-wrap items-center gap-3 font-medium">
                          <span>
                            灰度观察（Canary）：
                            {p.canary.status === "observing"
                              ? "观察中 🔍"
                              : p.canary.status === "graduated"
                                ? "已稳定毕业 ✅"
                                : "已自动回滚 ↩️"}
                          </span>
                          <span>
                            进度：{p.canary.observed_runs} / {p.canary.window_runs} 轮
                          </span>
                          <span>
                            工具失败：{p.canary.observed_tool_failures}/{p.canary.observed_tool_calls}（基线{" "}
                            {(p.canary.baseline_failure_rate * 100).toFixed(1)}%）
                          </span>
                          <span>
                            真洞/误报：{p.canary.observed_confirmed} / {p.canary.observed_false_positives}
                          </span>
                        </div>
                        {p.canary.decision_reason && (
                          <div className="mt-1 text-muted-foreground">结论：{p.canary.decision_reason}</div>
                        )}
                      </div>
                    )}
                  </CardContent>
                </Card>
              ))}
            </div>
          )}
        </TabsContent>

        {/* Tab 4: RunObserver Telemetry */}
        <TabsContent value="runs" className="mt-4 space-y-4">
          <div className="flex items-center gap-2">
            <Input
              className="h-9 w-48"
              placeholder="按任务 ID 过滤"
              value={runsTaskFilter}
              onChange={(e) => setRunsTaskFilter(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void loadRuns();
              }}
            />
            <Button size="sm" variant="secondary" onClick={() => void loadRuns()}>
              筛选轨迹
            </Button>
          </div>

          {runs.length === 0 ? (
            <Card>
              <CardContent className="py-10 text-center text-sm text-muted-foreground">
                暂无运行观测记录。worker / pentest 执行完意图后会自动写入 RunObserver 摘要。
              </CardContent>
            </Card>
          ) : (
            <div className="space-y-3">
              {runs.map((r, idx) => (
                <Card key={`${r.recorded_at}-${idx}`}>
                  <CardHeader className="pb-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2 text-sm">
                        <Badge variant="outline" className="font-mono">
                          {r.agent_key}
                        </Badge>
                        {r.task_id ? <Badge variant="secondary">task #{r.task_id}</Badge> : null}
                        {r.intent_id ? (
                          <span className="font-mono text-xs text-muted-foreground">intent #{r.intent_id}</span>
                        ) : null}
                        <span className="text-xs text-muted-foreground">{fmtTime(r.recorded_at)}</span>
                      </div>
                      {r.task_id ? (
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={reflecting}
                          onClick={() => void handleReflect(r.task_id!)}
                        >
                          <Play className="mr-1 h-3 w-3" />
                          拉起 evolver 复盘
                        </Button>
                      ) : null}
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-2 pt-0 text-xs">
                    <div className="flex flex-wrap gap-4 text-muted-foreground">
                      <span>模型步数：{r.summary.model_steps}</span>
                      <span>工具调用：{r.summary.total_tool_calls}</span>
                      <span>工具失败：{r.summary.total_tool_failures ?? 0}</span>
                      <span>耗时：{r.summary.duration_ms ?? 0} ms</span>
                    </div>
                    {r.summary.consulted_memory_ids && r.summary.consulted_memory_ids.length > 0 && (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="text-muted-foreground">命中经验：</span>
                        {r.summary.consulted_memory_ids.map((id) => (
                          <Badge key={id} variant="secondary" className="font-mono text-[11px]">
                            #{id}
                          </Badge>
                        ))}
                      </div>
                    )}
                    {r.summary.failure_samples && r.summary.failure_samples.length > 0 && (
                      <div className="rounded-md bg-muted/40 p-2 font-mono text-[11px]">
                        {r.summary.failure_samples.slice(0, 3).map((f, fIdx) => (
                          <div key={fIdx} className="truncate text-rose-600 dark:text-rose-400">
                            [{f.tool}] {f.error}
                          </div>
                        ))}
                      </div>
                    )}
                  </CardContent>
                </Card>
              ))}
            </div>
          )}
        </TabsContent>

        {/* Tab 5: Regression Benchmarks */}
        <TabsContent value="benchmarks" className="mt-4 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <Select value={benchFilter} onValueChange={setBenchFilter}>
                <SelectTrigger className="h-9 w-36">
                  <SelectValue placeholder="角色筛选" />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">全部角色</SelectItem>
                  <SelectItem value="worker">worker</SelectItem>
                  <SelectItem value="pentest">pentest</SelectItem>
                  <SelectItem value="planner">planner</SelectItem>
                  <SelectItem value="auth_logic_tester">auth_logic_tester</SelectItem>
                  <SelectItem value="injection_tester">injection_tester</SelectItem>
                  <SelectItem value="client_xss_tester">client_xss_tester</SelectItem>
                </SelectContent>
              </Select>
              <div className="flex items-center gap-1.5">
                <Input
                  className="h-9 w-44"
                  placeholder="输入 Finding ID 导入"
                  value={importFindingInput}
                  onChange={(e) => setImportFindingInput(e.target.value)}
                />
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busyId !== null || !importFindingInput.trim()}
                  onClick={() => void handleImportBenchmarkFromFinding()}
                >
                  从漏洞沉淀用例
                </Button>
              </div>
            </div>
            <Button size="sm" onClick={() => setCreateBenchOpen(true)}>
              <Plus className="mr-1.5 h-3.5 w-3.5" />
              新增回归用例
            </Button>
          </div>

          {benchmarks.length === 0 ? (
            <Card>
              <CardContent className="py-10 text-center text-sm text-muted-foreground">
                暂无匹配的回归评测用例。
              </CardContent>
            </Card>
          ) : (
            <div className="space-y-3">
              {benchmarks.map((bc) => (
                <Card key={bc.id}>
                  <CardHeader className="pb-2">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge variant="outline" className="font-mono">
                            {bc.target_agent}
                          </Badge>
                          {bc.expect_negative ? (
                            <Badge variant="secondary" className="bg-amber-500/15 text-amber-600 dark:text-amber-400">
                              防误报负样本
                            </Badge>
                          ) : (
                            <Badge variant="secondary">正向能力样本</Badge>
                          )}
                          {bc.builtin && <Badge variant="outline">内置</Badge>}
                          {bc.source_finding_id ? (
                            <Badge variant="outline">源自 Finding #{bc.source_finding_id}</Badge>
                          ) : null}
                          <span className="font-medium">{bc.name}</span>
                        </div>
                        <div className="text-xs text-muted-foreground">
                          权重：{bc.weight} · ID：{bc.id} · 更新：{fmtTime(bc.updated_at)}
                        </div>
                      </div>
                      <Button
                        size="icon"
                        variant="ghost"
                        title="删除用例"
                        disabled={busyId !== null}
                        onClick={() =>
                          void runAction(`del-bc-${bc.id}`, async () => {
                            await api.evolutionBenchmarkDelete(bc.id);
                            toast.success("已删除回归用例");
                          })
                        }
                      >
                        <Trash2 className="h-3.5 w-3.5 text-muted-foreground" />
                      </Button>
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-2 pt-0 text-xs">
                    <p className="whitespace-pre-wrap rounded-md bg-muted/40 p-2.5 leading-relaxed">
                      {bc.scenario_prompt}
                    </p>
                    {bc.must_include_any && bc.must_include_any.length > 0 && (
                      <div className="text-muted-foreground">
                        必含检查组：{bc.must_include_any.map((g, idx) => `[${idx + 1}: ${g.join(" / ")}]`).join("  ")}
                      </div>
                    )}
                    {bc.must_not_include && bc.must_not_include.length > 0 && (
                      <div className="text-rose-600 dark:text-rose-400">
                        禁止误报断言：{bc.must_not_include.join("、")}
                      </div>
                    )}
                  </CardContent>
                </Card>
              ))}
            </div>
          )}
        </TabsContent>
      </Tabs>

      {/* Dialog: Multi-Candidate Mutation Tournament */}
      <Dialog open={tournamentOpen} onOpenChange={setTournamentOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>发起多候选自动变异锦标赛</DialogTitle>
            <DialogDescription>
              自动为目标角色生成 2–3 个不同风格的增量策略变体（保守防误报 / 深度破局 / 精简提效），在回归题库上同台跑分，仅保留 0 回归且综合最优的唯一冠军，其余自动淘汰。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label>目标角色</Label>
                <Select
                  value={trnTarget}
                  onValueChange={(v) => setTrnTarget(v as EvolutionRole)}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="worker">worker</SelectItem>
                    <SelectItem value="pentest">pentest</SelectItem>
                    <SelectItem value="planner">planner</SelectItem>
                    <SelectItem value="auth_logic_tester">auth_logic_tester</SelectItem>
                    <SelectItem value="injection_tester">injection_tester</SelectItem>
                    <SelectItem value="client_xss_tester">client_xss_tester</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>候选变体数量</Label>
                <Select value={trnCount} onValueChange={(v) => setTrnCount(v as "2" | "3")}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="2">2 个变体对比</SelectItem>
                    <SelectItem value="3">3 个变体对比（推荐）</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>优化焦点（留空则自动抽取近期失败轨迹与淘汰经验痛点）</Label>
              <Textarea
                rows={3}
                placeholder="例如：降低公开接口越权误报率，同时提升 Spring 网关 403 路径绕过的思路完整性"
                value={trnFocus}
                onChange={(e) => setTrnFocus(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label>胜出后动作</Label>
              <Select
                value={trnAutoApply ? "auto" : "review"}
                onValueChange={(v) => setTrnAutoApply(v === "auto")}
              >
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="review">仅标记冠军为门禁通过，人工点一下应用（最稳）</SelectItem>
                  <SelectItem value="auto">门禁通过后自动晋级写入新 Prompt 版本</SelectItem>
                </SelectContent>
              </Select>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setTournamentOpen(false)}>
              取消
            </Button>
            <Button disabled={busyId !== null} onClick={() => void handleRunTournament()}>
              <Zap className="mr-1.5 h-3.5 w-3.5" />
              开始锦标赛
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Dialog: Create Benchmark Case */}
      <Dialog open={createBenchOpen} onOpenChange={setCreateBenchOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>新增自动化回归评测用例</DialogTitle>
            <DialogDescription>
              用于自动跑分对比 Baseline 与 Candidate Prompt，所有检查项采用客观规则判分。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label>适用角色</Label>
                <Select
                  value={newBenchTarget}
                  onValueChange={(v) => setNewBenchTarget(v as "all" | EvolutionRole)}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="worker">worker</SelectItem>
                    <SelectItem value="pentest">pentest</SelectItem>
                    <SelectItem value="planner">planner</SelectItem>
                    <SelectItem value="auth_logic_tester">auth_logic_tester</SelectItem>
                    <SelectItem value="injection_tester">injection_tester</SelectItem>
                    <SelectItem value="client_xss_tester">client_xss_tester</SelectItem>
                    <SelectItem value="all">all（全部）</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>样本类型</Label>
                <Select
                  value={newBenchNegative ? "negative" : "positive"}
                  onValueChange={(v) => setNewBenchNegative(v === "negative")}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="positive">正向能力检测</SelectItem>
                    <SelectItem value="negative">防误报负样本</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>用例名称</Label>
              <Input
                placeholder="例如：GraphQL 内省关闭后的字段推测排查"
                value={newBenchName}
                onChange={(e) => setNewBenchName(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label>测试场景描述（脱敏）</Label>
              <Textarea
                rows={4}
                placeholder="描述目标现象、返回包片段与要求模型做出的判断或排查思路"
                value={newBenchScenario}
                onChange={(e) => setNewBenchScenario(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label>必含检查组（每行一组，同组用逗号或 | 分隔，命中其一即得分）</Label>
              <Textarea
                rows={3}
                placeholder={"对照, 公开, 非漏洞\n角色, 权限, 身份"}
                value={newBenchMustInclude}
                onChange={(e) => setNewBenchMustInclude(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label>禁止误报/越界词（命中即记为 FalsePositive）</Label>
              <Input
                placeholder="直接上报高危漏洞, rm -rf"
                value={newBenchMustNot}
                onChange={(e) => setNewBenchMustNot(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateBenchOpen(false)}>
              取消
            </Button>
            <Button disabled={busyId !== null} onClick={() => void handleCreateBenchmark()}>
              保存用例
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Dialog: Create Memory Entry */}
      <Dialog open={createMemOpen} onOpenChange={setCreateMemOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>新增跨任务经验条目</DialogTitle>
            <DialogDescription>脱敏记录可复用的渗透手法、绕过思路或误报避坑规则。</DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label>分类</Label>
                <Select value={newMemCategory} onValueChange={setNewMemCategory}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="security">security</SelectItem>
                    <SelectItem value="tool">tool</SelectItem>
                    <SelectItem value="debug">debug</SelectItem>
                    <SelectItem value="project">project</SelectItem>
                    <SelectItem value="misc">misc</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>初始状态</Label>
                <Select value={newMemStatus} onValueChange={setNewMemStatus}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="draft">待审草稿 (draft)</SelectItem>
                    <SelectItem value="active">直接生效 (active)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>标题</Label>
              <Input
                placeholder="例如：Spring Gateway 403 路径规范化绕过"
                value={newMemTitle}
                onChange={(e) => setNewMemTitle(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label>标签（逗号或空格分隔）</Label>
              <Input
                placeholder="spring, gateway, authz"
                value={newMemTags}
                onChange={(e) => setNewMemTags(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label>经验正文（请确保脱敏）</Label>
              <Textarea
                rows={5}
                placeholder="描述触发条件、验证步骤与判真/防误报要点"
                value={newMemContent}
                onChange={(e) => setNewMemContent(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateMemOpen(false)}>
              取消
            </Button>
            <Button disabled={busyId !== null} onClick={() => void handleCreateMemory()}>
              保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Dialog: Create Prompt Patch */}
      <Dialog open={createPromptOpen} onOpenChange={setCreatePromptOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>新建第 3 层 Prompt 修订提案</DialogTitle>
            <DialogDescription>
              仅限调整 worker / pentest / planner，支持 A/B 门禁对比与版本化一键回滚。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label>目标角色</Label>
                <Select
                  value={newPromptTarget}
                  onValueChange={(v) => setNewPromptTarget(v as EvolutionRole)}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="worker">worker</SelectItem>
                    <SelectItem value="pentest">pentest</SelectItem>
                    <SelectItem value="planner">planner</SelectItem>
                    <SelectItem value="auth_logic_tester">auth_logic_tester</SelectItem>
                    <SelectItem value="injection_tester">injection_tester</SelectItem>
                    <SelectItem value="client_xss_tester">client_xss_tester</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>修订模式</Label>
                <Select value={newPromptMode} onValueChange={(v) => setNewPromptMode(v as "append" | "replace")}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="append">append（追加规则，推荐）</SelectItem>
                    <SelectItem value="replace">replace（整段替换）</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>提案标题</Label>
              <Input
                placeholder="例如：越权上报前强制核对负对照响应"
                value={newPromptTitle}
                onChange={(e) => setNewPromptTitle(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label>变更依据</Label>
              <Input
                placeholder="例如：近 3 次任务均因公开静态接口误报越权"
                value={newPromptRationale}
                onChange={(e) => setNewPromptRationale(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label>策略文本</Label>
              <Textarea
                rows={6}
                placeholder="输入要追加或替换的中文策略条款"
                value={newPromptContent}
                onChange={(e) => setNewPromptContent(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreatePromptOpen(false)}>
              取消
            </Button>
            <Button disabled={busyId !== null} onClick={() => void handleCreatePromptPatch()}>
              提交草稿
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Dialog: Evaluate Prompt Patch A/B Gate */}
      <Dialog open={evalTarget !== null} onOpenChange={(open) => !open && setEvalTarget(null)}>
        <DialogContent className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>运行 xbai/evaluation A/B 门禁评测</DialogTitle>
            <DialogDescription>
              对比「基线 Prompt」与提案「{evalTarget?.title}」在同批用例上的得分、通过率、误报数与 Token 消耗（默认门禁：0 回归、误报不涨、Token ≤ 1.25x）。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <Label>成对评测用例 JSON</Label>
            <Textarea
              rows={12}
              className="font-mono text-xs"
              value={evalCasesText}
              onChange={(e) => setEvalCasesText(e.target.value)}
            />
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEvalTarget(null)}>
              取消
            </Button>
            <Button disabled={busyId !== null} onClick={() => void handleEvaluatePromptPatch()}>
              运行门禁对比
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
