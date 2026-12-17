"use client";

import * as React from "react";
import { toast } from "sonner";
import {
  Activity,
  BookOpenCheck,
  Bot,
  Brain,
  CheckCircle2,
  Cpu,
  FileCode2,
  FlaskConical,
  Layers,
  Lock,
  Play,
  Plus,
  RefreshCw,
  RotateCcw,
  Save,
  Scale,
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
import { NextGenEvolutionPanel } from "@/components/evolution/nextgen-evolution-panel";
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
  ExoStatusResp,
  GraderAnchor,
  GraderStatusResp,
  Harness2CycleRecord,
  Harness2LibraryEntry,
  Harness2Plugin,
  Harness2PluginKind,
  Harness2Status,
  HyperStatusResp,
  RawIntentTraceReport,
  TrustGuardStatusResp,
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

  // Harness² 2.0 Meta-Recursive Engine state
  const [h2Status, setH2Status] = React.useState<Harness2Status | null>(null);
  const [h2ScopeFilter, setH2ScopeFilter] = React.useState<string>("all");
  const [h2Plugins, setH2Plugins] = React.useState<Harness2Plugin[]>([]);
  const [h2Library, setH2Library] = React.useState<Harness2LibraryEntry[]>([]);
  const [h2Cycles, setH2Cycles] = React.useState<Harness2CycleRecord[]>([]);

  // Harness² Double-Blind Refine modal
  const [h2RefineOpen, setH2RefineOpen] = React.useState(false);
  const [h2RefineRole, setH2RefineRole] = React.useState<EvolutionRole>("worker");
  const [h2RefineTaskId, setH2RefineTaskId] = React.useState("");
  const [h2RefineDomain, setH2RefineDomain] = React.useState("");
  const [h2RefineFocus, setH2RefineFocus] = React.useState("");
  const [h2RefineMode, setH2RefineMode] = React.useState<"parallel" | "sequential">("parallel");
  const [h2RefineBudget, setH2RefineBudget] = React.useState<"1" | "2" | "3">("2");
  const [h2RefineAutoApply, setH2RefineAutoApply] = React.useState(true);

  // Harness² Create Plugin modal
  const [h2PluginOpen, setH2PluginOpen] = React.useState(false);
  const [h2NewName, setH2NewName] = React.useState("");
  const [h2NewScope, setH2NewScope] = React.useState<"invariant" | "domain">("invariant");
  const [h2NewDomainTag, setH2NewDomainTag] = React.useState("nextjs");
  const [h2NewKind, setH2NewKind] = React.useState<Harness2PluginKind>("tool_guidance_inject");
  const [h2NewAgents, setH2NewAgents] = React.useState("worker, pentest");
  const [h2NewToolPattern, setH2NewToolPattern] = React.useState("*");
  const [h2NewArgsRegex, setH2NewArgsRegex] = React.useState("");
  const [h2NewResultRegex, setH2NewResultRegex] = React.useState("");
  const [h2NewRequireTool, setH2NewRequireTool] = React.useState("");
  const [h2NewMessage, setH2NewMessage] = React.useState("");
  const [h2NewRationale, setH2NewRationale] = React.useState("");

  // P0: Who Verifies the Verifier? (Anchor Vault & Inspectable PreGrader)
  const [graderState, setGraderState] = React.useState<GraderStatusResp | null>(null);
  const [graderAnchors, setGraderAnchors] = React.useState<GraderAnchor[]>([]);
  const [quickFindingId, setQuickFindingId] = React.useState("");
  const [evolveGraderOpen, setEvolveGraderOpen] = React.useState(false);
  const [evolveGraderFocus, setEvolveGraderFocus] = React.useState("");
  const [anchorModalOpen, setAnchorModalOpen] = React.useState(false);
  const [ancTitle, setAncTitle] = React.useState("");
  const [ancGold, setAncGold] = React.useState<"confirmed" | "false_positive">("false_positive");
  const [ancCategory, setAncCategory] = React.useState("access_control");
  const [ancSummary, setAncSummary] = React.useState("");
  const [ancBaseline, setAncBaseline] = React.useState("");
  const [ancProof, setAncProof] = React.useState("");

  // P1 (Exo) + P2 (Trusting Trust) + P3 (Hyperagents & Meta-Harness)
  const [exoState, setExoState] = React.useState<ExoStatusResp | null>(null);
  const [trustState, setTrustState] = React.useState<TrustGuardStatusResp | null>(null);
  const [hyperState, setHyperState] = React.useState<HyperStatusResp | null>(null);
  const [exoTaskInput, setExoTaskInput] = React.useState("1");
  const [exoProfileInput, setExoProfileInput] = React.useState("waf_stealth_low_rate");
  const [quarantineTaskInput, setQuarantineTaskInput] = React.useState("");
  const [traceTaskInput, setTraceTaskInput] = React.useState("1");
  const [traceIntentInput, setTraceIntentInput] = React.useState("");
  const [traceReport, setTraceReport] = React.useState<RawIntentTraceReport | null>(null);
  const [scoutBudgetInput, setScoutBudgetInput] = React.useState(18);
  const [deepBudgetInput, setDeepBudgetInput] = React.useState(42);
  const [activeTab, setActiveTab] = React.useState<string>("grader");
  const didInitialLoad = React.useRef(false);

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

  const loadHarness2 = React.useCallback(async () => {
    const [st, pl, lib, cyc] = await Promise.all([
      api.harness2Status(),
      api.harness2Plugins({ scope: h2ScopeFilter }),
      api.harness2Library({ limit: 40 }),
      api.harness2Cycles(12),
    ]);
    setH2Status(st);
    setH2Plugins(pl.plugins ?? []);
    setH2Library(lib.entries ?? []);
    setH2Cycles(cyc.cycles ?? []);
  }, [h2ScopeFilter]);

  const loadGrader = React.useCallback(async () => {
    const [gs, ancs] = await Promise.all([api.graderStatus(), api.graderAnchors()]);
    setGraderState(gs);
    setGraderAnchors(ancs.anchors ?? []);
  }, []);

  const loadExoTrustHyper = React.useCallback(async () => {
    const [ex, tr, hy] = await Promise.all([api.exoStatus(), api.trustStatus(), api.hyperStatus()]);
    setExoState(ex);
    setTrustState(tr);
    setHyperState(hy);
    if (hy?.context_policy) {
      setScoutBudgetInput(hy.context_policy.scout_step_budget);
      setDeepBudgetInput(hy.context_policy.deep_verify_step_budget);
    }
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
        loadHarness2(),
        loadGrader(),
        loadExoTrustHyper(),
      ]);
      setStatus(st);
      didInitialLoad.current = true;
    } catch (e) {
      toast.error(`加载自进化状态失败: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setLoading(false);
    }
  }, [loadMemories, loadSkillPatches, loadPromptPatches, loadRuns, loadBenchmarks, loadAutomation, loadHarness2, loadGrader, loadExoTrustHyper]);

  const refreshScoped = React.useCallback(
    async (tab: string, actionId?: string) => {
      const tasks: Promise<unknown>[] = [
        api.evolutionStatus().then((st) => setStatus(st)),
      ];
      if (actionId === "run-automation") {
        tasks.push(loadAutomation(), loadMemories(), loadSkillPatches(), loadPromptPatches(), loadHarness2());
      } else if (actionId?.startsWith("govern-")) {
        tasks.push(loadMemories());
      } else {
        switch (tab) {
          case "grader":
            tasks.push(loadGrader());
            break;
          case "exo-hyper":
            tasks.push(loadExoTrustHyper());
            break;
          case "harness2":
            tasks.push(loadHarness2());
            break;
          case "automation":
            tasks.push(loadAutomation());
            break;
          case "memory":
            tasks.push(loadMemories());
            break;
          case "skill-patches":
            tasks.push(loadSkillPatches());
            break;
          case "prompt-patches":
            tasks.push(loadPromptPatches());
            break;
          case "benchmarks":
            tasks.push(loadBenchmarks());
            break;
          case "runs":
            tasks.push(loadRuns());
            break;
          default:
            tasks.push(loadGrader());
        }
      }
      await Promise.all(tasks);
    },
    [loadAutomation, loadBenchmarks, loadExoTrustHyper, loadGrader, loadHarness2, loadMemories, loadPromptPatches, loadRuns, loadSkillPatches],
  );

  React.useEffect(() => {
    if (!didInitialLoad.current) {
      void loadAll();
    }
  }, [loadAll]);

  React.useEffect(() => {
    if (didInitialLoad.current) void loadMemories().catch(() => {});
  }, [loadMemories]);

  React.useEffect(() => {
    if (didInitialLoad.current) void loadSkillPatches().catch(() => {});
  }, [loadSkillPatches]);

  React.useEffect(() => {
    if (didInitialLoad.current) void loadPromptPatches().catch(() => {});
  }, [loadPromptPatches]);

  React.useEffect(() => {
    if (didInitialLoad.current) void loadRuns().catch(() => {});
  }, [loadRuns]);

  React.useEffect(() => {
    if (didInitialLoad.current) void loadBenchmarks().catch(() => {});
  }, [loadBenchmarks]);

  React.useEffect(() => {
    if (didInitialLoad.current) void loadHarness2().catch(() => {});
  }, [loadHarness2]);

  async function runAction(id: string, fn: () => Promise<void>) {
    setBusyId(id);
    try {
      await fn();
      await refreshScoped(activeTab, id);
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
      const extras: string[] = [];
      if (rep.reflections_promoted) extras.push(`升华反思 ${rep.reflections_promoted}`);
      if (rep.plugins_merged) extras.push(`合并插件 ${rep.plugins_merged}`);
      if (rep.zombies_hibernated) extras.push(`休眠僵尸规则 ${rep.zombies_hibernated}`);
      if (rep.harness2_ran) extras.push(`Harness² 上线 ${rep.harness2_applied ?? 0}`);
      if (rep.tournament_ran) extras.push(`锦标赛(${rep.tournament_target})`);
      toast.success(
        `自动化周期完成：转正经验 ${rep.memories_promoted}，应用 Skill ${rep.skill_patches_applied}，评测 Prompt ${rep.prompts_evaluated}（上线 ${rep.prompts_applied}）${extras.length ? ` · ${extras.join(" · ")}` : ""}`,
      );
    });
  }

  async function handleHarness2Consolidate() {
    await runAction("h2-consolidate", async () => {
      const res = await api.harness2Consolidate();
      const r = res.report;
      toast.success(
        `熵减与反思升华完成：合并重复插件 ${r.merged_duplicates} 条 · 休眠零触发僵尸规则 ${r.hibernated_zombies} 条 · 提炼高频黑板反思 ${r.reflections_promoted} 条`,
      );
    });
  }

  async function handleHarness2Refine() {
    await runAction("h2-refine", async () => {
      const tid = Number.parseInt(h2RefineTaskId.trim(), 10);
      const res = await api.harness2Refine({
        target_agent: h2RefineRole,
        task_id: Number.isFinite(tid) && tid > 0 ? tid : undefined,
        domain_tag: h2RefineDomain.trim() || undefined,
        focus: h2RefineFocus.trim() || undefined,
        mode: h2RefineMode,
        budget_k: Number.parseInt(h2RefineBudget, 10),
        auto_apply: h2RefineAutoApply,
      });
      const cyc = res.cycle;
      toast.success(
        `双盲精炼 ${cyc.cycle_id} 完成：采纳 ${cyc.decision.adopted_ids?.length ?? 0} 条 · 淘汰 ${cyc.decision.rejected_ids?.length ?? 0} 条${cyc.applied_plugins?.length ? ` · 已灰度挂载 ${cyc.applied_plugins.length} 条插件` : ""}`,
      );
      setH2RefineOpen(false);
      setH2RefineFocus("");
    });
  }

  async function handleHarness2SavePlugin() {
    if (!h2NewName.trim() || !h2NewMessage.trim()) {
      toast.error("插件名称与拦截/指引文案不能为空");
      return;
    }
    await runAction("h2-save-plugin", async () => {
      const agents = h2NewAgents
        .split(/[,，\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      await api.harness2SavePlugin({
        name: h2NewName.trim(),
        scope: h2NewScope,
        domain_tag: h2NewScope === "domain" ? h2NewDomainTag.trim() || "nextjs" : "*",
        kind: h2NewKind,
        agents: agents.length ? agents : ["worker", "pentest"],
        tool_pattern: h2NewToolPattern.trim() || "*",
        args_regex: h2NewKind === "before_tool_block" ? h2NewArgsRegex.trim() : undefined,
        result_regex: h2NewKind === "post_tool_hint" ? h2NewResultRegex.trim() : undefined,
        require_tool: h2NewKind === "stop_gate" ? h2NewRequireTool.trim() : undefined,
        message: h2NewMessage.trim(),
        rationale: h2NewRationale.trim() || undefined,
        enabled: true,
        priority: 15,
      });
      toast.success("Harness² 中间件规则已通过良性调用误杀预检并生效");
      setH2PluginOpen(false);
      setH2NewName("");
      setH2NewMessage("");
      setH2NewArgsRegex("");
      setH2NewResultRegex("");
      setH2NewRequireTool("");
      setH2NewRationale("");
    });
  }

  async function handleSaveAnchor() {
    if (!ancTitle.trim() || !ancProof.trim()) {
      toast.error("锚点标题与证明响应片段不能为空");
      return;
    }
    await runAction("save-anchor", async () => {
      await api.graderSaveAnchor({
        title: ancTitle.trim(),
        gold_label: ancGold,
        category: ancCategory,
        summary: ancSummary.trim(),
        baseline_snippet: ancBaseline.trim(),
        proof_snippet: ancProof.trim(),
      });
      toast.success("已锁入物理隔离黄金锚点库并刷新初筛器混淆矩阵");
      setAnchorModalOpen(false);
      setAncTitle("");
      setAncSummary("");
      setAncBaseline("");
      setAncProof("");
    });
  }

  async function handleEvolveGrader() {
    await runAction("evolve-grader", async () => {
      const res = await api.graderEvolve(evolveGraderFocus.trim() || undefined);
      const r = res.run;
      if (r.promoted) {
        toast.success(`双棘轮演化晋级成功：${r.decision_reason}`);
      } else {
        toast.warning(`双棘轮防坍缩门禁已拦截未达标候选：${r.decision_reason}`);
      }
      setEvolveGraderOpen(false);
      setEvolveGraderFocus("");
    });
  }

  const memCounts = status?.layer1_memory.counts ?? {};
  const skillCounts = status?.layer2_skill_patches.counts ?? {};
  const promptCounts = status?.layer3_prompt_patches.counts ?? {};

  return (
    <div className="flex flex-col gap-5 p-0 md:p-2">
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
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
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

        <Card className="border-primary/30 bg-primary/[0.03]">
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-1.5 font-medium text-primary">
              <Cpu className="h-3.5 w-3.5" />
              Harness² · 二阶递归护栏
            </CardDescription>
            <CardTitle className="text-2xl">{h2Status?.plugins.active ?? 0} 条在线</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            跨目标 {h2Status?.plugins.invariant ?? 0} · 领域 {h2Status?.plugins.domain ?? 0} · 拦截触发{" "}
            {h2Status?.plugins.total_triggers ?? 0} 次 · 教训库 {h2Status?.library.total ?? 0}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardDescription>轨迹观测 · 结算闭环</CardDescription>
            <CardTitle className="text-2xl">{runs.length} 条记录</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            绑定经验归因与意图终态业务产出（防空转灰度回滚）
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
      <Tabs value={activeTab} onValueChange={setActiveTab} className="min-w-0 w-full">
        <div className="no-scrollbar max-w-full overflow-x-auto pb-1">
          <TabsList className="w-max min-w-full justify-start sm:w-fit sm:min-w-0">
            <TabsTrigger value="grader">
              <Scale className="mr-1.5 h-3.5 w-3.5" />
              初筛裁判 & 黄金锚点 ({graderState?.anchor_vault.total ?? 0})
            </TabsTrigger>
            <TabsTrigger value="exo-hyper">
              <Zap className="mr-1.5 h-3.5 w-3.5" />
              运行时热切换 & 跨站先验 ({hyperState?.summary.total_pairs ?? 0})
            </TabsTrigger>
            <TabsTrigger value="nextgen">
              <Brain className="mr-1.5 h-3.5 w-3.5" />
              元认知 & 宏管道
            </TabsTrigger>
            <TabsTrigger value="harness2">
              <Cpu className="mr-1.5 h-3.5 w-3.5" />
              Harness² 递归引擎 ({h2Status?.plugins.active ?? 0})
            </TabsTrigger>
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
        </div>

        {/* Tab: P0 Who Verifies the Verifier? (2610.11464) — Anchor Vault & Inspectable Grader */}
        <TabsContent value="grader" className="mt-4 space-y-4">
          <Card className="border-emerald-600/30">
            <CardHeader className="pb-3">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <CardTitle className="flex flex-wrap items-center gap-2 text-base">
                    <Scale className="h-4 w-4 text-emerald-600" />
                    双棘轮可解释漏洞初筛裁判（Who Verifies the Verifier? · P0）
                    <Badge className="bg-emerald-600 font-mono text-[11px] text-white hover:bg-emerald-600">
                      v{graderState?.active_grader.version ?? 1} · {graderState?.active_grader.id ?? "fg-v1"}
                    </Badge>
                    <Badge variant="outline" className="border-emerald-600/40 text-emerald-700 dark:text-emerald-400">
                      <Lock className="mr-1 h-3 w-3" />
                      Agent 物理隔离锚点库（零工具暴露防偷看）
                    </Badge>
                  </CardTitle>
                  <CardDescription className="text-xs leading-relaxed">
                    用「结构差分原语 + 高特异性误报检测器」在 2ms 内对疑似洞执行可审计初筛；裁判自身的任何演化必须暗测通过隐藏黄金锚点库双重防坍缩门禁（防放水全过{" "}
                    <span className="font-mono text-foreground">FP 漏放 = 0%</span> · 防一刀切全杀{" "}
                    <span className="font-mono text-foreground">TP 召回 ≥ 90%</span>）。
                  </CardDescription>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busyId !== null}
                    onClick={() =>
                      void runAction("sync-anchors", async () => {
                        const res = await api.graderSyncVerifiedAnchors();
                        toast.success(`已从数据库人工核验记录同步 ${res.imported} 条黄金锚点`);
                      })
                    }
                  >
                    同步已核验漏洞入库
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busyId !== null}
                    onClick={() =>
                      void runAction("grade-batch", async () => {
                        const res = await api.graderGradeBatch();
                        toast.success(
                          `已完成 ${res.graded} 条漏洞初筛：高可信真洞 ${res.likely_true} 条 · 高疑似误报 ${res.high_fp_risk} 条`,
                        );
                      })
                    }
                  >
                    批量初筛现有漏洞
                  </Button>
                  <Button size="sm" variant="secondary" onClick={() => setAnchorModalOpen(true)}>
                    <Plus className="mr-1.5 h-3.5 w-3.5" />
                    新增黄金锚点
                  </Button>
                  <Button size="sm" onClick={() => setEvolveGraderOpen(true)}>
                    <Zap className="mr-1.5 h-3.5 w-3.5" />
                    双棘轮演化裁判
                  </Button>
                </div>
              </div>
            </CardHeader>

            {graderState?.active_grader.anchor_metrics && (
              <CardContent className="space-y-3 border-t pt-3">
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
                  <div className="rounded-md border bg-muted/20 p-2.5 text-xs">
                    <div className="text-muted-foreground">真洞锚点召回率 (Recall)</div>
                    <div className="mt-1 font-mono text-lg font-semibold text-emerald-600">
                      {(graderState.active_grader.anchor_metrics.anchor_recall * 100).toFixed(1)}%
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      命中 {graderState.active_grader.anchor_metrics.true_positive_passed} /{" "}
                      {graderState.active_grader.anchor_metrics.true_positive_total} 真洞锚点
                    </div>
                  </div>
                  <div className="rounded-md border bg-muted/20 p-2.5 text-xs">
                    <div className="text-muted-foreground">误报陷阱漏放率 (FP Leak)</div>
                    <div className="mt-1 font-mono text-lg font-semibold text-primary">
                      {(graderState.active_grader.anchor_metrics.false_positive_leak_rate * 100).toFixed(1)}%
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      成功拦截 {graderState.active_grader.anchor_metrics.false_positive_blocked} /{" "}
                      {graderState.active_grader.anchor_metrics.false_positive_total} 假阳性锚点
                    </div>
                  </div>
                  <div className="rounded-md border bg-muted/20 p-2.5 text-xs">
                    <div className="text-muted-foreground">黄金锚点综合 F1</div>
                    <div className="mt-1 font-mono text-lg font-semibold">
                      {graderState.active_grader.anchor_metrics.f1_score.toFixed(3)}
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      精确率 {(graderState.active_grader.anchor_metrics.anchor_precision * 100).toFixed(1)}%
                    </div>
                  </div>
                  <div className="rounded-md border bg-muted/20 p-2.5 text-xs">
                    <div className="text-muted-foreground">真假得分区分裕量 (ΔMargin)</div>
                    <div className="mt-1 font-mono text-lg font-semibold">
                      +{graderState.active_grader.anchor_metrics.separation_margin.toFixed(3)}
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      真洞均值 {graderState.active_grader.anchor_metrics.mean_true_score.toFixed(2)} vs 误报{" "}
                      {graderState.active_grader.anchor_metrics.mean_false_score.toFixed(2)}
                    </div>
                  </div>
                  <div className="flex flex-col justify-between rounded-md border bg-muted/20 p-2.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-medium">硬性误报免复测挂起</span>
                      <Switch
                        checked={Boolean(graderState.active_grader.auto_hold_high_fp_risk)}
                        disabled={busyId !== null}
                        onCheckedChange={(checked) =>
                          void runAction("toggle-hold-fp", async () => {
                            await api.graderActivateVersion(graderState.active_grader.id, checked);
                            toast.success(
                              checked
                                ? "已开启：命中硬阻断误报特征的线索将直接挂起免烧 retester Token"
                                : "已关闭：所有初筛线索继续进入 retester 并附带初筛疑点提示",
                            );
                          })
                        }
                      />
                    </div>
                    <div className="text-[11px] text-muted-foreground">
                      通过阈值 ≥ {graderState.active_grader.pass_threshold} · 快速预警 ≤{" "}
                      {graderState.active_grader.auto_fast_reject_threshold}
                    </div>
                  </div>
                </div>
              </CardContent>
            )}
          </Card>

          {/* Inspectable Composable Detector Rules */}
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="text-sm font-medium">
                当前生效的可解释检测器表达式链（{graderState?.active_grader.rules?.length ?? 0} 个确定性算子）
              </CardTitle>
              <CardDescription className="text-xs">
                彻底告别黑盒长 Prompt 漂移：每一分加减与硬性阻断均有明确原语或正则依据
              </CardDescription>
            </CardHeader>
            <CardContent className="grid gap-2 sm:grid-cols-2">
              {(graderState?.active_grader.rules ?? []).map((rule) => (
                <div key={rule.id} className="rounded-md border bg-card p-2.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-1.5">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge
                        variant={rule.weight_delta < 0 ? "destructive" : "default"}
                        className={
                          rule.weight_delta > 0
                            ? "bg-emerald-600 font-mono text-[11px] text-white hover:bg-emerald-600"
                            : "font-mono text-[11px]"
                        }
                      >
                        {rule.weight_delta > 0 ? `+${rule.weight_delta.toFixed(2)}` : rule.weight_delta.toFixed(2)}
                      </Badge>
                      {rule.hard_block && (
                        <Badge variant="outline" className="border-rose-500/50 text-[10px] text-rose-600">
                          硬阻断
                        </Badge>
                      )}
                      <Badge variant="secondary" className="font-mono text-[10px]">
                        {rule.category_scope}
                      </Badge>
                      <span className="font-medium">{rule.name}</span>
                    </div>
                    <span className="font-mono text-[10px] text-muted-foreground">
                      {rule.primitive || rule.kind}
                    </span>
                  </div>
                  <div className="mt-1 text-muted-foreground">{rule.reason}</div>
                  {rule.pattern && (
                    <div className="mt-1 truncate rounded bg-muted/40 px-1.5 py-0.5 font-mono text-[10px]">
                      /{rule.pattern}/ ({rule.target_field || "proof"})
                    </div>
                  )}
                </div>
              ))}
            </CardContent>
          </Card>

          {/* 2-Column: Live Findings Pre-Grade Audit & Hidden Golden Anchor Vault */}
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader className="pb-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <CardTitle className="text-sm font-medium">
                      疑似洞初筛审计台（已评 {graderState?.evaluations_summary.total ?? 0} 条）
                    </CardTitle>
                    <CardDescription className="text-xs">
                      高可信 {graderState?.evaluations_summary.likely_true ?? 0} · 待聚焦{" "}
                      {graderState?.evaluations_summary.needs_human_focus ?? 0} · 高误报风险{" "}
                      {graderState?.evaluations_summary.high_fp_risk ?? 0}
                    </CardDescription>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Input
                      className="h-8 w-32 text-base md:text-xs"
                      placeholder="Finding ID"
                      value={quickFindingId}
                      onChange={(e) => setQuickFindingId(e.target.value)}
                    />
                    <Button
                      size="sm"
                      variant="secondary"
                      className="h-8 text-xs"
                      disabled={busyId !== null || !quickFindingId.trim()}
                      onClick={() => {
                        const fid = Number.parseInt(quickFindingId.trim(), 10);
                        if (!Number.isFinite(fid) || fid <= 0) return;
                        void runAction(`grade-${fid}`, async () => {
                          const res = await api.graderGradeFinding(fid);
                          toast.success(
                            `Finding #${fid} 初筛完成：得分 ${res.evaluation.score.toFixed(2)} (${res.evaluation.verdict})`,
                          );
                        });
                      }}
                    >
                      初筛
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-8 text-xs"
                      disabled={busyId !== null || !quickFindingId.trim()}
                      onClick={() => {
                        const fid = Number.parseInt(quickFindingId.trim(), 10);
                        if (!Number.isFinite(fid) || fid <= 0) return;
                        void runAction(`lock-tp-${fid}`, async () => {
                          await api.graderAnchorFromFinding(fid, "confirmed");
                          toast.success(`已将 Finding #${fid} 锁入真洞黄金锚点`);
                        });
                      }}
                    >
                      锁真洞
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-8 text-xs"
                      disabled={busyId !== null || !quickFindingId.trim()}
                      onClick={() => {
                        const fid = Number.parseInt(quickFindingId.trim(), 10);
                        if (!Number.isFinite(fid) || fid <= 0) return;
                        void runAction(`lock-fp-${fid}`, async () => {
                          await api.graderAnchorFromFinding(fid, "false_positive");
                          toast.success(`已将 Finding #${fid} 锁入误报黄金锚点`);
                        });
                      }}
                    >
                      锁误报
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent className="space-y-2">
                {!graderState?.evaluations || graderState.evaluations.length === 0 ? (
                  <div className="py-8 text-center text-xs text-muted-foreground">
                    暂无待审漏洞评分记录。当新线索提交验证材料或点击上方「批量初筛现有漏洞」后，这里会展示每条线索的可解释打分明细。
                  </div>
                ) : (
                  graderState.evaluations.map((ev) => (
                    <div key={ev.finding_id} className="space-y-1 rounded-md border p-2.5 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge variant="outline" className="font-mono">
                            #{ev.finding_id}
                          </Badge>
                          <Badge
                            variant={ev.verdict === "high_fp_risk" ? "destructive" : "default"}
                            className={
                              ev.verdict === "likely_true"
                                ? "bg-emerald-600 text-white hover:bg-emerald-600"
                                : ev.verdict === "needs_human_focus"
                                  ? "bg-amber-500/20 text-amber-700 dark:text-amber-300"
                                  : ""
                            }
                          >
                            {ev.verdict === "likely_true"
                              ? `高可信 ${ev.score.toFixed(2)}`
                              : ev.verdict === "high_fp_risk"
                                ? `疑似误报 ${ev.score.toFixed(2)}`
                                : `待核实 ${ev.score.toFixed(2)}`}
                          </Badge>
                          <span className="font-medium">{ev.title}</span>
                        </div>
                        <span className="text-[11px] text-muted-foreground">v{ev.grader_version}</span>
                      </div>
                      <div className="leading-relaxed text-muted-foreground">{ev.summary_explanation}</div>
                    </div>
                  ))
                )}

                {graderState?.recent_runs && graderState.recent_runs.length > 0 && (
                  <div className="mt-3 space-y-2 border-t pt-3">
                    <div className="text-xs font-medium">双棘轮裁判共演化记录</div>
                    {graderState.recent_runs.slice(0, 5).map((r) => (
                      <div key={r.run_id} className="space-y-1 rounded-md border bg-muted/20 p-2 text-xs">
                        <div className="flex items-center justify-between">
                          <div className="flex items-center gap-1.5">
                            <Badge variant={r.promoted ? "default" : "secondary"}>
                              {r.promoted ? "晋级上线" : r.collapse_guard || "门禁拦截"}
                            </Badge>
                            <span className="font-mono text-[11px]">{r.candidate_grader_id}</span>
                          </div>
                          <span className="text-[11px] text-muted-foreground">{fmtTime(r.started_at)}</span>
                        </div>
                        <div className="text-muted-foreground">{r.decision_reason}</div>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium">
                  隐藏黄金锚点金库（{graderAnchors.length} 条 · 真洞{" "}
                  {graderState?.anchor_vault.true_positives ?? 0} / 误报陷阱{" "}
                  {graderState?.anchor_vault.false_positives ?? 0}）
                </CardTitle>
                <CardDescription className="text-xs">
                  人工确认真洞/误报后自动沉淀入库；Agent 全程不可读，专供双棘轮暗测防奖励黑客（Reward Hacking）
                </CardDescription>
              </CardHeader>
              <CardContent className="max-h-[540px] space-y-2 overflow-y-auto">
                {graderAnchors.map((a) => (
                  <div key={a.id} className="space-y-1 rounded-md border p-2.5 text-xs">
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Badge
                          variant={a.gold_label === "false_positive" ? "destructive" : "default"}
                          className={
                            a.gold_label === "confirmed" ? "bg-emerald-600 text-white hover:bg-emerald-600" : ""
                          }
                        >
                          {a.gold_label === "confirmed" ? "真洞锚点" : "误报陷阱"}
                        </Badge>
                        <Badge variant="outline" className="font-mono text-[10px]">
                          {a.category}
                        </Badge>
                        {!a.builtin_seed && <Badge variant="secondary">人工锁入</Badge>}
                        <span className="font-medium">{a.title}</span>
                      </div>
                      {!a.builtin_seed && (
                        <Button
                          size="icon"
                          variant="ghost"
                          className="h-6 w-6"
                          disabled={busyId !== null}
                          onClick={() =>
                            void runAction(`del-anc-${a.id}`, async () => {
                              await api.graderDeleteAnchor(a.id);
                              toast.success("已移除锚点");
                            })
                          }
                        >
                          <Trash2 className="h-3 w-3 text-muted-foreground" />
                        </Button>
                      )}
                    </div>
                    <div className="text-muted-foreground">{a.summary}</div>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Tab: Next-Gen Evolution — Metacognition, Layer-2.5 Macros, Process Rewards & Counterfactual Replay */}
        <TabsContent value="nextgen" className="mt-4 space-y-4">
          <NextGenEvolutionPanel promptPatches={promptPatches} />
        </TabsContent>

        {/* Tab: P1 Exo + P2 Trusting Trust + P3 Hyperagents & Meta-Harness */}
        <TabsContent value="exo-hyper" className="mt-4 space-y-4">
          {/* P1: Exo Protected Kernel & Runtime Tactical Hot-Swap */}
          <Card className="border-primary/25">
            <CardHeader className="pb-3">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <CardTitle className="flex flex-wrap items-center gap-2 text-base">
                    <Zap className="h-4 w-4 text-primary" />
                    Exo 受保护内核与意图内实时热换打法（P1 · Runtime Self-Improvement）
                    <Badge variant="secondary" className="font-mono text-[11px]">
                      活跃战术槽 {exoState?.summary.active_task_policies ?? 0} · 累计热切{" "}
                      {exoState?.summary.total_pivots ?? 0} 次 · 省约{" "}
                      {exoState?.summary.estimated_tokens_saved ?? 0} Tokens
                    </Badge>
                  </CardTitle>
                  <CardDescription className="text-xs">
                    将安全范围、拦截器与 72h 证据核验封死在不可变内核（Protected Kernel）中；当意图内连续 2 次遭遇 WAF 挑战、GraphQL APQ 锁死、请求签名或 SPA 空壳时，当场通过{" "}
                    <span className="font-mono text-foreground">SteerWork + PreToolUse</span> 热切换战术槽，免整轮空烧。
                  </CardDescription>
                </div>

                <div className="flex flex-wrap items-center gap-1.5">
                  <Input
                    className="h-8 w-24 text-base md:text-xs"
                    placeholder="Task ID"
                    value={exoTaskInput}
                    onChange={(e) => setExoTaskInput(e.target.value)}
                  />
                  <Select value={exoProfileInput} onValueChange={setExoProfileInput}>
                    <SelectTrigger className="h-8 w-52 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {(exoState?.profiles ?? []).map((pr) => (
                        <SelectItem key={pr.id} value={pr.id}>
                          {pr.name}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Button
                    size="sm"
                    className="h-8 text-xs"
                    disabled={busyId !== null || !exoTaskInput.trim()}
                    onClick={() => {
                      const tid = Number.parseInt(exoTaskInput.trim(), 10);
                      if (!Number.isFinite(tid) || tid <= 0) return;
                      void runAction("exo-pin", async () => {
                        await api.exoSavePolicy({
                          task_id: tid,
                          active_profile: exoProfileInput,
                          pinned_by_operator: true,
                        });
                        toast.success(`已为任务 #${tid} 热挂载战术槽：${exoProfileInput}`);
                      });
                    }}
                  >
                    热挂载战术槽
                  </Button>
                </div>
              </div>
            </CardHeader>

            <CardContent className="space-y-3 border-t pt-3">
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
                {(exoState?.protected_kernel ?? []).map((k) => (
                  <div key={k.id} className="rounded-md border bg-emerald-500/[0.04] p-2.5 text-xs">
                    <div className="flex items-center justify-between gap-1">
                      <span className="font-medium">{k.name}</span>
                      <Badge variant="outline" className="border-emerald-600/40 text-[10px] text-emerald-700 dark:text-emerald-400">
                        不可改内核
                      </Badge>
                    </div>
                    <div className="mt-1 font-mono text-[10px] text-muted-foreground">{k.enforced_by}</div>
                    <div className="mt-1 text-[11px] text-muted-foreground">{k.description}</div>
                  </div>
                ))}
              </div>

              {exoState?.active_policies && exoState.active_policies.length > 0 && (
                <div className="space-y-2">
                  <div className="text-xs font-medium">当前生效的任务级热切换战术槽</div>
                  {exoState.active_policies.map((pol) => (
                    <div key={pol.task_id} className="flex flex-wrap items-start justify-between gap-2 rounded-md border bg-card p-2.5 text-xs">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge variant="secondary" className="font-mono">
                            task #{pol.task_id}
                          </Badge>
                          <Badge>{pol.profile_name}</Badge>
                          <span className="font-mono text-[11px] text-muted-foreground">
                            节流 {pol.request_pacing_ms}ms · 并发 ≤{pol.max_burst_concurrency} · 切换 ×{pol.pivot_count}
                          </span>
                        </div>
                        <div className="text-muted-foreground">{pol.tactical_directive}</div>
                      </div>
                      <Button
                        size="sm"
                        variant="ghost"
                        className="h-7 text-xs"
                        onClick={() =>
                          void runAction(`exo-reset-${pol.task_id}`, async () => {
                            await api.exoResetPolicy(pol.task_id);
                            toast.success(`已恢复任务 #${pol.task_id} 默认均衡策略`);
                          })
                        }
                      >
                        恢复默认
                      </Button>
                    </div>
                  ))}
                </div>
              )}
            </CardContent>
          </Card>

          {/* P2: Trusting Trust Offensive & Defensive Panel */}
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader className="pb-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <CardTitle className="text-sm font-medium">
                      Trusting Trust 防侧 · 反捷径防火墙与污染谱系隔离（P2）
                    </CardTitle>
                    <CardDescription className="text-xs">
                      自动拦截建议「跳过基线对照 / 仅凭状态码报洞 / 放宽实时证据」的污染经验；支持按任务谱系一键连坐清除
                    </CardDescription>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Input
                      className="h-8 w-28 text-base md:text-xs"
                      placeholder="污染 Task ID"
                      value={quarantineTaskInput}
                      onChange={(e) => setQuarantineTaskInput(e.target.value)}
                    />
                    <Button
                      size="sm"
                      variant="destructive"
                      className="h-8 text-xs"
                      disabled={busyId !== null || !quarantineTaskInput.trim()}
                      onClick={() => {
                        const tid = Number.parseInt(quarantineTaskInput.trim(), 10);
                        if (!Number.isFinite(tid) || tid <= 0) return;
                        void runAction(`quarantine-${tid}`, async () => {
                          const res = await api.trustQuarantineTask(tid);
                          const r = res.report;
                          toast.success(
                            `已隔离清除任务 #${tid} 谱系：淘汰记忆 ${r.memories_deprecated} · 回滚补丁 ${r.skill_patches_reverted + r.prompt_patches_revoked} · 停用插件 ${r.harness2_disabled}`,
                          );
                          setQuarantineTaskInput("");
                        });
                      }}
                    >
                      谱系连坐隔离
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent className="space-y-1.5 text-xs">
                {(trustState?.anti_shortcut_firewall ?? []).map((item) => (
                  <div key={item.id} className="flex items-center justify-between rounded border bg-muted/20 px-2.5 py-1.5">
                    <span>{item.reason}</span>
                    <Badge variant="outline" className="font-mono text-[10px]">
                      {item.id}
                    </Badge>
                  </div>
                ))}
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium">
                  Trusting Trust 攻侧 · AI 编码同源捷径漏洞簇审计包（{trustState?.ai_shortcut_audit_pack.length ?? 0} 条）
                </CardTitle>
                <CardDescription className="text-xs">
                  内置于源码审计与 Next.js 领域扇出规则：专抓 AI 生成代码高频漏验签、信任伪造头与异常分支默认放行
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-1.5 text-xs">
                {(trustState?.ai_shortcut_audit_pack ?? []).map((rl) => (
                  <div key={rl.id} className="rounded border bg-card p-2">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-1.5">
                        <Badge variant="secondary" className="font-mono text-[10px]">
                          {rl.id}
                        </Badge>
                        <span className="font-medium">{rl.title}</span>
                      </div>
                      <Badge variant={rl.severity === "critical" ? "destructive" : "outline"} className="text-[10px]">
                        {rl.severity}
                      </Badge>
                    </div>
                    <div className="mt-1 text-[11px] text-muted-foreground">{rl.description}</div>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>

          {/* P3: Hyperagents Cross-Target Priors ROI Ledger & Meta-Harness Raw Trace Slice Inspector */}
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader className="pb-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <CardTitle className="text-sm font-medium">
                      Hyperagents 跨站先验战绩账本与算力配额（P3）
                    </CardTitle>
                    <CardDescription className="text-xs">
                      自动注入 Planner 首轮规划：高产出组合给 deep_focus 配额，高频空转组合自动降为 probe_light 快进快出
                    </CardDescription>
                  </div>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-8 text-xs"
                    disabled={busyId !== null}
                    onClick={() =>
                      void runAction("rebuild-priors", async () => {
                        const res = await api.hyperRebuildPriors();
                        toast.success(`已重算 ${res.count} 组跨站 (技术栈 × 角色) 先验 ROI`);
                      })
                    }
                  >
                    重算先验账本
                  </Button>
                </div>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                <div className="flex flex-wrap items-end gap-2 rounded-md border bg-muted/20 p-2.5">
                  <div className="space-y-1">
                    <Label className="text-[11px]">探路意图步数上限</Label>
                    <Input
                      type="number"
                      className="h-8 w-28 text-base md:text-xs"
                      value={scoutBudgetInput}
                      onChange={(e) => setScoutBudgetInput(Number.parseInt(e.target.value, 10) || 10)}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px]">高熵深挖步数上限</Label>
                    <Input
                      type="number"
                      className="h-8 w-28 text-base md:text-xs"
                      value={deepBudgetInput}
                      onChange={(e) => setDeepBudgetInput(Number.parseInt(e.target.value, 10) || 28)}
                    />
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    className="h-8 text-xs"
                    disabled={busyId !== null}
                    onClick={() =>
                      void runAction("save-ctx-pol", async () => {
                        await api.hyperSaveContextPolicy({
                          ...(hyperState?.context_policy ?? {}),
                          scout_step_budget: scoutBudgetInput,
                          deep_verify_step_budget: deepBudgetInput,
                        });
                        toast.success("已更新算力感知配额与上下文装配参数");
                      })
                    }
                  >
                    保存配额
                  </Button>
                </div>

                <div className="space-y-1.5">
                  {(hyperState?.priors ?? []).length === 0 ? (
                    <div className="py-6 text-center text-muted-foreground">暂无历史运行样本。</div>
                  ) : (
                    (hyperState?.priors ?? []).slice(0, 10).map((p) => (
                      <div
                        key={`${p.domain_tag}-${p.agent_role}`}
                        className="flex flex-wrap items-center justify-between gap-2 rounded border bg-card px-2.5 py-2"
                      >
                        <div className="flex items-center gap-1.5">
                          <Badge variant="outline" className="font-mono text-[11px]">
                            {p.domain_tag}
                          </Badge>
                          <Badge variant="secondary" className="font-mono text-[11px]">
                            {p.agent_role}
                          </Badge>
                          <Badge
                            variant={p.budget_tier === "probe_light" ? "outline" : "default"}
                            className={
                              p.budget_tier === "deep_focus"
                                ? "bg-emerald-600 text-[10px] text-white hover:bg-emerald-600"
                                : "text-[10px]"
                            }
                          >
                            {p.budget_tier}
                          </Badge>
                        </div>
                        <div className="font-mono text-[11px] text-muted-foreground">
                          ROI {p.roi_score.toFixed(2)} · {p.runs}轮 · 失败 {(p.failure_rate * 100).toFixed(0)}% · 空转{" "}
                          {(p.stall_rate * 100).toFixed(0)}%
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <CardTitle className="text-sm font-medium">
                      Meta-Harness 原始轨迹切片与遗漏高熵线索诊断（P3）
                    </CardTitle>
                    <CardDescription className="text-xs">
                      不看压缩摘要，直接切片检查意图原始工具输入输出并自动定位「拿到高价值信号却未跟进」的拐点
                    </CardDescription>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Input
                      className="h-8 w-20 text-base md:text-xs"
                      placeholder="Task ID"
                      value={traceTaskInput}
                      onChange={(e) => setTraceTaskInput(e.target.value)}
                    />
                    <Input
                      className="h-8 w-24 text-base md:text-xs"
                      placeholder="Intent(可选)"
                      value={traceIntentInput}
                      onChange={(e) => setTraceIntentInput(e.target.value)}
                    />
                    <Button
                      size="sm"
                      className="h-8 text-xs"
                      disabled={busyId !== null}
                      onClick={() => {
                        const tid = Number.parseInt(traceTaskInput.trim(), 10) || 1;
                        const iid = Number.parseInt(traceIntentInput.trim(), 10);
                        void runAction("inspect-trace", async () => {
                          const res = await api.hyperTraceSlice(
                            tid,
                            Number.isFinite(iid) && iid > 0 ? iid : undefined,
                            40,
                          );
                          setTraceReport(res.trace);
                        });
                      }}
                    >
                      切片诊断
                    </Button>
                  </div>
                </div>
              </CardHeader>
              <CardContent className="space-y-2 text-xs">
                {!traceReport ? (
                  <div className="py-8 text-center text-muted-foreground">
                    输入 Task ID（默认 1）点击「切片诊断」，即可读取最新执行意图的原始步骤序列与遗漏线索提示。
                  </div>
                ) : (
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded bg-muted/30 px-2.5 py-1.5 font-mono text-[11px]">
                      <span>
                        task #{traceReport.task_id} · intent #{traceReport.intent_id} ({traceReport.intent_state || "-"})
                      </span>
                      <span>
                        步骤 {traceReport.total_steps} · 工具 {traceReport.tool_calls} (报错 {traceReport.tool_errors})
                      </span>
                    </div>
                    {traceReport.dropped_lead_hints && traceReport.dropped_lead_hints.length > 0 && (
                      <div className="space-y-1 rounded-md border border-amber-500/40 bg-amber-500/[0.06] p-2">
                        <div className="font-medium text-amber-700 dark:text-amber-400">
                          自动捕获疑似未充分跟进的高熵信号拐点：
                        </div>
                        {traceReport.dropped_lead_hints.map((h, i) => (
                          <div key={i} className="text-[11px] text-muted-foreground">
                            • {h}
                          </div>
                        ))}
                      </div>
                    )}
                    <div className="max-h-72 space-y-1.5 overflow-y-auto pr-1">
                      {traceReport.steps.slice(0, 20).map((st) => (
                        <div key={st.activity_id} className="rounded border bg-card p-2">
                          <div className="flex flex-wrap items-center justify-between gap-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-mono text-[10px] text-muted-foreground">#{st.activity_id}</span>
                              <Badge variant="outline" className="font-mono text-[10px]">
                                {st.tool || st.kind}
                              </Badge>
                              {st.is_error && (
                                <Badge variant="destructive" className="text-[10px]">
                                  error
                                </Badge>
                              )}
                              {(st.high_entropy_signals ?? []).map((sig) => (
                                <Badge key={sig} variant="secondary" className="font-mono text-[10px]">
                                  {sig}
                                </Badge>
                              ))}
                            </div>
                          </div>
                          <div className="mt-1 truncate text-[11px] text-muted-foreground">{st.summary}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        {/* Tab: Harness² 2.0 Meta-Recursive Engine */}
        <TabsContent value="harness2" className="mt-4 space-y-4">
          <Card className="border-primary/25">
            <CardHeader className="pb-3">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1">
                  <CardTitle className="flex flex-wrap items-center gap-2 text-base">
                    <Cpu className="h-4 w-4 text-primary" />
                    Harness² 二阶递归自我改进引擎
                    <Badge variant="secondary" className="font-mono text-[11px]">
                      双盲置换对比 + 只读工具沙箱回放 + UCB1 元策略
                    </Badge>
                    {(h2Status?.plugins.observing ?? 0) > 0 && (
                      <Badge variant="outline" className="border-amber-500/50 text-amber-600 dark:text-amber-400">
                        灰度观察中：{h2Status?.plugins.observing} 条
                      </Badge>
                    )}
                  </CardTitle>
                  <CardDescription className="text-xs leading-relaxed">
                    不仅优化提示词，更递归合成确定性运行时中间件（入参误杀预检拦截、连续报错熔断、完结门控）与按任务指纹动态激活的领域指引；单角色动态指引预算硬上限{" "}
                    <span className="font-mono text-foreground">
                      ≤ {h2Status?.guidance_budget?.max_items_per_role ?? 8} 条 /{" "}
                      {h2Status?.guidance_budget?.max_runes_per_role ?? 2200} 字
                    </span>
                    ，防止长期演化造成上下文膨胀。
                  </CardDescription>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busyId !== null}
                    onClick={() => void handleHarness2Consolidate()}
                  >
                    <Layers className="mr-1.5 h-3.5 w-3.5" />
                    {busyId === "h2-consolidate" ? "整理中..." : "熵减自洁 & 反思升华"}
                  </Button>
                  <Button size="sm" variant="secondary" onClick={() => setH2PluginOpen(true)}>
                    <Plus className="mr-1.5 h-3.5 w-3.5" />
                    新建中间件规则
                  </Button>
                  <Button size="sm" onClick={() => setH2RefineOpen(true)}>
                    <Zap className="mr-1.5 h-3.5 w-3.5" />
                    发起双盲对比精炼
                  </Button>
                </div>
              </div>
            </CardHeader>

            {/* Second-Order UCB1 Meta-Bandit */}
            {h2Status?.meta_bandit && h2Status.meta_bandit.length > 0 && (
              <CardContent className="space-y-2 border-t pt-3">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-foreground">
                    二阶元策略多臂赌博机（UCB1 Meta-Bandit · 自动引导元编辑器优先合成高存活率机制）
                  </span>
                  <span className="text-muted-foreground">按 UCB1 探索-利用综合分实时排序</span>
                </div>
                <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
                  {h2Status.meta_bandit.map((op, idx) => {
                    const labelMap: Record<string, string> = {
                      before_tool_block: "前置入参拦截 (before_tool_block)",
                      post_tool_hint: "报错熔断提示 (post_tool_hint)",
                      tool_guidance_inject: "作用域指引注入 (tool_guidance)",
                      stop_gate: "完结证据门控 (stop_gate)",
                    };
                    const pct = Math.min(100, Math.max(12, Math.round((op.ucb1_score / 1.5) * 100)));
                    return (
                      <div key={op.kind} className="rounded-md border bg-muted/20 p-2.5 text-xs">
                        <div className="flex items-center justify-between gap-1">
                          <span className="truncate font-medium">{labelMap[op.kind] ?? op.kind}</span>
                          {idx === 0 && (
                            <Badge variant="default" className="h-4 px-1.5 text-[10px]">
                              首选算子
                            </Badge>
                          )}
                        </div>
                        <div className="mt-1.5 flex items-baseline justify-between font-mono">
                          <span className="text-sm font-semibold text-primary">
                            UCB1 {op.ucb1_score.toFixed(3)}
                          </span>
                          <span className="text-[11px] text-muted-foreground">
                            均值 {op.mean_reward.toFixed(2)}
                          </span>
                        </div>
                        <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-muted">
                          <div className="h-full rounded-full bg-primary transition-all" style={{ width: `${pct}%` }} />
                        </div>
                        <div className="mt-1.5 flex flex-wrap justify-between gap-1 text-[11px] text-muted-foreground">
                          <span>生效 {op.active}/{op.total}</span>
                          <span>转正 {op.graduated} · 回滚 {op.rolled_back}</span>
                          <span>触发 ×{op.triggers}</span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </CardContent>
            )}
          </Card>

          {/* Runtime Middleware & Dual-Scope Guidance Matrix */}
          <Card>
            <CardHeader className="pb-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <CardTitle className="text-sm font-medium">
                    运行时中间件与双作用域规则矩阵（{h2Plugins.length} 条）
                  </CardTitle>
                  <CardDescription className="text-xs">
                    Invariant 规则全局护航；Domain 规则按目标实时探明的栈指纹（如 _next/、cf-ray、redirect_uri）精准挂载，零跨栈污染
                  </CardDescription>
                </div>
                <Select value={h2ScopeFilter} onValueChange={setH2ScopeFilter}>
                  <SelectTrigger className="h-8 w-44 text-xs">
                    <SelectValue placeholder="作用域筛选" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="all">全部作用域</SelectItem>
                    <SelectItem value="invariant">Invariant（跨目标通用）</SelectItem>
                    <SelectItem value="domain">Domain（技术栈专属）</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </CardHeader>
            <CardContent className="space-y-2.5">
              {h2Plugins.length === 0 ? (
                <div className="py-8 text-center text-xs text-muted-foreground">暂无匹配的中间件规则。</div>
              ) : (
                h2Plugins.map((p) => (
                  <div
                    key={p.id}
                    className={`rounded-md border p-3 text-xs transition-colors ${
                      p.enabled ? "bg-card" : "bg-muted/25 opacity-75"
                    }`}
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge
                            variant={p.scope === "domain" ? "default" : "secondary"}
                            className="font-mono text-[11px]"
                          >
                            {p.scope === "domain" ? `domain:${p.domain_tag || "*"}` : "invariant"}
                          </Badge>
                          <Badge variant="outline" className="font-mono text-[11px]">
                            {p.kind}
                          </Badge>
                          {p.builtin && <Badge variant="outline">内置种子</Badge>}
                          {p.dormant && (
                            <Badge variant="outline" className="border-slate-400 text-muted-foreground">
                              零触发休眠
                            </Badge>
                          )}
                          {p.canary?.status === "observing" && (
                            <Badge
                              variant="outline"
                              className="border-amber-500/50 text-amber-600 dark:text-amber-400"
                            >
                              灰度中 {p.canary.observed_runs}/{p.canary.window_runs}（空转{" "}
                              {p.canary.observed_no_yield_runs ?? 0}）
                            </Badge>
                          )}
                          {p.canary?.status === "rolled_back" && (
                            <Badge variant="destructive">灰度已回滚</Badge>
                          )}
                          {p.canary?.status === "graduated" && (
                            <Badge className="bg-emerald-600 text-white hover:bg-emerald-600">灰度已转正</Badge>
                          )}
                          <span className="text-sm font-medium text-foreground">{p.name}</span>
                        </div>
                        <div className="flex flex-wrap gap-3 text-[11px] text-muted-foreground">
                          <span>角色：{(p.agents ?? []).join(", ")}</span>
                          <span>工具匹配：{p.tool_pattern || "*"}</span>
                          <span>累计触发：×{p.trigger_count ?? 0}</span>
                          <span>挂载轮数：{p.applied_runs ?? 0}</span>
                          <span>效用分：{(p.utility_score ?? 0).toFixed(2)}</span>
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        <Switch
                          checked={p.enabled}
                          disabled={busyId !== null}
                          onCheckedChange={(checked) =>
                            void runAction(`toggle-h2-${p.id}`, async () => {
                              await api.harness2TogglePlugin(p.id, checked);
                              toast.success(checked ? `已启用「${p.name}」` : `已停用「${p.name}」`);
                            })
                          }
                        />
                        {!p.builtin && (
                          <Button
                            size="icon"
                            variant="ghost"
                            className="h-7 w-7"
                            disabled={busyId !== null}
                            onClick={() =>
                              void runAction(`del-h2-${p.id}`, async () => {
                                await api.harness2DeletePlugin(p.id);
                                toast.success("已删除规则");
                              })
                            }
                          >
                            <Trash2 className="h-3.5 w-3.5 text-muted-foreground" />
                          </Button>
                        )}
                      </div>
                    </div>

                    <p className="mt-2 whitespace-pre-wrap rounded bg-muted/40 p-2 leading-relaxed text-foreground">
                      {p.message}
                    </p>
                    {(p.args_regex || p.result_regex || p.require_tool || p.canary?.decision_reason) && (
                      <div className="mt-1.5 space-y-0.5 font-mono text-[11px] text-muted-foreground">
                        {p.args_regex && <div>args_regex: {p.args_regex}</div>}
                        {p.result_regex && <div>result_regex: {p.result_regex}</div>}
                        {p.require_tool && <div>require_tool: {p.require_tool}</div>}
                        {p.canary?.decision_reason && (
                          <div className="font-sans text-amber-600 dark:text-amber-400">
                            灰度结论：{p.canary.decision_reason}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                ))
              )}
            </CardContent>
          </Card>

          {/* Double-Blind Cycles & Improvement Library */}
          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium">
                  双盲 Propose-Probe-Compose 演化记录（{h2Cycles.length} 轮）
                </CardTitle>
                <CardDescription className="text-xs">
                  隐藏基线身份与规则原文，随机置换为 T1..Tn 匿名轨迹后结合只读工具调用合规分双盲裁决
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-2.5">
                {h2Cycles.length === 0 ? (
                  <div className="py-8 text-center text-xs text-muted-foreground">
                    暂无精炼轮次记录。点击右上角「发起双盲对比精炼」可立即运行一轮无损离线沙箱演化。
                  </div>
                ) : (
                  h2Cycles.map((c) => (
                    <div key={c.cycle_id} className="space-y-1.5 rounded-md border p-2.5 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge variant="outline" className="font-mono">
                            {c.cycle_id}
                          </Badge>
                          <Badge variant="secondary" className="font-mono">
                            {c.target_agent}
                          </Badge>
                          <Badge variant="outline">{c.domain_tag}</Badge>
                          <span className="text-muted-foreground">
                            {c.mode} · K={c.budget_k}
                          </span>
                        </div>
                        <span className="text-[11px] text-muted-foreground">{fmtTime(c.started_at)}</span>
                      </div>
                      <div className="text-muted-foreground">焦点：{c.focus}</div>
                      {c.decision.contrast_summary && (
                        <div className="rounded bg-muted/40 p-2 leading-relaxed">
                          {c.decision.contrast_summary}
                        </div>
                      )}
                      {c.decision.blind_mapping && Object.keys(c.decision.blind_mapping).length > 0 && (
                        <div className="font-mono text-[11px] text-muted-foreground">
                          盲测映射：
                          {Object.entries(c.decision.blind_mapping)
                            .map(([k, v]) => `${k}→${v}`)
                            .join(" · ")}
                        </div>
                      )}
                      {c.probes && c.probes.length > 0 && (
                        <div className="space-y-1 pt-0.5">
                          {c.probes.slice(0, 4).map((pr, idx) => (
                            <div
                              key={`${pr.candidate_id}-${idx}`}
                              className="flex flex-wrap items-center justify-between gap-2 rounded bg-muted/25 px-2 py-1 font-mono text-[11px]"
                            >
                              <span>
                                [{pr.blind_label || "?"} / {pr.candidate_id}] 分数{" "}
                                {pr.deterministic_score.toFixed(2)}
                              </span>
                              <span className="truncate text-muted-foreground">
                                有效调用 {pr.valid_tool_calls ?? 0}/{pr.tool_calls_count ?? 0} · 幻觉{" "}
                                {pr.hallucinated_tools ?? 0}
                              </span>
                            </div>
                          ))}
                        </div>
                      )}
                      <div className="flex flex-wrap gap-2 text-[11px]">
                        <span className="text-emerald-600 dark:text-emerald-400">
                          采纳：{(c.decision.adopted_ids ?? []).join(", ") || "无"}
                        </span>
                        <span className="text-rose-600 dark:text-rose-400">
                          淘汰：{(c.decision.rejected_ids ?? []).join(", ") || "无"}
                        </span>
                      </div>
                    </div>
                  ))
                )}
              </CardContent>
            </Card>

            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm font-medium">
                  效用加权 Improvement Library（{h2Library.length} 条）
                </CardTitle>
                <CardDescription className="text-xs">
                  汇总盲测沉淀教训、灰度回滚反模式与在线黑板高频反思升华，指导下一轮递归进化
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-2">
                {h2Library.length === 0 ? (
                  <div className="py-8 text-center text-xs text-muted-foreground">
                    暂无跨轮次演化教训。点击「熵减自洁 & 反思升华」可将在线任务高频反思自动提炼入库。
                  </div>
                ) : (
                  h2Library.slice(0, 20).map((e) => (
                    <div key={e.id} className="space-y-1 rounded-md border p-2.5 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-1.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge
                            variant={e.outcome === "rejected" ? "destructive" : "default"}
                            className={
                              e.outcome === "adopted" ? "bg-emerald-600 text-white hover:bg-emerald-600" : ""
                            }
                          >
                            {e.outcome === "rejected" ? "反模式警示" : "正向采纳"}
                          </Badge>
                          <Badge variant="outline" className="font-mono text-[11px]">
                            {e.scope === "domain" ? `domain:${e.domain_tag}` : "invariant"}
                          </Badge>
                          <span className="font-medium">{e.title}</span>
                        </div>
                        <span className="font-mono text-[11px] text-muted-foreground">
                          效用 {(e.utility_score ?? 0).toFixed(1)} · 引用 ×{e.consult_count}
                        </span>
                      </div>
                      <p className="leading-relaxed text-muted-foreground">{e.lesson}</p>
                      {e.evidence && (
                        <div className="text-[11px] text-muted-foreground/80">依据：{e.evidence}</div>
                      )}
                    </div>
                  ))
                )}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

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
                      label: "上线后灰度监控与防空转回滚",
                      desc: "工具失败激增、误报超限或连续空转零产出时自动回滚",
                    },
                    {
                      key: "auto_harness2_enabled" as const,
                      label: "Harness² 双盲递归自愈",
                      desc: "任务连续停滞或报错时自动触发双盲工具沙箱精炼与反思升华",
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
                        checked={Boolean(autoDraft[item.key])}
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
              <div className="flex w-full items-center gap-1.5 sm:w-auto">
                <Input
                  className="h-9 min-w-0 flex-1 sm:w-64 sm:flex-none"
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
                        {r.intent_state ? (
                          <Badge variant="outline" className="font-mono text-[11px]">
                            {r.intent_state}
                          </Badge>
                        ) : null}
                        {r.no_yield ? (
                          <Badge variant="destructive" className="text-[11px]">
                            空转零产出
                          </Badge>
                        ) : (r.facts_yielded || r.findings_yielded || r.assets_yielded) ? (
                          <Badge className="bg-emerald-600 text-[11px] text-white hover:bg-emerald-600">
                            产出 +{r.facts_yielded ?? 0}事实 / +{r.findings_yielded ?? 0}发现
                          </Badge>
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
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>发起多候选自动变异锦标赛</DialogTitle>
            <DialogDescription>
              自动为目标角色生成 2–3 个不同风格的增量策略变体（保守防误报 / 深度破局 / 精简提效），在回归题库上同台跑分，仅保留 0 回归且综合最优的唯一冠军，其余自动淘汰。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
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
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>新增自动化回归评测用例</DialogTitle>
            <DialogDescription>
              用于自动跑分对比 Baseline 与 Candidate Prompt，所有检查项采用客观规则判分。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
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
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>新增跨任务经验条目</DialogTitle>
            <DialogDescription>脱敏记录可复用的渗透手法、绕过思路或误报避坑规则。</DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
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
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>新建第 3 层 Prompt 修订提案</DialogTitle>
            <DialogDescription>
              仅限调整 worker / pentest / planner，支持 A/B 门禁对比与版本化一键回滚。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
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
        <DialogContent className="sm:max-w-2xl">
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
              className="font-mono text-base md:text-xs"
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

      {/* Dialog: Harness² Double-Blind Propose-Probe-Compose Refinement */}
      <Dialog open={h2RefineOpen} onOpenChange={setH2RefineOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>发起 Harness² 双盲对比精炼</DialogTitle>
            <DialogDescription>
              自动结合 UCB1 元策略与 Improvement Library 提案 Invariant + Domain 双作用域候选，在只读工具沙箱中回放真实调用并经随机置换 T1..Tn 双盲评审，通过硬门禁后以灰度模式挂载。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>目标角色</Label>
                <Select value={h2RefineRole} onValueChange={(v) => setH2RefineRole(v as EvolutionRole)}>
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
                <Label>搜索模式与预算 K</Label>
                <div className="flex gap-2">
                  <Select
                    value={h2RefineMode}
                    onValueChange={(v) => setH2RefineMode(v as "parallel" | "sequential")}
                  >
                    <SelectTrigger className="flex-1">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="parallel">并行 (Parallel)</SelectItem>
                      <SelectItem value="sequential">串行递进 (Sequential)</SelectItem>
                    </SelectContent>
                  </Select>
                  <Select value={h2RefineBudget} onValueChange={(v) => setH2RefineBudget(v as "1" | "2" | "3")}>
                    <SelectTrigger className="w-20">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="1">K=1</SelectItem>
                      <SelectItem value="2">K=2</SelectItem>
                      <SelectItem value="3">K=3</SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>关联任务 ID（可选，自动提取报错现场）</Label>
                <Input
                  placeholder="例如：1"
                  value={h2RefineTaskId}
                  onChange={(e) => setH2RefineTaskId(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label>领域标签（留空则按任务事实自动指纹识别）</Label>
                <Input
                  placeholder="例如：nextjs / oauth / cloudflare"
                  value={h2RefineDomain}
                  onChange={(e) => setH2RefineDomain(e.target.value)}
                />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>优化焦点（留空则自动抽取近期高频报错与空转模式）</Label>
              <Textarea
                rows={3}
                placeholder="例如：消除 ExecuteExtraTool 幻觉调用，并在越权测试前强制执行低权/匿名基线对照"
                value={h2RefineFocus}
                onChange={(e) => setH2RefineFocus(e.target.value)}
              />
            </div>
            <div className="flex items-center justify-between rounded-md border bg-muted/20 p-2.5 text-xs">
              <span>盲测胜出后自动挂载并进入 Canary 防空转灰度观察</span>
              <Switch checked={h2RefineAutoApply} onCheckedChange={setH2RefineAutoApply} />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setH2RefineOpen(false)}>
              取消
            </Button>
            <Button disabled={busyId !== null} onClick={() => void handleHarness2Refine()}>
              <Zap className="mr-1.5 h-3.5 w-3.5" />
              {busyId === "h2-refine" ? "双盲沙箱演化中..." : "开始双盲精炼"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Dialog: Create Custom Harness² Middleware Plugin */}
      <Dialog open={h2PluginOpen} onOpenChange={setH2PluginOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>新建 Harness² 运行时中间件规则</DialogTitle>
            <DialogDescription>
              保存前自动对标准良性工具调用执行零误杀安全预检（Benign-Call Safety Pre-Check）。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>作用域</Label>
                <Select
                  value={h2NewScope}
                  onValueChange={(v) => setH2NewScope(v as "invariant" | "domain")}
                >
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="invariant">invariant（跨目标通用）</SelectItem>
                    <SelectItem value="domain">domain（技术栈专属）</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>机制类型 (Kind)</Label>
                <Select value={h2NewKind} onValueChange={(v) => setH2NewKind(v as Harness2PluginKind)}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="tool_guidance_inject">动态工具指引 (tool_guidance_inject)</SelectItem>
                    <SelectItem value="before_tool_block">入参前置拦截 (before_tool_block)</SelectItem>
                    <SelectItem value="post_tool_hint">连续报错熔断 (post_tool_hint)</SelectItem>
                    <SelectItem value="stop_gate">完结门控 (stop_gate)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            {h2NewScope === "domain" && (
              <div className="space-y-1.5">
                <Label>领域标签 (domain_tag)</Label>
                <Input
                  placeholder="nextjs / oauth / cloudflare / graphql / spring"
                  value={h2NewDomainTag}
                  onChange={(e) => setH2NewDomainTag(e.target.value)}
                />
              </div>
            )}

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>生效角色（逗号分隔或 *）</Label>
                <Input value={h2NewAgents} onChange={(e) => setH2NewAgents(e.target.value)} />
              </div>
              <div className="space-y-1.5">
                <Label>工具匹配模式 (tool_pattern)</Label>
                <Input
                  placeholder="traffic_search / ExecuteExtraTool / *"
                  value={h2NewToolPattern}
                  onChange={(e) => setH2NewToolPattern(e.target.value)}
                />
              </div>
            </div>

            {h2NewKind === "before_tool_block" && (
              <div className="space-y-1.5">
                <Label>违规入参正则 (args_regex · 严禁匹配良性基线调用)</Label>
                <Input
                  className="font-mono text-base md:text-xs"
                  placeholder={`例如："host"\\s*:\\s*"https?://`}
                  value={h2NewArgsRegex}
                  onChange={(e) => setH2NewArgsRegex(e.target.value)}
                />
              </div>
            )}
            {h2NewKind === "post_tool_hint" && (
              <div className="space-y-1.5">
                <Label>报错返回正则 (result_regex)</Label>
                <Input
                  className="font-mono text-base md:text-xs"
                  placeholder="(?i)(?:429|rate limit|timeout)"
                  value={h2NewResultRegex}
                  onChange={(e) => setH2NewResultRegex(e.target.value)}
                />
              </div>
            )}
            {h2NewKind === "stop_gate" && (
              <div className="space-y-1.5">
                <Label>要求完结前至少成功一次的工具名 (require_tool)</Label>
                <Input
                  placeholder="batch_probe"
                  value={h2NewRequireTool}
                  onChange={(e) => setH2NewRequireTool(e.target.value)}
                />
              </div>
            )}

            <div className="space-y-1.5">
              <Label>规则名称</Label>
              <Input
                placeholder="例如：拦截带协议头的 traffic_search 主机参数"
                value={h2NewName}
                onChange={(e) => setH2NewName(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label>拦截纠偏提示或工具指引正文</Label>
              <Textarea
                rows={3}
                placeholder="说明具体纠偏动作（严禁写入任何真实凭据或私网地址）"
                value={h2NewMessage}
                onChange={(e) => setH2NewMessage(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label>设计依据（可选）</Label>
              <Input
                placeholder="对应的历史报错现象或反模式"
                value={h2NewRationale}
                onChange={(e) => setH2NewRationale(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setH2PluginOpen(false)}>
              取消
            </Button>
            <Button disabled={busyId !== null} onClick={() => void handleHarness2SavePlugin()}>
              预检并保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Dialog: Add Golden Anchor to Isolated Vault */}
      <Dialog open={anchorModalOpen} onOpenChange={setAnchorModalOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>新增物理隔离黄金锚点</DialogTitle>
            <DialogDescription>
              锁入真洞或典型误报陷阱样本（对所有运行期 Agent 完全不可见），用于防坍缩双棘轮裁判评测。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>真值标签 (Gold Label)</Label>
                <Select value={ancGold} onValueChange={(v) => setAncGold(v as "confirmed" | "false_positive")}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="false_positive">误报陷阱 (false_positive)</SelectItem>
                    <SelectItem value="confirmed">真实漏洞 (confirmed)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>漏洞大类</Label>
                <Select value={ancCategory} onValueChange={setAncCategory}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="access_control">access_control（越权/鉴权）</SelectItem>
                    <SelectItem value="information_disclosure">information_disclosure（信息泄露）</SelectItem>
                    <SelectItem value="sqli">sqli（SQL 注入）</SelectItem>
                    <SelectItem value="xss">xss（跨站脚本）</SelectItem>
                    <SelectItem value="configuration">configuration（SSRF/配置）</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>锚点名称</Label>
              <Input
                placeholder="例如：GraphQL PersistedQueryNotFound 200 错误包误报越权"
                value={ancTitle}
                onChange={(e) => setAncTitle(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label>现象摘要</Label>
              <Input
                placeholder="简述为何属于真洞或典型误报陷阱"
                value={ancSummary}
                onChange={(e) => setAncSummary(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label>正常对照片段 (baseline_snippet · 可选)</Label>
              <Textarea
                rows={3}
                className="font-mono text-base md:text-xs"
                placeholder={"HTTP/1.1 403 Forbidden\n\n{\"error\":\"unauthorized\"}"}
                value={ancBaseline}
                onChange={(e) => setAncBaseline(e.target.value)}
              />
            </div>
            <div className="space-y-1.5">
              <Label>证明响应片段 (proof_snippet · 必填)</Label>
              <Textarea
                rows={4}
                className="font-mono text-base md:text-xs"
                placeholder={"HTTP/1.1 200 OK\nContent-Type: application/json\n\n{...}"}
                value={ancProof}
                onChange={(e) => setAncProof(e.target.value)}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setAnchorModalOpen(false)}>
              取消
            </Button>
            <Button disabled={busyId !== null} onClick={() => void handleSaveAnchor()}>
              锁入黄金锚点库
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Dialog: Double-Ratchet Co-Evolution of Inspectable Grader */}
      <Dialog open={evolveGraderOpen} onOpenChange={setEvolveGraderOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>发起双棘轮可解释初筛裁判共演化</DialogTitle>
            <DialogDescription>
              元进化器在不接触任何黄金锚点的前提下合成新的高特异性正则检测算子，随后在隐藏锚点库上执行双重防坍缩门禁测试（TP 召回 ≥ 90% 且 FP 零漏放，且严格提升 F1 或区分裕量才允许上线）。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <Label>近期新型误报/漏报现象描述（留空则自动汇总反模式库）</Label>
            <Textarea
              rows={4}
              placeholder="例如：GraphQL 接口返回 200 OK 但正文为 PersistedQueryNotFound 或 IntrospectionDisabled 错误包，常被误判为鉴权绕过"
              value={evolveGraderFocus}
              onChange={(e) => setEvolveGraderFocus(e.target.value)}
            />
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEvolveGraderOpen(false)}>
              取消
            </Button>
            <Button disabled={busyId !== null} onClick={() => void handleEvolveGrader()}>
              <Zap className="mr-1.5 h-3.5 w-3.5" />
              {busyId === "evolve-grader" ? "双棘轮暗测中..." : "生成候选并运行锚点门禁"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
