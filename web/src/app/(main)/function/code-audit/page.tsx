"use client";

import * as React from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Code2,
  FileCode2,
  FolderGit2,
  FolderOpen,
  Play,
  Plus,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  Sparkles,
  Square,
  Trash2,
  Upload,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type {
  CodeAuditFileContent,
  CodeAuditFinding,
  CodeAuditProject,
  CodeAuditRule,
  CodeAuditScan,
  Task,
} from "@/lib/types";

const SEVERITY_STYLE: Record<string, string> = {
  critical: "border-red-500/40 bg-red-500/15 text-red-600 dark:text-red-400",
  high: "border-orange-500/40 bg-orange-500/15 text-orange-600 dark:text-orange-400",
  medium: "border-amber-500/40 bg-amber-500/15 text-amber-600 dark:text-amber-400",
  low: "border-sky-500/40 bg-sky-500/15 text-sky-600 dark:text-sky-400",
  info: "border-slate-500/40 bg-slate-500/15 text-slate-600 dark:text-slate-400",
};

const SEVERITY_LABEL: Record<string, string> = {
  critical: "严重",
  high: "高危",
  medium: "中危",
  low: "低危",
  info: "信息",
};

const CATEGORY_LABEL: Record<string, string> = {
  sql_injection: "SQL 注入",
  command_exec: "命令/代码执行",
  ssrf: "SSRF",
  path_traversal: "路径穿越/LFI",
  deserialization: "反序列化",
  ssti: "模板/表达式注入",
  xxe: "XXE",
  xss: "XSS",
  auth_bypass: "鉴权绕过",
  file_upload: "文件上传",
  hardcoded_secret: "硬编码凭据",
  weak_crypto: "弱加密/TLS",
  open_redirect: "开放重定向",
  idor: "越权/IDOR",
  other: "其他",
};

const STATUS_LABEL: Record<string, string> = {
  open: "待核实",
  confirmed: "已确认",
  false_positive: "误报",
  fixed: "已修复",
  ignored: "已忽略",
};

const AI_VERDICT_LABEL: Record<string, { label: string; cls: string }> = {
  confirmed: { label: "AI 判定：确认风险", cls: "bg-red-600 text-white" },
  likely: { label: "AI 判定：高概率可利用", cls: "bg-orange-600 text-white" },
  false_positive: { label: "AI 判定：疑似误报", cls: "bg-slate-600 text-white" },
  needs_review: { label: "AI 判定：需人工复核", cls: "bg-amber-600 text-white" },
};

const selectCls = "h-9 rounded-md border border-input bg-background px-3 text-sm";

export default function CodeAuditPage() {
  const [projects, setProjects] = React.useState<CodeAuditProject[]>([]);
  const [selectedProjectId, setSelectedProjectId] = React.useState<number | null>(null);
  const [scans, setScans] = React.useState<CodeAuditScan[]>([]);
  const [findings, setFindings] = React.useState<CodeAuditFinding[]>([]);
  const [findingsTotal, setFindingsTotal] = React.useState(0);
  const [selectedFinding, setSelectedFinding] = React.useState<CodeAuditFinding | null>(null);
  const [rules, setRules] = React.useState<CodeAuditRule[]>([]);
  const [tasks, setTasks] = React.useState<Task[]>([]);

  // Filters
  const [severityFilter, setSeverityFilter] = React.useState("");
  const [categoryFilter, setCategoryFilter] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState("");
  const [searchQuery, setSearchQuery] = React.useState("");

  // Import panel
  const [showCreate, setShowCreate] = React.useState(false);
  const [sourceType, setSourceType] = React.useState<"git" | "local" | "upload">("git");
  const [projName, setProjName] = React.useState("");
  const [sourceUrl, setSourceUrl] = React.useState("");
  const [branch, setBranch] = React.useState("");
  const [gitToken, setGitToken] = React.useState("");
  const [bindTaskId, setBindTaskId] = React.useState("");
  const [scanMode, setScanMode] = React.useState<"hybrid" | "static">("hybrid");
  const [autoScan, setAutoScan] = React.useState(true);
  const [uploadFile, setUploadFile] = React.useState<File | null>(null);
  const [creating, setCreating] = React.useState(false);

  // Code browser
  const [activeTab, setActiveTab] = React.useState("findings");
  const [treeFiles, setTreeFiles] = React.useState<string[]>([]);
  const [treeSearch, setTreeSearch] = React.useState("");
  const [openedFile, setOpenedFile] = React.useState<CodeAuditFileContent | null>(null);
  const [highlightLine, setHighlightLine] = React.useState<number>(0);

  // Action states
  const [busyScan, setBusyScan] = React.useState(false);
  const [busyAI, setBusyAI] = React.useState(false);
  const [promoteTaskId, setPromoteTaskId] = React.useState("");
  const [promoteRoute, setPromoteRoute] = React.useState("");
  const [promoting, setPromoting] = React.useState(false);

  const selectedProject = React.useMemo(
    () => projects.find((p) => p.id === selectedProjectId) ?? null,
    [projects, selectedProjectId],
  );
  const latestScan = scans[0] ?? null;

  const loadProjects = React.useCallback(async () => {
    try {
      const r = await api.codeAuditProjects();
      setProjects(r.projects ?? []);
      setSelectedProjectId((prev) => {
        if (prev && r.projects.some((p) => p.id === prev)) return prev;
        return r.projects[0]?.id ?? null;
      });
    } catch (e) {
      toast.error(`加载源码审计项目失败：${(e as Error).message}`);
    }
  }, []);

  const loadProjectDetails = React.useCallback(async () => {
    if (!selectedProjectId) {
      setScans([]);
      setFindings([]);
      setFindingsTotal(0);
      setSelectedFinding(null);
      return;
    }
    try {
      const [scanResp, findingResp] = await Promise.all([
        api.codeAuditListScans(selectedProjectId),
        api.codeAuditFindings({
          project_id: selectedProjectId,
          severity: severityFilter,
          category: categoryFilter,
          status: statusFilter,
          q: searchQuery,
          limit: 200,
        }),
      ]);
      setScans(scanResp.scans ?? []);
      setFindings(findingResp.items ?? []);
      setFindingsTotal(findingResp.total ?? 0);
      setSelectedFinding((prev) => {
        if (!prev) return findingResp.items?.[0] ?? null;
        return findingResp.items.find((f) => f.id === prev.id) ?? findingResp.items?.[0] ?? null;
      });
    } catch (e) {
      toast.error(`加载审计结果失败：${(e as Error).message}`);
    }
  }, [selectedProjectId, severityFilter, categoryFilter, statusFilter, searchQuery]);

  const loadTree = React.useCallback(async () => {
    if (!selectedProjectId) return;
    try {
      const r = await api.codeAuditProjectTree(selectedProjectId, treeSearch);
      setTreeFiles(r.files ?? []);
    } catch {
      setTreeFiles([]);
    }
  }, [selectedProjectId, treeSearch]);

  React.useEffect(() => {
    void loadProjects();
    api.codeAuditRules().then((r) => setRules(r.rules ?? [])).catch(() => {});
    api.tasks().then((r) => setTasks(r.tasks ?? [])).catch(() => {});
  }, [loadProjects]);

  React.useEffect(() => {
    void loadProjectDetails();
  }, [loadProjectDetails]);

  React.useEffect(() => {
    if (activeTab === "browser") void loadTree();
  }, [activeTab, loadTree]);

  // Poll while importing or scanning
  React.useEffect(() => {
    const importing = projects.some((p) => p.status === "importing");
    const running = scans.some((s) => s.status === "queued" || s.status === "running");
    if (!importing && !running) return;
    const t = setInterval(() => {
      void loadProjects();
      void loadProjectDetails();
    }, 2000);
    return () => clearInterval(t);
  }, [projects, scans, loadProjects, loadProjectDetails]);

  React.useEffect(() => {
    if (selectedFinding) {
      setPromoteRoute(selectedFinding.route_hint || "");
      if (selectedProject?.task_id) {
        setPromoteTaskId(String(selectedProject.task_id));
      }
    }
  }, [selectedFinding, selectedProject?.task_id]);

  const handleCreateProject = async () => {
    setCreating(true);
    try {
      const tid = bindTaskId ? Number(bindTaskId) : undefined;
      let created: CodeAuditProject;
      if (sourceType === "upload") {
        if (!uploadFile) {
          toast.error("请选择 .zip / .tar.gz / .tgz 源码压缩包");
          return;
        }
        const r = await api.codeAuditUploadProject(uploadFile, {
          name: projName.trim() || undefined,
          task_id: tid,
          auto_scan: autoScan,
          scan_mode: scanMode,
        });
        created = r.project;
      } else {
        if (!sourceUrl.trim()) {
          toast.error(sourceType === "git" ? "请填写 Git 仓库 URL" : "请填写本地源码目录路径");
          return;
        }
        const r = await api.codeAuditCreateProject({
          name: projName.trim() || undefined,
          source_type: sourceType,
          source_url: sourceUrl.trim(),
          branch: branch.trim() || undefined,
          token: gitToken.trim() || undefined,
          task_id: tid,
          auto_scan: autoScan,
          scan_mode: scanMode,
        });
        created = r.project;
      }
      toast.success(sourceType === "git" ? "已创建项目，正在后台拉取仓库源码…" : "项目导入成功");
      setShowCreate(false);
      setProjName("");
      setSourceUrl("");
      setBranch("");
      setGitToken("");
      setUploadFile(null);
      await loadProjects();
      setSelectedProjectId(created.id);
    } catch (e) {
      toast.error(`导入失败：${(e as Error).message}`);
    } finally {
      setCreating(false);
    }
  };

  const handleStartScan = async (mode: "static" | "hybrid") => {
    if (!selectedProjectId) return;
    setBusyScan(true);
    try {
      await api.codeAuditStartScan(selectedProjectId, { mode });
      toast.success(mode === "hybrid" ? "已启动 静态规则 + AI 混合审计" : "已启动快速静态规则扫描");
      await loadProjectDetails();
    } catch (e) {
      toast.error(`启动扫描失败：${(e as Error).message}`);
    } finally {
      setBusyScan(false);
    }
  };

  const handleSyncProject = async () => {
    if (!selectedProjectId) return;
    try {
      await api.codeAuditSyncProject(selectedProjectId);
      toast.success("源码索引已更新");
      await loadProjects();
    } catch (e) {
      toast.error(`同步失败：${(e as Error).message}`);
    }
  };

  const handleDeleteProject = async (id: number) => {
    if (!confirm("确定删除该源码审计项目及其所有扫描记录吗？")) return;
    try {
      await api.codeAuditDeleteProject(id);
      toast.success("已删除项目");
      if (selectedProjectId === id) setSelectedProjectId(null);
      await loadProjects();
    } catch (e) {
      toast.error(`删除失败：${(e as Error).message}`);
    }
  };

  const handleUpdateFindingStatus = async (f: CodeAuditFinding, status: CodeAuditFinding["status"]) => {
    try {
      const r = await api.codeAuditUpdateFinding(f.id, status);
      setFindings((prev) => prev.map((x) => (x.id === f.id ? r.finding : x)));
      setSelectedFinding(r.finding);
      toast.success(`已标记为「${STATUS_LABEL[status]}」`);
    } catch (e) {
      toast.error(`更新失败：${(e as Error).message}`);
    }
  };

  const handleAIAnalyze = async (f: CodeAuditFinding) => {
    setBusyAI(true);
    try {
      const r = await api.codeAuditAIAnalyzeFinding(f.id);
      setFindings((prev) => prev.map((x) => (x.id === f.id ? r.finding : x)));
      setSelectedFinding(r.finding);
      toast.success("AI 深度数据流审计完成");
    } catch (e) {
      toast.error(`AI 研判失败：${(e as Error).message}`);
    } finally {
      setBusyAI(false);
    }
  };

  const handlePromote = async (f: CodeAuditFinding) => {
    const tid = Number(promoteTaskId);
    if (!tid || tid <= 0) {
      toast.error("请先选择要转入动态验证的渗透任务");
      return;
    }
    setPromoting(true);
    try {
      const r = await api.codeAuditPromoteFinding(f.id, {
        task_id: tid,
        route_path: promoteRoute.trim() || undefined,
      });
      setFindings((prev) => prev.map((x) => (x.id === f.id ? r.finding : x)));
      setSelectedFinding(r.finding);
      toast.success(`已转入任务 #${tid} 的源码 Sink 台账 (#${r.source_sink_id})`);
    } catch (e) {
      toast.error(`转入失败：${(e as Error).message}`);
    } finally {
      setPromoting(false);
    }
  };

  const openSourceAtLine = async (filePath: string, line = 1) => {
    if (!selectedProjectId) return;
    try {
      const r = await api.codeAuditReadFile(selectedProjectId, filePath);
      setOpenedFile(r);
      setHighlightLine(line);
      setActiveTab("browser");
      setTimeout(() => {
        document.getElementById(`audit-code-line-${line}`)?.scrollIntoView({ block: "center", behavior: "smooth" });
      }, 80);
    } catch (e) {
      toast.error(`读取文件失败：${(e as Error).message}`);
    }
  };

  return (
    <div className="mx-auto w-full max-w-[1680px] space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="mb-1 flex items-center gap-2 text-xs font-medium tracking-[0.16em] text-emerald-600 dark:text-emerald-400">
            <Code2 className="size-4" /> LANSU / CODE AUDIT
          </div>
          <h1 className="font-semibold text-2xl">源码审计</h1>
          <p className="mt-1 text-muted-foreground text-sm">
            多语言白盒静态规则引擎 + AI 数据流深度研判，支持 Git 仓库 / 本地目录 / 源码归档导入，并一键联动渗透任务动态证真。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void loadProjects()}>
            <RefreshCw className="mr-1.5 size-4" /> 刷新
          </Button>
          <Button size="sm" onClick={() => setShowCreate((v) => !v)}>
            <Plus className="mr-1.5 size-4" /> 导入项目
          </Button>
        </div>
      </div>

      {/* Create / Import Project Card */}
      {showCreate && (
        <Card className="border-emerald-500/30">
          <CardHeader className="pb-3">
            <CardTitle className="flex flex-wrap items-center justify-between gap-2 text-base">
              <span>导入待审计源码项目</span>
              <div className="flex flex-wrap gap-1.5">
                {(
                  [
                    { id: "git", label: "Git 仓库", icon: FolderGit2 },
                    { id: "local", label: "本地目录", icon: FolderOpen },
                    { id: "upload", label: "压缩包上传", icon: Upload },
                  ] as const
                ).map((m) => (
                  <Button
                    key={m.id}
                    size="sm"
                    variant={sourceType === m.id ? "default" : "outline"}
                    onClick={() => setSourceType(m.id)}
                  >
                    <m.icon className="mr-1 size-3.5" /> {m.label}
                  </Button>
                ))}
              </div>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 md:grid-cols-3">
              <div className="space-y-1.5">
                <Label>项目名称（留空自动识别）</Label>
                <Input placeholder="例如：payment-service" value={projName} onChange={(e) => setProjName(e.target.value)} />
              </div>
              {sourceType === "upload" ? (
                <div className="space-y-1.5 md:col-span-2">
                  <Label>源码归档（.zip / .tar.gz / .tgz，上限 128MB）</Label>
                  <Input
                    type="file"
                    accept=".zip,.tar.gz,.tgz"
                    onChange={(e) => setUploadFile(e.target.files?.[0] ?? null)}
                  />
                </div>
              ) : (
                <div className="space-y-1.5 md:col-span-2">
                  <Label>{sourceType === "git" ? "Git 仓库地址" : "本机源码绝对路径"}</Label>
                  <Input
                    placeholder={sourceType === "git" ? "https://github.com/owner/repo.git" : "F:\\projects\\my-app"}
                    value={sourceUrl}
                    onChange={(e) => setSourceUrl(e.target.value)}
                  />
                </div>
              )}
            </div>

            <div className="grid gap-3 md:grid-cols-4">
              {sourceType === "git" && (
                <>
                  <div className="space-y-1.5">
                    <Label>分支（可选）</Label>
                    <Input placeholder="main / master" value={branch} onChange={(e) => setBranch(e.target.value)} />
                  </div>
                  <div className="space-y-1.5">
                    <Label>私有仓库 Token（可选）</Label>
                    <Input
                      type="password"
                      placeholder="ghp_... / glpat-..."
                      value={gitToken}
                      onChange={(e) => setGitToken(e.target.value)}
                    />
                  </div>
                </>
              )}
              <div className="space-y-1.5">
                <Label>关联渗透任务（可选）</Label>
                <select className={selectCls + " w-full"} value={bindTaskId} onChange={(e) => setBindTaskId(e.target.value)}>
                  <option value="">不关联任务</option>
                  {tasks.map((t) => (
                    <option key={t.id} value={t.id}>
                      #{t.id} · {t.name || t.description}
                    </option>
                  ))}
                </select>
              </div>
              <div className="space-y-1.5">
                <Label>默认扫描模式</Label>
                <select
                  className={selectCls + " w-full"}
                  value={scanMode}
                  onChange={(e) => setScanMode(e.target.value as "hybrid" | "static")}
                >
                  <option value="hybrid">静态规则 + AI 混合深度审计</option>
                  <option value="static">仅多语言静态规则扫描（极速）</option>
                </select>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={autoScan} onChange={(e) => setAutoScan(e.target.checked)} />
                导入完成后自动启动审计扫描
              </label>
              <div className="flex gap-2">
                <Button variant="ghost" size="sm" onClick={() => setShowCreate(false)}>
                  取消
                </Button>
                <Button size="sm" disabled={creating} onClick={() => void handleCreateProject()}>
                  {creating ? "导入中…" : "确认导入"}
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Main Split Workspace */}
      <div className="grid gap-5 xl:grid-cols-[300px_minmax(0,1fr)]">
        {/* Left: Project List */}
        <aside className="space-y-3">
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center justify-between text-sm">
                <span>审计项目 ({projects.length})</span>
                <span className="font-normal text-muted-foreground text-xs">{rules.length} 条规则</span>
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {projects.length === 0 ? (
                <div className="py-8 text-center text-muted-foreground text-xs">
                  暂无项目，点击右上角「导入项目」添加 Git 仓库、本地目录或源码压缩包。
                </div>
              ) : (
                projects.map((p) => {
                  const active = p.id === selectedProjectId;
                  return (
                    <div
                      key={p.id}
                      onClick={() => setSelectedProjectId(p.id)}
                      className={
                        "cursor-pointer rounded-lg border p-3 transition-colors " +
                        (active ? "border-emerald-500/60 bg-emerald-500/5" : "hover:bg-muted/60")
                      }
                    >
                      <div className="flex items-start justify-between gap-2">
                        <div className="min-w-0">
                          <div className="truncate font-medium text-sm">{p.name}</div>
                          <div className="mt-0.5 truncate font-mono text-[11px] text-muted-foreground">
                            {p.source_type.toUpperCase()} · {p.file_count} 文件 · {p.total_lines.toLocaleString()} 行
                          </div>
                        </div>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="size-7 shrink-0 text-muted-foreground hover:text-destructive"
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleDeleteProject(p.id);
                          }}
                        >
                          <Trash2 className="size-3.5" />
                        </Button>
                      </div>
                      <div className="mt-2 flex flex-wrap items-center gap-1.5">
                        {p.status === "importing" && <Badge variant="secondary">拉取源码中…</Badge>}
                        {p.status === "error" && <Badge variant="destructive">导入异常</Badge>}
                        {(p.critical_count ?? 0) > 0 && (
                          <Badge className="border bg-red-500/15 text-red-600 dark:text-red-400">
                            严重 {p.critical_count}
                          </Badge>
                        )}
                        {(p.high_count ?? 0) > 0 && (
                          <Badge className="border bg-orange-500/15 text-orange-600 dark:text-orange-400">
                            高危 {p.high_count}
                          </Badge>
                        )}
                        {(p.medium_count ?? 0) > 0 && (
                          <Badge className="border bg-amber-500/15 text-amber-600 dark:text-amber-400">
                            中危 {p.medium_count}
                          </Badge>
                        )}
                        {p.status === "ready" && (p.findings_count ?? 0) === 0 && (
                          <span className="text-[11px] text-muted-foreground">尚未命中风险</span>
                        )}
                      </div>
                    </div>
                  );
                })
              )}
            </CardContent>
          </Card>
        </aside>

        {/* Right: Project Workbench */}
        <main className="min-w-0 space-y-4">
          {!selectedProject ? (
            <Card>
              <CardContent className="flex min-h-[360px] flex-col items-center justify-center gap-3 text-muted-foreground">
                <Code2 className="size-10 opacity-40" />
                <p className="text-sm">选择左侧源码项目，或点击「导入项目」开始白盒代码审计。</p>
              </CardContent>
            </Card>
          ) : (
            <>
              {/* Project Overview & Scan Controls */}
              <Card>
                <CardContent className="flex flex-wrap items-center justify-between gap-4 pt-5">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="font-semibold text-lg">{selectedProject.name}</h2>
                      <Badge variant="outline">{selectedProject.source_type}</Badge>
                      {selectedProject.branch && <Badge variant="secondary">{selectedProject.branch}</Badge>}
                      {selectedProject.commit_sha && (
                        <Badge variant="secondary" className="font-mono">
                          {selectedProject.commit_sha}
                        </Badge>
                      )}
                    </div>
                    <p className="truncate font-mono text-muted-foreground text-xs">{selectedProject.source_url}</p>
                    {selectedProject.last_error && (
                      <p className="text-destructive text-xs">{selectedProject.last_error}</p>
                    )}
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {Object.entries(selectedProject.languages || {}).map(([lang, cnt]) => (
                        <Badge key={lang} variant="secondary" className="text-[11px]">
                          {lang} · {cnt}
                        </Badge>
                      ))}
                    </div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Button variant="outline" size="sm" onClick={() => void handleSyncProject()}>
                      <RefreshCw className="mr-1.5 size-3.5" /> 更新索引
                    </Button>
                    <Button
                      variant="outline"
                      size="sm"
                      disabled={busyScan || selectedProject.status !== "ready"}
                      onClick={() => void handleStartScan("static")}
                    >
                      <Play className="mr-1.5 size-3.5" /> 静态扫描
                    </Button>
                    <Button
                      size="sm"
                      disabled={busyScan || selectedProject.status !== "ready"}
                      onClick={() => void handleStartScan("hybrid")}
                    >
                      <Sparkles className="mr-1.5 size-3.5" /> 静态 + AI 深度审计
                    </Button>
                  </div>
                </CardContent>

                {latestScan && (
                  <div className="border-t px-6 py-3 text-xs">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium">最新扫描 #{latestScan.id}</span>
                        <Badge variant={latestScan.status === "completed" ? "secondary" : "default"}>
                          {latestScan.status}
                        </Badge>
                        <span className="text-muted-foreground">
                          {latestScan.summary ||
                            `进度 ${latestScan.files_scanned}/${latestScan.files_total} 文件 · 命中 ${latestScan.findings_count} 条`}
                        </span>
                      </div>
                      {(latestScan.status === "running" || latestScan.status === "queued") && (
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => void api.codeAuditCancelScan(latestScan.id).then(loadProjectDetails)}
                        >
                          <Square className="mr-1 size-3" /> 停止
                        </Button>
                      )}
                    </div>
                  </div>
                )}
              </Card>

              {/* Tabs: Findings / Source Browser / Rule Catalog */}
              <Tabs value={activeTab} onValueChange={setActiveTab}>
                <div className="no-scrollbar max-w-full overflow-x-auto">
                  <TabsList className="w-max min-w-full justify-start sm:w-fit sm:min-w-0">
                    <TabsTrigger value="findings">风险发现 ({findingsTotal})</TabsTrigger>
                    <TabsTrigger value="browser">源码浏览器 ({selectedProject.file_count})</TabsTrigger>
                    <TabsTrigger value="rules">内置规则库 ({rules.length})</TabsTrigger>
                  </TabsList>
                </div>

                {/* Tab 1: Findings Split View */}
                <TabsContent value="findings" className="mt-4 space-y-4">
                  {/* Filter Bar */}
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="relative min-w-[220px] flex-1">
                      <Search className="pointer-events-none absolute top-2.5 left-2.5 size-4 text-muted-foreground" />
                      <Input
                        className="pl-8"
                        placeholder="搜索规则、文件路径、路由、代码片段…"
                        value={searchQuery}
                        onChange={(e) => setSearchQuery(e.target.value)}
                      />
                    </div>
                    <select className={selectCls} value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
                      <option value="">全部级别</option>
                      <option value="critical">严重</option>
                      <option value="high">高危</option>
                      <option value="medium">中危</option>
                      <option value="low">低危</option>
                    </select>
                    <select className={selectCls} value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)}>
                      <option value="">全部类型</option>
                      {Object.entries(CATEGORY_LABEL).map(([k, v]) => (
                        <option key={k} value={k}>
                          {v}
                        </option>
                      ))}
                    </select>
                    <select className={selectCls} value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
                      <option value="">全部状态</option>
                      {Object.entries(STATUS_LABEL).map(([k, v]) => (
                        <option key={k} value={k}>
                          {v}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="grid gap-4 lg:grid-cols-[minmax(320px,0.95fr)_minmax(0,1.25fr)]">
                    {/* Findings List */}
                    <div className="max-h-[720px] space-y-2 overflow-y-auto pr-1">
                      {findings.length === 0 ? (
                        <Card>
                          <CardContent className="py-12 text-center text-muted-foreground text-sm">
                            当前筛选条件下无审计发现。点击上方「静态 + AI 深度审计」开始扫描。
                          </CardContent>
                        </Card>
                      ) : (
                        findings.map((f) => {
                          const active = selectedFinding?.id === f.id;
                          return (
                            <div
                              key={f.id}
                              onClick={() => setSelectedFinding(f)}
                              className={
                                "cursor-pointer rounded-lg border bg-card p-3.5 transition-colors " +
                                (active ? "border-emerald-500 ring-1 ring-emerald-500/30" : "hover:bg-muted/50")
                              }
                            >
                              <div className="flex items-start justify-between gap-2">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <Badge className={"border text-[11px] " + (SEVERITY_STYLE[f.severity] ?? "")}>
                                    {SEVERITY_LABEL[f.severity] ?? f.severity}
                                  </Badge>
                                  <Badge variant="outline" className="text-[11px]">
                                    {CATEGORY_LABEL[f.category] ?? f.category}
                                  </Badge>
                                  {f.ai_verdict && AI_VERDICT_LABEL[f.ai_verdict] && (
                                    <Badge className={"text-[10px] " + AI_VERDICT_LABEL[f.ai_verdict].cls}>
                                      {AI_VERDICT_LABEL[f.ai_verdict].label}
                                    </Badge>
                                  )}
                                </div>
                                <span className="shrink-0 text-[11px] text-muted-foreground">
                                  {STATUS_LABEL[f.status] ?? f.status}
                                </span>
                              </div>
                              <div className="mt-2 font-medium text-sm">{f.title}</div>
                              <div className="mt-1 flex flex-wrap items-center gap-2 font-mono text-[11px] text-muted-foreground">
                                <span className="truncate">
                                  {f.file_path}:{f.line_start}
                                </span>
                                {f.route_hint && (
                                  <Badge variant="secondary" className="font-mono text-[10px]">
                                    {f.route_hint}
                                  </Badge>
                                )}
                              </div>
                            </div>
                          );
                        })
                      )}
                    </div>

                    {/* Finding Detail Pane */}
                    <div className="min-w-0">
                      {!selectedFinding ? (
                        <Card>
                          <CardContent className="py-20 text-center text-muted-foreground text-sm">
                            选择左侧发现查看代码上下文、AI 数据流研判与修复建议。
                          </CardContent>
                        </Card>
                      ) : (
                        <Card>
                          <CardHeader className="space-y-2 pb-3">
                            <div className="flex flex-wrap items-start justify-between gap-2">
                              <div>
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <Badge className={"border " + (SEVERITY_STYLE[selectedFinding.severity] ?? "")}>
                                    {SEVERITY_LABEL[selectedFinding.severity]}
                                  </Badge>
                                  <Badge variant="outline">{selectedFinding.rule_id}</Badge>
                                  <Badge variant="secondary">{selectedFinding.language}</Badge>
                                  {selectedFinding.route_hint && (
                                    <Badge variant="secondary" className="font-mono">
                                      路由 {selectedFinding.route_hint}
                                    </Badge>
                                  )}
                                </div>
                                <CardTitle className="mt-2 text-base">{selectedFinding.title}</CardTitle>
                                <p className="mt-1 font-mono text-muted-foreground text-xs">
                                  {selectedFinding.file_path} : L{selectedFinding.line_start}
                                </p>
                              </div>
                              <div className="flex flex-wrap gap-1.5">
                                <Button
                                  variant="outline"
                                  size="sm"
                                  onClick={() => void openSourceAtLine(selectedFinding.file_path, selectedFinding.line_start)}
                                >
                                  <FileCode2 className="mr-1 size-3.5" /> 查看全文
                                </Button>
                                <Button size="sm" disabled={busyAI} onClick={() => void handleAIAnalyze(selectedFinding)}>
                                  <Bot className="mr-1 size-3.5" /> {busyAI ? "研判中…" : "AI 深度审计"}
                                </Button>
                              </div>
                            </div>
                          </CardHeader>
                          <CardContent className="space-y-4">
                            {/* Code Snippet */}
                            <div>
                              <div className="mb-1.5 font-medium text-xs text-muted-foreground">命中代码上下文</div>
                              <pre className="max-h-64 overflow-auto rounded-lg bg-slate-950 p-3.5 font-mono text-xs leading-6 text-slate-100">
                                {selectedFinding.snippet}
                              </pre>
                            </div>

                            {/* Static Taint Hint */}
                            <div className="rounded-lg border bg-muted/40 p-3 text-xs leading-6">
                              <div className="mb-1 font-medium text-foreground">静态污点 / 规则依据</div>
                              <p className="text-muted-foreground">{selectedFinding.taint_hint}</p>
                            </div>

                            {/* AI Analysis */}
                            {selectedFinding.ai_analysis && (
                              <div className="rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3.5 text-xs leading-6">
                                <div className="mb-1.5 flex items-center gap-2 font-medium text-emerald-700 dark:text-emerald-400">
                                  <Sparkles className="size-3.5" /> AI 深度数据流研判
                                  {selectedFinding.ai_verdict && AI_VERDICT_LABEL[selectedFinding.ai_verdict] && (
                                    <Badge className={AI_VERDICT_LABEL[selectedFinding.ai_verdict].cls}>
                                      {AI_VERDICT_LABEL[selectedFinding.ai_verdict].label}
                                    </Badge>
                                  )}
                                </div>
                                <p className="whitespace-pre-wrap text-foreground">{selectedFinding.ai_analysis}</p>
                              </div>
                            )}

                            {/* Remediation */}
                            {selectedFinding.remediation && (
                              <div className="rounded-lg border bg-muted/30 p-3 text-xs leading-6">
                                <div className="mb-1 font-medium">修复建议</div>
                                <p className="whitespace-pre-wrap text-muted-foreground">{selectedFinding.remediation}</p>
                              </div>
                            )}

                            {/* Triage Status Buttons */}
                            <div className="flex flex-wrap items-center gap-2 border-t pt-3">
                              <span className="text-muted-foreground text-xs">人工定性：</span>
                              {(["open", "confirmed", "false_positive", "fixed", "ignored"] as const).map((st) => (
                                <Button
                                  key={st}
                                  size="sm"
                                  variant={selectedFinding.status === st ? "default" : "outline"}
                                  onClick={() => void handleUpdateFindingStatus(selectedFinding, st)}
                                >
                                  {STATUS_LABEL[st]}
                                </Button>
                              ))}
                            </div>

                            {/* Promote to Task Source Sink */}
                            <div className="space-y-2 rounded-lg border border-dashed p-3">
                              <div className="flex items-center justify-between text-xs">
                                <span className="font-medium flex items-center gap-1.5">
                                  <ShieldAlert className="size-3.5 text-emerald-600" />
                                  灰盒联动：转入渗透任务源码 Sink 台账（动态证真）
                                </span>
                                {selectedFinding.source_sink_id && (
                                  <Badge className="bg-emerald-600 text-white">
                                    <CheckCircle2 className="mr-1 size-3" /> 已入账 Sink #{selectedFinding.source_sink_id}
                                  </Badge>
                                )}
                              </div>
                              <div className="flex flex-wrap gap-2">
                                <select
                                  className={selectCls + " min-w-[200px] flex-1"}
                                  value={promoteTaskId}
                                  onChange={(e) => setPromoteTaskId(e.target.value)}
                                >
                                  <option value="">选择目标渗透任务</option>
                                  {tasks.map((t) => (
                                    <option key={t.id} value={t.id}>
                                      #{t.id} · {t.name || t.description}
                                    </option>
                                  ))}
                                </select>
                                <Input
                                  className="w-48"
                                  placeholder="接口路由（如 /api/v1/...）"
                                  value={promoteRoute}
                                  onChange={(e) => setPromoteRoute(e.target.value)}
                                />
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  disabled={promoting}
                                  onClick={() => void handlePromote(selectedFinding)}
                                >
                                  <Send className="mr-1 size-3.5" /> {promoting ? "写入中…" : "转入任务验证"}
                                </Button>
                              </div>
                            </div>
                          </CardContent>
                        </Card>
                      )}
                    </div>
                  </div>
                </TabsContent>

                {/* Tab 2: Source Browser */}
                <TabsContent value="browser" className="mt-4">
                  <div className="grid gap-4 lg:grid-cols-[300px_minmax(0,1fr)]">
                    <Card>
                      <CardHeader className="pb-2">
                        <Input
                          placeholder="过滤文件路径…"
                          value={treeSearch}
                          onChange={(e) => setTreeSearch(e.target.value)}
                        />
                      </CardHeader>
                      <CardContent className="max-h-[640px] space-y-1 overflow-y-auto">
                        {treeFiles.map((fp) => (
                          <button
                            key={fp}
                            onClick={() => void openSourceAtLine(fp, 1)}
                            className={
                              "block w-full truncate rounded px-2 py-1.5 text-left font-mono text-xs hover:bg-muted " +
                              (openedFile?.path === fp ? "bg-emerald-500/10 font-medium text-emerald-700 dark:text-emerald-400" : "")
                            }
                            title={fp}
                          >
                            {fp}
                          </button>
                        ))}
                        {treeFiles.length === 0 && (
                          <p className="py-8 text-center text-muted-foreground text-xs">无可浏览源码文件</p>
                        )}
                      </CardContent>
                    </Card>
                    <Card className="min-w-0">
                      <CardHeader className="flex flex-row items-center justify-between pb-2">
                        <CardTitle className="truncate font-mono text-sm">
                          {openedFile ? `${openedFile.path} (${openedFile.language} · ${openedFile.lines} 行)` : "选择文件预览源码"}
                        </CardTitle>
                      </CardHeader>
                      <CardContent>
                        {!openedFile ? (
                          <div className="py-24 text-center text-muted-foreground text-sm">
                            点击左侧文件树，或在风险发现中点击「查看全文」定位到具体代码行。
                          </div>
                        ) : (
                          <pre className="max-h-[640px] overflow-auto rounded-lg bg-slate-950 p-4 font-mono text-xs leading-6 text-slate-100">
                            {openedFile.content.split("\n").map((lineText, idx) => {
                              const ln = idx + 1;
                              const isHi = ln === highlightLine;
                              return (
                                <div
                                  key={ln}
                                  id={`audit-code-line-${ln}`}
                                  className={isHi ? "bg-amber-500/25 text-amber-100" : ""}
                                >
                                  <span className="mr-4 inline-block w-10 select-none text-right text-slate-500">
                                    {ln}
                                  </span>
                                  {lineText || " "}
                                </div>
                              );
                            })}
                          </pre>
                        )}
                      </CardContent>
                    </Card>
                  </div>
                </TabsContent>

                {/* Tab 3: Built-in Rules */}
                <TabsContent value="rules" className="mt-4">
                  <Card>
                    <CardHeader>
                      <CardTitle className="text-base">内置多语言白盒审计规则库（{rules.length} 条）</CardTitle>
                    </CardHeader>
                    <CardContent className="grid gap-3 md:grid-cols-2">
                      {rules.map((r) => (
                        <div key={r.id} className="rounded-lg border p-3 text-xs">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-mono font-semibold">{r.id}</span>
                            <div className="flex gap-1.5">
                              <Badge className={"border text-[10px] " + (SEVERITY_STYLE[r.severity] ?? "")}>
                                {SEVERITY_LABEL[r.severity]}
                              </Badge>
                              <Badge variant="outline" className="text-[10px]">
                                {CATEGORY_LABEL[r.category] ?? r.category}
                              </Badge>
                            </div>
                          </div>
                          <div className="mt-1.5 font-medium text-sm">{r.title}</div>
                          <p className="mt-1 text-muted-foreground">{r.description}</p>
                          <div className="mt-2 flex flex-wrap gap-1">
                            {(r.languages?.length ? r.languages : ["全语言"]).map((l) => (
                              <Badge key={l} variant="secondary" className="text-[10px]">
                                {l}
                              </Badge>
                            ))}
                          </div>
                        </div>
                      ))}
                    </CardContent>
                  </Card>
                </TabsContent>
              </Tabs>
            </>
          )}
        </main>
      </div>
    </div>
  );
}
