"use client";

import * as React from "react";
import {
  AlertTriangle,
  Bot,
  ExternalLink,
  GitBranch,
  GitCommitHorizontal,
  KeyRound,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  Sparkles,
  Star,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { CommitIntelItem, CommitIntelRepo, CommitIntelStats } from "@/lib/types";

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
  info: "常规",
};

const CATEGORY_META: Record<string, { label: string; cls: string }> = {
  silent_patch: {
    label: "疑似静默修复",
    cls: "border-purple-500/40 bg-purple-500/15 text-purple-600 dark:text-purple-400",
  },
  security_patch: {
    label: "安全补丁",
    cls: "border-red-500/40 bg-red-500/15 text-red-600 dark:text-red-400",
  },
  secret_leak: {
    label: "凭据泄露",
    cls: "border-rose-500/40 bg-rose-500/15 text-rose-600 dark:text-rose-400",
  },
  risky_change: {
    label: "高危引入",
    cls: "border-amber-500/40 bg-amber-500/15 text-amber-600 dark:text-amber-400",
  },
  normal: {
    label: "常规提交",
    cls: "border-slate-500/30 bg-slate-500/10 text-muted-foreground",
  },
};

const STATUS_LABEL: Record<string, string> = {
  new: "未研判",
  investigating: "跟进中",
  confirmed: "确认高价值",
  ignored: "忽略",
};

const selectCls = "h-9 rounded-md border border-input bg-background px-3 text-sm";

function formatShortTime(ts?: string) {
  if (!ts) return "从未同步";
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return ts;
  return d.toLocaleString("zh-CN", { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
}

export default function CommitIntelPage() {
  const [stats, setStats] = React.useState<CommitIntelStats | null>(null);
  const [repos, setRepos] = React.useState<CommitIntelRepo[]>([]);
  const [items, setItems] = React.useState<CommitIntelItem[]>([]);
  const [total, setTotal] = React.useState(0);
  const [selected, setSelected] = React.useState<CommitIntelItem | null>(null);

  // Filters
  const [repoFilter, setRepoFilter] = React.useState<number>(0);
  const [securityOnly, setSecurityOnly] = React.useState(true);
  const [starredOnly, setStarredOnly] = React.useState(false);
  const [categoryFilter, setCategoryFilter] = React.useState("");
  const [severityFilter, setSeverityFilter] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState("");
  const [query, setQuery] = React.useState("");

  // Add repo form
  const [showAdd, setShowAdd] = React.useState(false);
  const [repoName, setRepoName] = React.useState("");
  const [repoUrl, setRepoUrl] = React.useState("");
  const [provider, setProvider] = React.useState<"github" | "gitlab" | "git">("github");
  const [branch, setBranch] = React.useState("");
  const [token, setToken] = React.useState("");
  const [pollInterval, setPollInterval] = React.useState(60);
  const [maxCommits, setMaxCommits] = React.useState(30);
  const [autoAI, setAutoAI] = React.useState(true);
  const [adding, setAdding] = React.useState(false);

  const [syncingRepoId, setSyncingRepoId] = React.useState<number | null>(null);
  const [busyAI, setBusyAI] = React.useState(false);

  const loadMeta = React.useCallback(async () => {
    try {
      const [st, rp] = await Promise.all([api.commitIntelStats(), api.commitIntelRepos()]);
      setStats(st);
      setRepos(rp.repos ?? []);
    } catch (e) {
      toast.error(`加载仓库列表失败：${(e as Error).message}`);
    }
  }, []);

  const loadItems = React.useCallback(async () => {
    try {
      const r = await api.commitIntelItems({
        repo_id: repoFilter || undefined,
        security_only: securityOnly,
        starred: starredOnly,
        category: categoryFilter,
        severity: severityFilter,
        status: statusFilter,
        q: query,
        limit: 100,
      });
      setItems(r.items ?? []);
      setTotal(r.total ?? 0);
      setSelected((prev) => {
        if (!prev) return r.items?.[0] ?? null;
        return r.items.find((x) => x.id === prev.id) ?? r.items?.[0] ?? null;
      });
    } catch (e) {
      toast.error(`加载 Commit 情报失败：${(e as Error).message}`);
    }
  }, [repoFilter, securityOnly, starredOnly, categoryFilter, severityFilter, statusFilter, query]);

  React.useEffect(() => {
    void loadMeta();
  }, [loadMeta]);

  React.useEffect(() => {
    void loadItems();
  }, [loadItems]);

  React.useEffect(() => {
    if (!repos.some((r) => r.last_status === "syncing")) return;
    const t = setInterval(() => {
      void loadMeta();
      void loadItems();
    }, 2500);
    return () => clearInterval(t);
  }, [repos, loadMeta, loadItems]);

  const handleAddRepo = async () => {
    if (!repoUrl.trim()) {
      toast.error("请输入 GitHub 仓库（如 owner/repo）或完整 Git 地址");
      return;
    }
    setAdding(true);
    try {
      await api.commitIntelCreateRepo({
        name: repoName.trim() || undefined,
        repo_url: repoUrl.trim(),
        provider,
        branch: branch.trim() || undefined,
        token: token.trim() || undefined,
        poll_interval_min: pollInterval,
        max_commits: maxCommits,
        auto_ai: autoAI,
        sync_now: true,
      });
      toast.success("已添加监控仓库并触发首次拉取分析");
      setShowAdd(false);
      setRepoName("");
      setRepoUrl("");
      setBranch("");
      setToken("");
      await loadMeta();
      setTimeout(() => void loadItems(), 1500);
    } catch (e) {
      toast.error(`添加失败：${(e as Error).message}`);
    } finally {
      setAdding(false);
    }
  };

  const handleSyncRepo = async (id: number) => {
    setSyncingRepoId(id);
    try {
      const r = await api.commitIntelSyncRepo(id);
      toast.success(`同步完成：新增 ${r.inserted} 条提交，命中 ${r.security_commits} 条安全情报`);
      await Promise.all([loadMeta(), loadItems()]);
    } catch (e) {
      toast.error(`同步失败：${(e as Error).message}`);
    } finally {
      setSyncingRepoId(null);
    }
  };

  const handleSyncAll = async () => {
    try {
      const r = await api.commitIntelSyncAll();
      toast.success(`已触发 ${r.queued_repos} 个启用仓库后台同步`);
      setTimeout(() => {
        void loadMeta();
        void loadItems();
      }, 1500);
    } catch (e) {
      toast.error(`批量同步失败：${(e as Error).message}`);
    }
  };

  const handleDeleteRepo = async (id: number) => {
    if (!confirm("确定移除该监控仓库及其历史 Commit 情报吗？")) return;
    try {
      await api.commitIntelDeleteRepo(id);
      if (repoFilter === id) setRepoFilter(0);
      toast.success("已移除监控仓库");
      await Promise.all([loadMeta(), loadItems()]);
    } catch (e) {
      toast.error(`删除失败：${(e as Error).message}`);
    }
  };

  const handleToggleRepoEnabled = async (r: CommitIntelRepo) => {
    try {
      await api.commitIntelUpdateRepo(r.id, { enabled: !r.enabled });
      await loadMeta();
    } catch (e) {
      toast.error(`更新失败：${(e as Error).message}`);
    }
  };

  const handleUpdateItem = async (
    item: CommitIntelItem,
    patch: { status?: CommitIntelItem["status"]; starred?: boolean },
  ) => {
    try {
      const r = await api.commitIntelUpdateItem(item.id, patch);
      setItems((prev) => prev.map((x) => (x.id === item.id ? r.item : x)));
      setSelected(r.item);
      if (patch.status) void loadMeta();
    } catch (e) {
      toast.error(`更新失败：${(e as Error).message}`);
    }
  };

  const handleAIAnalyze = async (item: CommitIntelItem) => {
    setBusyAI(true);
    try {
      const r = await api.commitIntelAIAnalyze(item.id);
      setItems((prev) => prev.map((x) => (x.id === item.id ? r.item : x)));
      setSelected(r.item);
      toast.success("AI 1-Day 补丁逆向分析完成");
      void loadMeta();
    } catch (e) {
      toast.error(`AI 研判失败：${(e as Error).message}`);
    } finally {
      setBusyAI(false);
    }
  };

  return (
    <div className="mx-auto w-full max-w-[1680px] space-y-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <div className="mb-1 flex items-center gap-2 text-xs font-medium tracking-[0.16em] text-emerald-600 dark:text-emerald-400">
            <GitBranch className="size-4" /> LANSU / COMMIT INTELLIGENCE
          </div>
          <h1 className="font-semibold text-2xl">Commit 情报</h1>
          <p className="mt-1 text-muted-foreground text-sm">
            持续监控目标开源组件与私有 Git 仓库提交，自动捕获静默安全修复、1-Day 补丁差异与凭据泄露，并支持 AI 逆向研判。
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void handleSyncAll()}>
            <RefreshCw className="mr-1.5 size-4" /> 同步全部仓库
          </Button>
          <Button size="sm" onClick={() => setShowAdd((v) => !v)}>
            <Plus className="mr-1.5 size-4" /> 添加监控仓库
          </Button>
        </div>
      </div>

      {/* Stats Strip */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {[
          { label: "监控仓库", value: `${stats?.enabled_repos ?? 0} / ${stats?.total_repos ?? 0}`, sub: "已启用 / 总计" },
          { label: "安全相关提交", value: stats?.security_commits ?? 0, sub: `共追踪 ${stats?.total_commits ?? 0} 条提交` },
          { label: "疑似静默修复", value: stats?.silent_patches ?? 0, sub: "无安全关键词但含加固 Diff", accent: "text-purple-600 dark:text-purple-400" },
          { label: "凭据泄露告警", value: stats?.secret_leaks ?? 0, sub: "新增或紧急回删密钥", accent: "text-rose-600 dark:text-rose-400" },
          { label: "高危待研判", value: stats?.unreviewed ?? 0, sub: `严重/高危共 ${stats?.critical_high ?? 0} 条`, accent: "text-orange-600 dark:text-orange-400" },
        ].map((card) => (
          <Card key={card.label}>
            <CardContent className="pt-4 pb-3">
              <div className="text-muted-foreground text-xs">{card.label}</div>
              <div className={"mt-1 font-bold text-2xl tabular-nums " + (card.accent ?? "")}>{card.value}</div>
              <div className="mt-0.5 text-[11px] text-muted-foreground">{card.sub}</div>
            </CardContent>
          </Card>
        ))}
      </div>

      {/* Add Repo Form */}
      {showAdd && (
        <Card className="border-emerald-500/30">
          <CardHeader className="pb-3">
            <CardTitle className="text-base">新增 Commit 情报监控仓库</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid gap-3 md:grid-cols-3">
              <div className="space-y-1.5 md:col-span-2">
                <Label>仓库地址（支持 GitHub 简写 owner/repo、HTTPS Git URL 或本机 Git 仓库路径）</Label>
                <Input
                  placeholder="例如：gin-gonic/gin 或 https://github.com/spring-projects/spring-framework"
                  value={repoUrl}
                  onChange={(e) => setRepoUrl(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label>显示名称（可选）</Label>
                <Input placeholder="留空自动识别" value={repoName} onChange={(e) => setRepoName(e.target.value)} />
              </div>
            </div>
            <div className="grid gap-3 md:grid-cols-5">
              <div className="space-y-1.5">
                <Label>平台类型</Label>
                <select
                  className={selectCls + " w-full"}
                  value={provider}
                  onChange={(e) => setProvider(e.target.value as "github" | "gitlab" | "git")}
                >
                  <option value="github">GitHub API / Git</option>
                  <option value="gitlab">GitLab / 私有 Git</option>
                  <option value="git">通用 Git / 本地仓库</option>
                </select>
              </div>
              <div className="space-y-1.5">
                <Label>跟踪分支（可选）</Label>
                <Input placeholder="默认主分支" value={branch} onChange={(e) => setBranch(e.target.value)} />
              </div>
              <div className="space-y-1.5">
                <Label>Access Token（可选，提高配额）</Label>
                <Input
                  type="password"
                  placeholder="ghp_... / glpat-..."
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                />
              </div>
              <div className="space-y-1.5">
                <Label>轮询间隔（分钟）</Label>
                <Input
                  type="number"
                  min={10}
                  max={1440}
                  value={pollInterval}
                  onChange={(e) => setPollInterval(Number(e.target.value) || 60)}
                />
              </div>
              <div className="space-y-1.5">
                <Label>每次拉取提交数</Label>
                <Input
                  type="number"
                  min={5}
                  max={100}
                  value={maxCommits}
                  onChange={(e) => setMaxCommits(Number(e.target.value) || 30)}
                />
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={autoAI} onChange={(e) => setAutoAI(e.target.checked)} />
                对高分安全提交自动调用 AI 做 1-Day 补丁逆向分析
              </label>
              <div className="flex gap-2">
                <Button variant="ghost" size="sm" onClick={() => setShowAdd(false)}>
                  取消
                </Button>
                <Button size="sm" disabled={adding} onClick={() => void handleAddRepo()}>
                  {adding ? "添加中…" : "添加并立即同步"}
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Main Split: Repos + Intel Feed + Diff/AI Inspector */}
      <div className="grid gap-5 xl:grid-cols-[280px_minmax(0,1fr)]">
        {/* Left: Monitored Repos */}
        <aside className="space-y-3">
          <Card>
            <CardHeader className="pb-2">
              <CardTitle className="flex items-center justify-between text-sm">
                <span>监控仓库 ({repos.length})</span>
                {repoFilter > 0 && (
                  <button className="font-normal text-emerald-600 text-xs hover:underline" onClick={() => setRepoFilter(0)}>
                    查看全部
                  </button>
                )}
              </CardTitle>
            </CardHeader>
            <CardContent className="space-y-2">
              {repos.length === 0 ? (
                <p className="py-8 text-center text-muted-foreground text-xs">
                  尚未配置监控仓库，点击右上角「添加监控仓库」即可开始追踪提交情报。
                </p>
              ) : (
                repos.map((r) => {
                  const active = repoFilter === r.id;
                  return (
                    <div
                      key={r.id}
                      onClick={() => setRepoFilter(active ? 0 : r.id)}
                      className={
                        "cursor-pointer rounded-lg border p-3 transition-colors " +
                        (active ? "border-emerald-500/60 bg-emerald-500/5" : "hover:bg-muted/50")
                      }
                    >
                      <div className="flex items-start justify-between gap-1.5">
                        <div className="min-w-0">
                          <div className="truncate font-medium text-sm">{r.name}</div>
                          <div className="mt-0.5 text-[11px] text-muted-foreground">
                            {r.provider} · 每 {r.poll_interval_min} 分钟 · {formatShortTime(r.last_sync_at)}
                          </div>
                        </div>
                        <div className="flex shrink-0 items-center gap-0.5">
                          <Button
                            variant="ghost"
                            size="icon"
                            className="size-7"
                            disabled={syncingRepoId === r.id || r.last_status === "syncing"}
                            onClick={(e) => {
                              e.stopPropagation();
                              void handleSyncRepo(r.id);
                            }}
                            title="立即同步"
                          >
                            <RefreshCw
                              className={
                                "size-3.5 " + (syncingRepoId === r.id || r.last_status === "syncing" ? "animate-spin" : "")
                              }
                            />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            className="size-7 text-muted-foreground hover:text-destructive"
                            onClick={(e) => {
                              e.stopPropagation();
                              void handleDeleteRepo(r.id);
                            }}
                            title="移除仓库"
                          >
                            <Trash2 className="size-3.5" />
                          </Button>
                        </div>
                      </div>
                      <div className="mt-2 flex flex-wrap items-center justify-between gap-1.5 text-[11px]">
                        <div className="flex items-center gap-1.5">
                          <Badge variant={r.security_commits > 0 ? "destructive" : "secondary"} className="text-[10px]">
                            安全 {r.security_commits} / {r.total_commits}
                          </Badge>
                          {r.last_status === "error" && (
                            <Badge variant="destructive" className="text-[10px]">
                              同步失败
                            </Badge>
                          )}
                        </div>
                        <button
                          className="text-muted-foreground hover:text-foreground"
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleToggleRepoEnabled(r);
                          }}
                        >
                          {r.enabled ? "已启用" : "已暂停"}
                        </button>
                      </div>
                      {r.last_error && (
                        <p className="mt-1.5 line-clamp-2 text-[11px] text-destructive" title={r.last_error}>
                          {r.last_error}
                        </p>
                      )}
                    </div>
                  );
                })
              )}
            </CardContent>
          </Card>
        </aside>

        {/* Right: Filter Bar + Feed + Inspector */}
        <main className="min-w-0 space-y-4">
          {/* Filter Bar */}
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-[220px] flex-1">
              <Search className="pointer-events-none absolute top-2.5 left-2.5 size-4 text-muted-foreground" />
              <Input
                className="pl-8"
                placeholder="搜索 Commit 消息、SHA、CVE、漏洞类型、作者…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <Button
              size="sm"
              variant={securityOnly ? "default" : "outline"}
              onClick={() => setSecurityOnly((v) => !v)}
            >
              <ShieldAlert className="mr-1 size-3.5" /> 仅看安全情报
            </Button>
            <Button
              size="sm"
              variant={starredOnly ? "default" : "outline"}
              onClick={() => setStarredOnly((v) => !v)}
            >
              <Star className="mr-1 size-3.5" /> 已收藏
            </Button>
            <select className={selectCls} value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)}>
              <option value="">全部分类</option>
              <option value="silent_patch">疑似静默修复</option>
              <option value="security_patch">安全补丁</option>
              <option value="secret_leak">凭据泄露</option>
              <option value="risky_change">高危引入</option>
              <option value="normal">常规提交</option>
            </select>
            <select className={selectCls} value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
              <option value="">全部等级</option>
              <option value="critical">严重</option>
              <option value="high">高危</option>
              <option value="medium">中危</option>
              <option value="low">低危</option>
            </select>
            <select className={selectCls} value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
              <option value="">全部状态</option>
              <option value="new">未研判</option>
              <option value="investigating">跟进中</option>
              <option value="confirmed">确认高价值</option>
              <option value="ignored">忽略</option>
            </select>
          </div>

          <div className="grid gap-4 lg:grid-cols-[minmax(330px,0.95fr)_minmax(0,1.25fr)]">
            {/* Commit List */}
            <div className="max-h-[760px] space-y-2 overflow-y-auto pr-1">
              <div className="text-muted-foreground text-xs">共 {total} 条提交记录</div>
              {items.length === 0 ? (
                <Card>
                  <CardContent className="py-14 text-center text-muted-foreground text-sm">
                    暂无匹配的 Commit 情报。可尝试关闭「仅看安全情报」查看全部提交，或添加新监控仓库。
                  </CardContent>
                </Card>
              ) : (
                items.map((it) => {
                  const active = selected?.id === it.id;
                  const cat = CATEGORY_META[it.category] ?? CATEGORY_META.normal;
                  const firstLine = it.message.split("\n")[0] || "(无提交说明)";
                  return (
                    <div
                      key={it.id}
                      onClick={() => setSelected(it)}
                      className={
                        "cursor-pointer rounded-lg border bg-card p-3.5 transition-colors " +
                        (active ? "border-emerald-500 ring-1 ring-emerald-500/30" : "hover:bg-muted/50")
                      }
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge className={"border text-[10px] " + (SEVERITY_STYLE[it.severity] ?? "")}>
                            {SEVERITY_LABEL[it.severity]} · {it.risk_score}
                          </Badge>
                          <Badge className={"border text-[10px] " + cat.cls}>{cat.label}</Badge>
                          {it.cve_refs.map((c) => (
                            <Badge key={c} variant="destructive" className="font-mono text-[10px]">
                              {c}
                            </Badge>
                          ))}
                        </div>
                        <button
                          className="text-muted-foreground hover:text-amber-500"
                          onClick={(e) => {
                            e.stopPropagation();
                            void handleUpdateItem(it, { starred: !it.starred });
                          }}
                        >
                          <Star className={"size-4 " + (it.starred ? "fill-amber-400 text-amber-400" : "")} />
                        </button>
                      </div>
                      <div className="mt-2 line-clamp-2 font-medium text-sm">{firstLine}</div>
                      <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                        <span className="font-mono">
                          {it.repo_name} · {it.short_sha} · {it.author_name}
                        </span>
                        <span>{formatShortTime(it.committed_at)}</span>
                      </div>
                      {it.vuln_type && (
                        <div className="mt-1.5 flex items-center gap-2 text-[11px]">
                          <Badge variant="outline" className="text-[10px]">
                            {it.vuln_type}
                          </Badge>
                          {it.ai_analyzed && (
                            <Badge variant="secondary" className="text-[10px] text-emerald-600 dark:text-emerald-400">
                              <Sparkles className="mr-0.5 size-2.5" /> AI 已研判
                            </Badge>
                          )}
                          <span className="ml-auto text-muted-foreground">{STATUS_LABEL[it.status]}</span>
                        </div>
                      )}
                    </div>
                  );
                })
              )}
            </div>

            {/* Commit Inspector */}
            <div className="min-w-0">
              {!selected ? (
                <Card>
                  <CardContent className="py-24 text-center text-muted-foreground text-sm">
                    选择左侧 Commit 查看启发式命中信号、AI 1-Day 补丁逆向摘要与彩色 Diff。
                  </CardContent>
                </Card>
              ) : (
                <Card>
                  <CardHeader className="space-y-2 pb-3">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 space-y-1.5">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge className={"border " + (SEVERITY_STYLE[selected.severity] ?? "")}>
                            {SEVERITY_LABEL[selected.severity]} · 风险分 {selected.risk_score}
                          </Badge>
                          <Badge className={"border " + (CATEGORY_META[selected.category]?.cls ?? "")}>
                            {CATEGORY_META[selected.category]?.label ?? selected.category}
                          </Badge>
                          {selected.vuln_type && <Badge variant="outline">{selected.vuln_type}</Badge>}
                          {selected.cve_refs.map((c) => (
                            <Badge key={c} variant="destructive" className="font-mono">
                              {c}
                            </Badge>
                          ))}
                        </div>
                        <CardTitle className="break-words text-base leading-snug">
                          {selected.message.split("\n")[0]}
                        </CardTitle>
                        <div className="flex flex-wrap items-center gap-2 font-mono text-muted-foreground text-xs">
                          <span className="flex items-center gap-1">
                            <GitCommitHorizontal className="size-3.5" /> {selected.short_sha}
                          </span>
                          <span>{selected.repo_name}</span>
                          <span>
                            {selected.author_name} ({selected.author_email})
                          </span>
                          <span>
                            {selected.files_changed} 文件 (+{selected.additions} / -{selected.deletions})
                          </span>
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        {selected.html_url && /^https?:\/\//i.test(selected.html_url.trim()) && (
                          <Button variant="outline" size="sm" asChild>
                            <a href={selected.html_url.trim()} target="_blank" rel="noopener noreferrer">
                              <ExternalLink className="mr-1 size-3.5" /> 原提交
                            </a>
                          </Button>
                        )}
                        <Button size="sm" disabled={busyAI} onClick={() => void handleAIAnalyze(selected)}>
                          <Bot className="mr-1 size-3.5" /> {busyAI ? "研判中…" : "AI 1-Day 研判"}
                        </Button>
                      </div>
                    </div>
                  </CardHeader>
                  <CardContent className="space-y-4">
                    {/* Triage Controls */}
                    <div className="flex flex-wrap items-center gap-2 border-b pb-3">
                      <span className="text-muted-foreground text-xs">情报状态：</span>
                      {(["new", "investigating", "confirmed", "ignored"] as const).map((st) => (
                        <Button
                          key={st}
                          size="sm"
                          variant={selected.status === st ? "default" : "outline"}
                          onClick={() => void handleUpdateItem(selected, { status: st })}
                        >
                          {STATUS_LABEL[st]}
                        </Button>
                      ))}
                    </div>

                    {/* Heuristic Signals */}
                    {selected.signals.length > 0 && (
                      <div className="rounded-lg border bg-muted/40 p-3 text-xs">
                        <div className="mb-1.5 flex items-center gap-1.5 font-medium">
                          {selected.category === "secret_leak" ? (
                            <KeyRound className="size-3.5 text-rose-500" />
                          ) : (
                            <AlertTriangle className="size-3.5 text-amber-500" />
                          )}
                          命中情报信号 ({selected.signals.length})
                        </div>
                        <ul className="list-disc space-y-1 pl-4 text-muted-foreground">
                          {selected.signals.map((sig, i) => (
                            <li key={i}>{sig}</li>
                          ))}
                        </ul>
                      </div>
                    )}

                    {/* AI 1-Day Patch Reverse Analysis */}
                    {selected.ai_analyzed && (
                      <div className="space-y-2 rounded-lg border border-emerald-500/30 bg-emerald-500/5 p-3.5 text-xs leading-6">
                        <div className="flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-400">
                          <Sparkles className="size-3.5" /> AI 1-Day 补丁逆向摘要
                        </div>
                        <p className="whitespace-pre-wrap text-foreground">{selected.ai_summary}</p>
                        {selected.ai_exploit_notes && (
                          <div className="border-t border-emerald-500/20 pt-2">
                            <div className="mb-1 font-medium text-emerald-700 dark:text-emerald-400">
                              受影响入口与排查/验证思路
                            </div>
                            <p className="whitespace-pre-wrap text-muted-foreground">{selected.ai_exploit_notes}</p>
                          </div>
                        )}
                      </div>
                    )}

                    {/* Changed Files */}
                    {selected.changed_files.length > 0 && (
                      <div>
                        <div className="mb-1.5 font-medium text-muted-foreground text-xs">
                          变更文件 ({selected.changed_files.length})
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {selected.changed_files.slice(0, 20).map((f) => (
                            <Badge key={f} variant="secondary" className="font-mono text-[11px]">
                              {f}
                            </Badge>
                          ))}
                        </div>
                      </div>
                    )}

                    {/* Colorized Unified Diff */}
                    <div>
                      <div className="mb-1.5 font-medium text-muted-foreground text-xs">Commit Unified Diff</div>
                      {!selected.diff_excerpt ? (
                        <div className="rounded-lg border p-6 text-center text-muted-foreground text-xs">
                          该提交暂无可用 Diff 摘要（可能超出 API 详情配额或为纯合并提交）。
                        </div>
                      ) : (
                        <pre className="max-h-[460px] overflow-auto rounded-lg bg-slate-950 p-3 font-mono text-xs leading-5 text-slate-200">
                          {selected.diff_excerpt.split("\n").map((line, i) => {
                            let cls = "";
                            if (line.startsWith("+") && !line.startsWith("+++")) {
                              cls = "bg-emerald-950/80 text-emerald-300";
                            } else if (line.startsWith("-") && !line.startsWith("---")) {
                              cls = "bg-red-950/80 text-red-300";
                            } else if (line.startsWith("@@") || line.startsWith("diff --git")) {
                              cls = "bg-sky-950/60 text-sky-300 font-semibold";
                            }
                            return (
                              <div key={i} className={"px-1.5 " + cls}>
                                {line || " "}
                              </div>
                            );
                          })}
                        </pre>
                      )}
                    </div>
                  </CardContent>
                </Card>
              )}
            </div>
          </div>
        </main>
      </div>
    </div>
  );
}
