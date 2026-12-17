"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  DownloadIcon,
  MonitorCogIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  SquareIcon,
  WrenchIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api } from "@/lib/api";
import type { HostEnvStatus, HostInstallJob, HostToolStatus, InstallProxyCheckResult } from "@/lib/types";

export default function HostEnvPage() {
  const [data, setData] = React.useState<HostEnvStatus | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [selected, setSelected] = React.useState<Set<string>>(new Set());

  const [installProxy, setInstallProxy] = React.useState("");
  const [savingProxy, setSavingProxy] = React.useState(false);
  const [checkingProxy, setCheckingProxy] = React.useState(false);
  const [proxyCheck, setProxyCheck] = React.useState<InstallProxyCheckResult | null>(null);

  const [job, setJob] = React.useState<HostInstallJob | null>(null);
  const [starting, setStarting] = React.useState(false);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const r = await api.hostenvStatus();
      setData(r);
      setInstallProxy(r.install_proxy ?? "");
    } catch (e) {
      toast.error(`读取宿主环境失败：${(e as Error).message}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    if (!job || job.status !== "running") return;
    const timer = window.setInterval(async () => {
      try {
        const r = await api.hostenvJob(job.id);
        setJob(r.job);
        if (r.job.status !== "running") {
          window.clearInterval(timer);
          void load();
          if (r.job.status === "done") toast.success("安装任务已完成");
          else if (r.job.status === "failed") toast.error(`安装失败：${r.job.error || "查看日志"}`);
        }
      } catch {
        window.clearInterval(timer);
      }
    }, 1500);
    return () => window.clearInterval(timer);
  }, [job, load]);

  const toggleSelect = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleSaveProxy = async () => {
    setSavingProxy(true);
    try {
      const r = await api.hostenvSaveInstallProxy(installProxy);
      setInstallProxy(r.install_proxy);
      toast.success(r.install_proxy ? "已保存装机代理" : "已清空装机代理（使用直连）");
    } catch (e) {
      toast.error(`保存失败：${(e as Error).message}`);
    } finally {
      setSavingProxy(false);
    }
  };

  const handleCheckProxy = async () => {
    setCheckingProxy(true);
    setProxyCheck(null);
    try {
      const r = await api.hostenvProxyCheck(installProxy);
      setProxyCheck(r);
      if (r.ok) toast.success(`连通性正常（${r.latency_ms ?? 0}ms）`);
      else toast.error(`检测失败：${r.error || r.hint || "不可达"}`);
    } catch (e) {
      toast.error(`检测失败：${(e as Error).message}`);
    } finally {
      setCheckingProxy(false);
    }
  };

  const handleInstallOne = async (id: string) => {
    setStarting(true);
    try {
      const r = await api.hostenvInstall(id, installProxy);
      setJob(r.job);
      toast.success(`已启动安装：${id}`);
    } catch (e) {
      toast.error(`无法安装：${(e as Error).message}`);
    } finally {
      setStarting(false);
    }
  };

  const handleInstallBatch = async () => {
    const ids = [...selected];
    if (ids.length === 0) return;
    setStarting(true);
    try {
      const r = await api.hostenvInstallBatch(ids, installProxy);
      setJob(r.job);
      setSelected(new Set());
      toast.success(`已启动批量安装（${ids.length} 项）`);
    } catch (e) {
      toast.error(`批量安装失败：${(e as Error).message}`);
    } finally {
      setStarting(false);
    }
  };

  const handleCancelJob = async () => {
    if (!job) return;
    try {
      await api.hostenvCancel(job.id);
      toast.success("已发送取消信号");
    } catch (e) {
      toast.error(`取消失败：${(e as Error).message}`);
    }
  };

  const grouped = React.useMemo(() => {
    if (!data) return [] as Array<{ key: string; label: string; items: HostToolStatus[] }>;
    const byCat = new Map<string, HostToolStatus[]>();
    for (const t of data.tools) {
      const arr = byCat.get(t.category) ?? [];
      arr.push(t);
      byCat.set(t.category, arr);
    }
    return data.categories
      .map((c) => ({ key: c.key, label: c.label, items: byCat.get(c.key) ?? [] }))
      .filter((g) => g.items.length > 0);
  }, [data]);

  return (
    <div className="mx-auto flex w-full max-w-6xl flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-xl">
            <MonitorCogIcon className="size-5" /> 宿主环境体检
          </h1>
          <p className="text-muted-foreground text-sm">
            检查宿主机运行环境、网络/DNS 诊断工具与代码审计依赖；Linux root 宿主机支持按固定白名单配方一键安装。
          </p>
        </div>
        <div className="flex items-center gap-2">
          {selected.size > 0 && (
            <Button size="sm" onClick={() => void handleInstallBatch()} disabled={starting || job?.status === "running"}>
              <DownloadIcon className="size-4" /> 批量安装已选 ({selected.size})
            </Button>
          )}
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} /> 重新体检
          </Button>
        </div>
      </div>

      {data && (
        <div className="grid gap-3 sm:grid-cols-4">
          <Card>
            <CardContent className="pt-4">
              <div className="text-muted-foreground text-xs">系统平台</div>
              <div className="mt-1 font-mono font-semibold text-base">
                {data.os} / {data.arch}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="pt-4">
              <div className="text-muted-foreground text-xs">系统包管理器</div>
              <div className="mt-1 font-mono font-semibold text-base">{data.pkg_mgr || "未检测到"}</div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="pt-4">
              <div className="text-muted-foreground text-xs">已安装覆盖</div>
              <div className="mt-1 font-semibold text-base">
                {data.installed_count} / {data.total_count}
              </div>
            </CardContent>
          </Card>
          <Card>
            <CardContent className="pt-4">
              <div className="text-muted-foreground text-xs">白名单安装器</div>
              <div className="mt-1">
                {data.can_install ? (
                  <Badge className="bg-emerald-600 hover:bg-emerald-600">可用 (root)</Badge>
                ) : (
                  <Badge variant="outline">仅体检模式</Badge>
                )}
              </div>
            </CardContent>
          </Card>
        </div>
      )}

      {data && !data.can_install && data.install_reason && (
        <Alert>
          <ShieldCheckIcon />
          <AlertTitle>当前为只读体检模式</AlertTitle>
          <AlertDescription>{data.install_reason}</AlertDescription>
        </Alert>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">装机代理（维护期下载用，独立于目标业务代理）</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-[260px] flex-1 space-y-1.5">
              <Label>代理地址（留空直连，支持 http/https/socks5）</Label>
              <Input
                placeholder="http://127.0.0.1:7897"
                value={installProxy}
                onChange={(e) => setInstallProxy(e.target.value)}
              />
            </div>
            <Button variant="outline" onClick={() => void handleCheckProxy()} disabled={checkingProxy}>
              {checkingProxy ? "检测中…" : "测试连通性"}
            </Button>
            <Button onClick={() => void handleSaveProxy()} disabled={savingProxy}>
              保存代理
            </Button>
          </div>
          {proxyCheck && (
            <div className="rounded-md border bg-muted/40 p-2.5 text-xs">
              <span className={proxyCheck.ok ? "font-medium text-emerald-600" : "font-medium text-destructive"}>
                {proxyCheck.ok ? "连通正常" : "连通失败"}
              </span>
              {proxyCheck.latency_ms != null && <span className="ml-2 text-muted-foreground">{proxyCheck.latency_ms}ms</span>}
              {proxyCheck.status ? <span className="ml-2 text-muted-foreground">HTTP {proxyCheck.status}</span> : null}
              {proxyCheck.hint && <span className="ml-2 text-muted-foreground">· {proxyCheck.hint}</span>}
              {proxyCheck.error && <span className="ml-2 text-destructive">· {proxyCheck.error}</span>}
            </div>
          )}
        </CardContent>
      </Card>

      {job && (
        <Card>
          <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2 text-base">
              <WrenchIcon className="size-4" /> 安装任务 {job.id}
              <Badge variant={job.status === "done" ? "default" : job.status === "running" ? "secondary" : "destructive"}>
                {job.status}
              </Badge>
            </CardTitle>
            {job.status === "running" && (
              <Button size="sm" variant="destructive" onClick={() => void handleCancelJob()}>
                <SquareIcon className="size-3.5" /> 取消任务
              </Button>
            )}
          </CardHeader>
          <CardContent>
            {job.error && <p className="mb-2 text-destructive text-xs">{job.error}</p>}
            <pre className="max-h-72 overflow-auto rounded-md bg-muted p-3 font-mono text-xs whitespace-pre-wrap">
              {job.log || "正在执行白名单安装配方…"}
            </pre>
          </CardContent>
        </Card>
      )}

      {grouped.map((group) => (
        <Card key={group.key}>
          <CardHeader>
            <CardTitle className="text-base">
              {group.label}（{group.items.filter((x) => x.installed).length}/{group.items.length}）
            </CardTitle>
          </CardHeader>
          <CardContent className="grid gap-2.5 md:grid-cols-2">
            {group.items.map((tool) => (
              <div key={tool.id} className="flex items-start justify-between gap-3 rounded-lg border p-3">
                <div className="flex items-start gap-2.5 min-w-0">
                  {!tool.installed && tool.can_install && (
                    <Checkbox
                      className="mt-1"
                      checked={selected.has(tool.id)}
                      onCheckedChange={() => toggleSelect(tool.id)}
                    />
                  )}
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {tool.installed ? (
                        <CheckCircle2Icon className="size-4 shrink-0 text-emerald-600" />
                      ) : (
                        <XCircleIcon className="size-4 shrink-0 text-muted-foreground" />
                      )}
                      <span className="font-medium text-sm">{tool.name}</span>
                      <Badge variant="outline" className="font-mono text-[10px]">
                        {tool.binary}
                      </Badge>
                    </div>
                    <p className="mt-0.5 text-muted-foreground text-xs">{tool.description}</p>
                    {tool.installed ? (
                      <p className="mt-1 truncate font-mono text-[11px] text-muted-foreground" title={tool.version || tool.path}>
                        {tool.version || tool.path}
                      </p>
                    ) : tool.manual_hint ? (
                      <p className="mt-1 text-[11px] text-amber-600 dark:text-amber-500">{tool.manual_hint}</p>
                    ) : null}
                  </div>
                </div>
                {!tool.installed && tool.can_install && (
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={starting || job?.status === "running"}
                    onClick={() => void handleInstallOne(tool.id)}
                  >
                    <DownloadIcon className="size-3.5" /> 安装
                  </Button>
                )}
              </div>
            ))}
          </CardContent>
        </Card>
      ))}
    </div>
  );
}
