"use client";

import * as React from "react";
import Link from "next/link";
import {
  CheckCircle2Icon,
  ClipboardPasteIcon,
  DownloadIcon,
  FlaskConicalIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  SaveIcon,
  SquareIcon,
  Trash2Icon,
  WifiIcon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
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
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type {
  LocalProxyCandidate,
  MihomoStatus,
  ProxyPoolEntry,
  ProxyPoolSnapshot,
  SubscriptionFetchResult,
} from "@/lib/types";

type ProxyRotateStrategy = "sequential" | "random" | "sticky_host";

const STRATEGY_LABEL: Record<ProxyRotateStrategy, string> = {
  sequential: "轮询(按顺序)",
  random: "随机",
  sticky_host: "按目标粘性(同目标固定出口)",
};

function parseProxyStrategy(v?: string): ProxyRotateStrategy {
  if (v === "random" || v === "sticky_host") return v;
  return "sequential";
}

export default function ProxyPoolPage() {
  const [pool, setPool] = React.useState<ProxyPoolSnapshot | null>(null);
  const [mihomo, setMihomo] = React.useState<MihomoStatus | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [testingAll, setTestingAll] = React.useState(false);
  const [testingId, setTestingId] = React.useState<string | null>(null);

  // 策略配置
  const [timedEnabled, setTimedEnabled] = React.useState(false);
  const [intervalSec, setIntervalSec] = React.useState(30);
  const [onFailure, setOnFailure] = React.useState(false);
  const [strategy, setStrategy] = React.useState<ProxyRotateStrategy>("sequential");
  const [failThreshold, setFailThreshold] = React.useState(3);
  const [cooldownSec, setCooldownSec] = React.useState(60);
  const [healthIntervalSec, setHealthIntervalSec] = React.useState(30);
  const [rotateOnWaf, setRotateOnWaf] = React.useState(true);
  const [wafThreshold, setWafThreshold] = React.useState(2);

  // 弹窗状态
  const [subOpen, setSubOpen] = React.useState(false);
  const [subURL, setSubURL] = React.useState("");
  const [subLoading, setSubLoading] = React.useState(false);
  const [subResult, setSubResult] = React.useState<SubscriptionFetchResult | null>(null);
  const [outbound, setOutbound] = React.useState("");
  const [mihomoBusy, setMihomoBusy] = React.useState(false);

  const [bulkOpen, setBulkOpen] = React.useState(false);
  const [bulkText, setBulkText] = React.useState("");
  const [bulkImporting, setBulkImporting] = React.useState(false);

  const [addOpen, setAddOpen] = React.useState(false);
  const [addForm, setAddForm] = React.useState({ url: "", name: "", remark: "" });

  const [localBusy, setLocalBusy] = React.useState(false);
  const [localCandidates, setLocalCandidates] = React.useState<LocalProxyCandidate[]>([]);

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [p, m] = await Promise.all([
        api.proxyPool(),
        api.mihomoStatus().catch(() => null),
      ]);
      setPool(p);
      setTimedEnabled(!!p.timed_enabled);
      setIntervalSec(p.interval_seconds || 30);
      setOnFailure(!!p.on_failure);
      setStrategy(parseProxyStrategy(p.strategy));
      setFailThreshold(p.health_fail_threshold || 3);
      setCooldownSec(p.health_cooldown_seconds || 60);
      setHealthIntervalSec(p.health_check_interval_seconds || 30);
      setRotateOnWaf(p.rotate_on_waf !== false);
      setWafThreshold(p.waf_rotate_threshold || 2);
      if (m) setMihomo(m.status);
    } catch (e) {
      toast.error("加载代理池失败: " + String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const entries = pool?.entries ?? [];
  const healthyCount = entries.filter((e) => e.enabled && e.health === "healthy").length;
  const enabledCount = entries.filter((e) => e.enabled).length;

  const savePolicy = async () => {
    setSaving(true);
    try {
      await api.importProxyPool({
        text: "",
        timed_enabled: timedEnabled,
        interval_seconds: Math.max(3, Number(intervalSec) || 30),
        on_failure: onFailure,
        strategy,
        health_fail_threshold: Math.max(1, Number(failThreshold) || 3),
        health_cooldown_seconds: Math.max(5, Number(cooldownSec) || 60),
        health_check_interval_seconds: Math.max(1, Number(healthIntervalSec) || 30),
        rotate_on_waf: rotateOnWaf,
        waf_rotate_threshold: Math.max(1, Number(wafThreshold) || 2),
      });
      toast.success("代理池策略已保存并热应用");
      void load();
    } catch (e) {
      toast.error("保存失败: " + String(e));
    } finally {
      setSaving(false);
    }
  };

  const detectLocal = async () => {
    setLocalBusy(true);
    try {
      const r = await api.detectLocalProxies({ apply: true });
      setLocalCandidates(r.candidates ?? []);
      const ok = (r.candidates ?? []).filter((c) => c.ok).length;
      if (ok === 0) {
        toast.warning("未发现可用本机代理端口；请先启动 Clash/mihomo，或点击「订阅导入」启动内置内核");
      } else {
        toast.success(`发现 ${ok} 个可用本机端口，已接入 ${r.added} 条`);
        void load();
      }
    } catch (e) {
      toast.error("检测本机代理失败: " + String(e));
    } finally {
      setLocalBusy(false);
    }
  };

  const fetchSubscription = async () => {
    if (!subURL.trim()) {
      toast.error("请填写订阅地址");
      return;
    }
    setSubLoading(true);
    try {
      const r = await api.fetchProxySubscription(subURL.trim(), true);
      setSubResult(r);
      setOutbound(r.group_names?.[0] ?? "");
      if (r.format === "clash") {
        toast.info(
          `识别到 Clash YAML：${r.proxies ?? 0} 个节点（其中 ${r.direct_nodes ?? 0} 个直连代理）；可直接启动内置 mihomo 或导入直连节点`,
          { duration: 8000 },
        );
        return;
      }
      if (!r.text?.trim()) {
        toast.error(r.note || "订阅里没有可直接导入的 http/https/socks5 节点");
        return;
      }
      const imp = await api.importProxyPool({ text: r.text });
      toast.success(`订阅已导入：当前共 ${imp.entries.length} 条代理`);
      setSubOpen(false);
      setSubURL("");
      setSubResult(null);
      void load();
    } catch (e) {
      toast.error("拉取订阅失败: " + String(e));
    } finally {
      setSubLoading(false);
    }
  };

  const importDirectNodes = async () => {
    if (!subResult?.text?.trim()) {
      toast.error("该 Clash 订阅中没有可直接导入的 http/socks5 节点");
      return;
    }
    try {
      await api.importProxyPool({ text: subResult.text });
      toast.success("直连节点已加入代理池");
      setSubOpen(false);
      void load();
    } catch (e) {
      toast.error("导入失败: " + String(e));
    }
  };

  const installMihomo = async () => {
    setMihomoBusy(true);
    try {
      const r = await api.mihomoInstall({});
      toast.success(`mihomo ${r.install.version} 已安装`);
      const st = await api.mihomoStatus();
      setMihomo(st.status);
    } catch (e) {
      toast.error("安装 mihomo 失败: " + String(e));
    } finally {
      setMihomoBusy(false);
    }
  };

  const startMihomoFromSub = async () => {
    const yaml = subResult?.clash_yaml;
    if (!yaml) return;
    setMihomoBusy(true);
    try {
      const r = await api.mihomoStart({ yaml, use: true, outbound: outbound || undefined });
      setMihomo(r.status);
      toast.success(`mihomo 已启动（端口 ${r.status.port}）并接入代理池`);
      setSubOpen(false);
      void load();
    } catch (e) {
      toast.error("启动 mihomo 失败: " + String(e));
    } finally {
      setMihomoBusy(false);
    }
  };

  const stopMihomo = async () => {
    setMihomoBusy(true);
    try {
      await api.mihomoStop();
      toast.success("mihomo 已停止并从代理池移除");
      void load();
    } catch (e) {
      toast.error("停止失败: " + String(e));
    } finally {
      setMihomoBusy(false);
    }
  };

  const runBulkImport = async () => {
    if (!bulkText.trim()) {
      toast.error("请粘贴代理列表");
      return;
    }
    setBulkImporting(true);
    try {
      const res = await api.importProxyPool({ text: bulkText });
      toast.success(
        `批量导入完成：当前共 ${res.entries.length} 条${res.errors.length ? `（跳过 ${res.errors.length} 条异常行）` : ""}`,
      );
      setBulkOpen(false);
      setBulkText("");
      void load();
    } catch (e) {
      toast.error("批量导入失败: " + String(e));
    } finally {
      setBulkImporting(false);
    }
  };

  const addSingle = async () => {
    const u = addForm.url.trim();
    if (!u) {
      toast.error("请填写代理地址");
      return;
    }
    const line = [u, addForm.name.trim(), addForm.remark.trim()].filter(Boolean).join("|");
    try {
      const res = await api.importProxyPool({ text: line });
      if (res.errors.length > 0) {
        toast.error(res.errors[0].error);
        return;
      }
      toast.success("代理已添加");
      setAddOpen(false);
      setAddForm({ url: "", name: "", remark: "" });
      void load();
    } catch (e) {
      toast.error("添加失败: " + String(e));
    }
  };

  const testAll = async () => {
    setTestingAll(true);
    try {
      await api.testAllProxyPool();
      toast.success("全部代理测活完成");
      void load();
    } catch (e) {
      toast.error("测活失败: " + String(e));
    } finally {
      setTestingAll(false);
    }
  };

  const testOne = async (id: string) => {
    setTestingId(id);
    try {
      const r = await api.testProxyPoolEntry(id);
      if (r.ok) toast.success(`代理可用（${r.result?.latency_ms ?? 0}ms）`);
      else toast.error(r.result?.error || "代理不可用");
      void load();
    } catch (e) {
      toast.error("探测失败: " + String(e));
    } finally {
      setTestingId(null);
    }
  };

  const toggleEntry = async (entry: ProxyPoolEntry, enabled: boolean) => {
    try {
      await api.updateProxyPool(entry.id, { enabled });
      void load();
    } catch (e) {
      toast.error("更新失败: " + String(e));
    }
  };

  const activateEntry = async (id: string) => {
    try {
      await api.activateProxyPool(id);
      toast.success("已切换活跃出口");
      void load();
    } catch (e) {
      toast.error("切换失败: " + String(e));
    }
  };

  const removeEntry = async (id: string) => {
    try {
      await api.deleteProxyPool(id);
      toast.success("已删除代理");
      void load();
    } catch (e) {
      toast.error("删除失败: " + String(e));
    }
  };

  return (
    <div className="flex h-full min-w-0 flex-col gap-4 overflow-y-auto">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-lg font-semibold">代理池</h1>
          <Badge variant={entries.length > 0 ? "default" : "secondary"}>
            {entries.length === 0 ? "空池(直连/全局代理)" : `共 ${entries.length} 条 · ${healthyCount}/${enabledCount} 健康`}
          </Badge>
          {mihomo?.running ? (
            <Badge variant="outline" className="gap-1">
              mihomo 运行中 · 端口 {mihomo.port}
            </Badge>
          ) : (
            <Badge variant="secondary">mihomo {mihomo?.installed ? "未运行" : "未安装"}</Badge>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void detectLocal()} disabled={localBusy}>
            <WifiIcon className={"mr-1 size-4" + (localBusy ? " animate-pulse" : "")} />
            检测本机代理
          </Button>
          <Button variant="outline" size="sm" onClick={() => setSubOpen(true)}>
            <DownloadIcon className="mr-1 size-4" />
            订阅导入
          </Button>
          <Button variant="outline" size="sm" onClick={() => setBulkOpen(true)}>
            <ClipboardPasteIcon className="mr-1 size-4" />
            批量导入
          </Button>
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className={"mr-1 size-4" + (loading ? " animate-spin" : "")} />
            刷新
          </Button>
          <Button size="sm" onClick={() => void savePolicy()} disabled={saving}>
            <SaveIcon className="mr-1 size-4" />
            保存并热应用
          </Button>
        </div>
      </div>

      <p className="text-xs text-muted-foreground">
        管理多上游 HTTP/HTTPS/SOCKS5 代理池，支持定时轮换、失效熔断与 WAF 命中自动切出口；
        当前活跃出口：{pool?.active_proxy ? <code className="text-foreground">{pool.active_proxy}</code> : "直连"}。
      </p>

      {localCandidates.length > 0 && (
        <Card>
          <CardContent className="flex flex-wrap items-center gap-2 pt-4 text-xs">
            <span className="font-medium">本机代理探测：</span>
            {localCandidates.map((c) => (
              <Badge key={c.url} variant={c.ok ? "default" : "outline"} className="gap-1 font-mono">
                {c.ok ? <CheckCircle2Icon className="size-3" /> : <XCircleIcon className="size-3 text-muted-foreground" />}
                :{c.port} {c.ok ? `${c.latency_ms}ms` : "不可用"}
              </Badge>
            ))}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm font-medium">轮换策略</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-center gap-3">
            <Select value={strategy} onValueChange={(v) => setStrategy(parseProxyStrategy(v))}>
              <SelectTrigger className="w-full sm:w-64">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="sequential">{STRATEGY_LABEL.sequential}</SelectItem>
                <SelectItem value="sticky_host">{STRATEGY_LABEL.sticky_host}</SelectItem>
                <SelectItem value="random">{STRATEGY_LABEL.random}</SelectItem>
              </SelectContent>
            </Select>
            <span className="text-xs text-muted-foreground">
              连败达到阈值自动熔断冷却；「按目标粘性」保持同一目标域名固定出口，仅在该节点失效或命中 WAF 时局部切换；代理池非空时优先于「全局出口代理」。
            </span>
          </div>

          <div className="grid gap-3 sm:grid-cols-3">
            <div className="flex items-center justify-between rounded-md border px-3 py-2">
              <div>
                <p className="text-sm">定时轮换</p>
                <p className="text-xs text-muted-foreground">按间隔自动切换出口</p>
              </div>
              <Switch checked={timedEnabled} onCheckedChange={setTimedEnabled} />
            </div>
            <div className="flex items-center justify-between rounded-md border px-3 py-2">
              <div>
                <p className="text-sm">失效轮换</p>
                <p className="text-xs text-muted-foreground">代理失败自动切健康节点</p>
              </div>
              <Switch checked={onFailure} onCheckedChange={setOnFailure} />
            </div>
            <div className="flex items-center justify-between rounded-md border px-3 py-2">
              <div>
                <p className="text-sm">WAF 命中轮换</p>
                <p className="text-xs text-muted-foreground">连续拦截自动切换出口</p>
              </div>
              <Switch checked={rotateOnWaf} onCheckedChange={setRotateOnWaf} />
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label className="text-xs">轮换间隔（秒，≥3）</Label>
              <Input
                type="number"
                min={3}
                value={intervalSec}
                onChange={(e) => setIntervalSec(Number(e.target.value) || 3)}
              />
            </div>
            <div className="space-y-1">
              <Label className="text-xs">WAF 连续拦截切换阈值（次）</Label>
              <Input
                type="number"
                min={1}
                value={wafThreshold}
                onChange={(e) => setWafThreshold(Number(e.target.value) || 1)}
              />
            </div>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm font-medium">健康检查与验证</CardTitle>
        </CardHeader>
        <CardContent className="flex flex-wrap items-end gap-3">
          <div className="w-40 space-y-1">
            <Label className="text-xs">连续失败熔断阈值（次）</Label>
            <Input
              type="number"
              min={1}
              value={failThreshold}
              onChange={(e) => setFailThreshold(Number(e.target.value) || 1)}
            />
          </div>
          <div className="w-40 space-y-1">
            <Label className="text-xs">故障冷却时间（秒）</Label>
            <Input
              type="number"
              min={5}
              value={cooldownSec}
              onChange={(e) => setCooldownSec(Number(e.target.value) || 5)}
            />
          </div>
          <div className="w-44 space-y-1">
            <Label className="text-xs">自动检查间隔（秒，0=关闭）</Label>
            <Input
              type="number"
              min={0}
              value={healthIntervalSec}
              onChange={(e) => setHealthIntervalSec(Math.max(0, Number(e.target.value) || 0))}
            />
          </div>
          <Button variant="outline" onClick={() => void testAll()} disabled={testingAll || entries.length === 0}>
            <FlaskConicalIcon className={"mr-1 size-4" + (testingAll ? " animate-pulse" : "")} />
            验证全部
          </Button>
          {mihomo?.running && (
            <Button variant="outline" onClick={() => void stopMihomo()} disabled={mihomoBusy}>
              <SquareIcon className="mr-1 size-4" />
              停止 mihomo
            </Button>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2 pb-2">
          <CardTitle className="text-sm font-medium">上游代理</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <Link href="/system/proxypool/clash">
              <Button variant="outline" size="sm">
                <WifiIcon className="mr-1 size-4" />
                Clash 节点管理
              </Button>
            </Link>
            <Button variant="outline" size="sm" onClick={() => setAddOpen(true)}>
              <PlusIcon className="mr-1 size-4" />
              添加
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {entries.length === 0 ? (
            <p className="py-6 text-sm text-muted-foreground">
              暂无条目。用「批量导入」一次贴入整份代理列表，或点「添加」逐条录入（http/https/socks5，支持 user:pass），或前往「Clash 节点管理」启动 mihomo。
            </p>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>名称 / 备注</TableHead>
                  <TableHead>代理地址（脱敏）</TableHead>
                  <TableHead>健康 / 延迟 / 出口 IP</TableHead>
                  <TableHead className="w-20">启用</TableHead>
                  <TableHead className="w-36 text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {entries.map((e) => {
                  const isActive = pool?.active_id === e.id;
                  return (
                    <TableRow key={e.id}>
                      <TableCell>
                        <div className="flex items-center gap-1.5 font-medium">
                          <span>{e.name || e.id}</span>
                          {isActive && <Badge>当前活跃</Badge>}
                        </div>
                        {e.remark && <p className="text-xs text-muted-foreground">{e.remark}</p>}
                      </TableCell>
                      <TableCell className="font-mono text-xs">{e.url}</TableCell>
                      <TableCell className="text-xs">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge
                            variant={
                              e.health === "healthy" ? "default" : e.health === "unhealthy" ? "destructive" : "secondary"
                            }
                          >
                            {e.health === "healthy" ? "健康" : e.health === "unhealthy" ? "异常" : "未知"}
                          </Badge>
                          {e.latency_ms ? <span className="tabular-nums">{e.latency_ms}ms</span> : null}
                          {e.egress_ip ? <span className="font-mono text-muted-foreground">{e.egress_ip}</span> : null}
                        </div>
                        {e.last_error && <p className="mt-0.5 text-destructive">{e.last_error}</p>}
                      </TableCell>
                      <TableCell>
                        <Switch checked={e.enabled} onCheckedChange={(v) => void toggleEntry(e, v)} />
                      </TableCell>
                      <TableCell className="text-right">
                        <div className="flex justify-end gap-1">
                          {!isActive && (
                            <Button variant="ghost" size="sm" onClick={() => void activateEntry(e.id)}>
                              启用
                            </Button>
                          )}
                          <Button
                            variant="ghost"
                            size="icon"
                            title="测活"
                            disabled={testingId === e.id}
                            onClick={() => void testOne(e.id)}
                          >
                            <FlaskConicalIcon className="size-4" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            title="删除"
                            onClick={() => void removeEntry(e.id)}
                          >
                            <Trash2Icon className="size-4 text-destructive" />
                          </Button>
                        </div>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* 订阅导入弹窗 */}
      <Dialog open={subOpen} onOpenChange={setSubOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>订阅导入</DialogTitle>
            <DialogDescription>支持标准代理 URI 列表或 Clash YAML 订阅链接（服务端已做 SSRF 防护）。</DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="flex gap-2">
              <Input
                value={subURL}
                onChange={(e) => setSubURL(e.target.value)}
                placeholder="https://example.com/api/v1/client/subscribe?token=..."
                className="font-mono text-base md:text-xs"
              />
              <Button onClick={() => void fetchSubscription()} disabled={subLoading}>
                {subLoading ? "拉取中…" : "拉取"}
              </Button>
            </div>
            {subResult?.format === "clash" && (
              <div className="space-y-3 rounded-md border bg-muted/30 p-3 text-xs">
                <p>
                  识别为 Clash YAML：{subResult.proxies ?? 0} 个节点、{subResult.group_names?.length ?? 0} 个策略组。
                </p>
                {subResult.group_names && subResult.group_names.length > 0 && (
                  <div className="space-y-1">
                    <Label className="text-xs">出口策略组</Label>
                    <Select value={outbound} onValueChange={setOutbound}>
                      <SelectTrigger>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {subResult.group_names.map((g) => (
                          <SelectItem key={g} value={g}>
                            {g}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                )}
                <div className="flex flex-wrap gap-2">
                  {!mihomo?.installed ? (
                    <Button size="sm" variant="outline" onClick={() => void installMihomo()} disabled={mihomoBusy}>
                      <DownloadIcon className="mr-1 size-4" />
                      一键安装 mihomo
                    </Button>
                  ) : (
                    <Button size="sm" onClick={() => void startMihomoFromSub()} disabled={mihomoBusy}>
                      <PlayIcon className="mr-1 size-4" />
                      启动 mihomo 并接入代理池
                    </Button>
                  )}
                  {(subResult.direct_nodes ?? 0) > 0 && (
                    <Button size="sm" variant="outline" onClick={() => void importDirectNodes()}>
                      仅导入 {subResult.direct_nodes} 个直连节点
                    </Button>
                  )}
                </div>
              </div>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setSubOpen(false)}>
              关闭
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 批量导入弹窗 */}
      <Dialog open={bulkOpen} onOpenChange={setBulkOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>批量导入代理</DialogTitle>
            <DialogDescription>每行一条：代理 URL，或 URL|名称|备注（支持 http/https/socks5）。</DialogDescription>
          </DialogHeader>
          <Textarea
            rows={7}
            className="font-mono text-base md:text-xs"
            value={bulkText}
            onChange={(e) => setBulkText(e.target.value)}
            placeholder={"http://user:pass@1.2.3.4:8080|节点A|机房出口\nsocks5://127.0.0.1:7897|本机代理"}
          />
          <DialogFooter>
            <Button variant="outline" onClick={() => setBulkOpen(false)}>
              取消
            </Button>
            <Button onClick={() => void runBulkImport()} disabled={bulkImporting}>
              {bulkImporting ? "导入中…" : "导入"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* 单条添加弹窗 */}
      <Dialog open={addOpen} onOpenChange={setAddOpen}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>添加上游代理</DialogTitle>
            <DialogDescription>支持 http / https / socks5，可带用户名密码认证。</DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="space-y-1">
              <Label>代理地址</Label>
              <Input
                value={addForm.url}
                onChange={(e) => setAddForm({ ...addForm, url: e.target.value })}
                placeholder="socks5://127.0.0.1:7897"
                className="font-mono text-base md:text-xs"
              />
            </div>
            <div className="space-y-1">
              <Label>名称（可选）</Label>
              <Input
                value={addForm.name}
                onChange={(e) => setAddForm({ ...addForm, name: e.target.value })}
                placeholder="香港节点"
              />
            </div>
            <div className="space-y-1">
              <Label>备注（可选）</Label>
              <Input
                value={addForm.remark}
                onChange={(e) => setAddForm({ ...addForm, remark: e.target.value })}
                placeholder="住宅出口"
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setAddOpen(false)}>
              取消
            </Button>
            <Button onClick={() => void addSingle()}>添加</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
