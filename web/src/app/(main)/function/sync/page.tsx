"use client";

import * as React from "react";

import { AlertCircleIcon, CheckCircle2Icon, DownloadIcon, PlugZapIcon, RefreshCwIcon, SearchIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import type { AssetXScope, AssetXStatus, AssetXSyncResult, AssetXTask, AssetXVendor } from "@/lib/types";

type AXDimension = "vendor" | "scope" | "task";

const AX_ASSET_TYPES: { key: string; label: string }[] = [
  { key: "web", label: "Web 服务" },
  { key: "subdomain", label: "域名 / 子域名" },
  { key: "service", label: "端口服务" },
  { key: "ip", label: "IP" },
  { key: "app", label: "App / 小程序" },
];

export default function AssetSyncPage() {
  return (
    <div className="min-w-0">
      <div className="mb-4">
        <h1 className="font-semibold text-xl">资产同步</h1>
        <p className="text-muted-foreground text-sm">从 X 资产测绘平台（https://x.bai.edu.kg）同步资产入库</p>
      </div>
      <AssetXPanel />
    </div>
  );
}

// ── X 资产测绘（https://x.bai.edu.kg）───────────────────────────────────────────

function AssetXPanel() {
  const [status, setStatus] = React.useState<AssetXStatus | null>(null);
  const [loadingStatus, setLoadingStatus] = React.useState(true);

  const loadStatus = React.useCallback(() => {
    setLoadingStatus(true);
    api
      .axStatus()
      .then(setStatus)
      .catch((e) => toast.error(`读取 X 平台状态失败：${e.message}`))
      .finally(() => setLoadingStatus(false));
  }, []);

  React.useEffect(() => {
    loadStatus();
  }, [loadStatus]);

  const ready = !!status && status.configured && status.reachable;

  return (
    <div className="space-y-4">
      <AssetXSourceCard status={status} loading={loadingStatus} onChanged={loadStatus} />
      {ready ? (
        <AssetXSyncWorkbench />
      ) : (
        <Card>
          <CardContent className="py-8 text-center text-muted-foreground text-sm">
            数据源就绪后即可按厂商 / 根域 / 任务同步资产入库。
          </CardContent>
        </Card>
      )}
    </div>
  );
}

function AssetXSourceCard({
  status,
  loading,
  onChanged,
}: {
  status: AssetXStatus | null;
  loading: boolean;
  onChanged: () => void;
}) {
  const [url, setUrl] = React.useState("https://x.bai.edu.kg");
  const [token, setToken] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    if (status?.url) setUrl(status.url);
  }, [status?.url]);

  const save = async () => {
    if (!url.trim()) return toast.error("请填写 X 平台地址");
    setBusy(true);
    try {
      const r = await api.axDatasource({ url: url.trim(), token: token.trim() });
      toast.success(r.configured ? "已保存配置并检测连接" : "已保存地址，请填写只读 Token (xai_...)");
      setToken("");
      onChanged();
    } catch (e) {
      toast.error(`保存失败：${(e as Error).message}`);
    } finally {
      setBusy(false);
    }
  };

  const sourceLabel =
    status?.source === "recon_env"
      ? "自动复用已配置 recon/assetx"
      : status?.source === "settings"
        ? "已保存于工作台设置"
        : status?.source === "env"
          ? "来自环境变量"
          : "默认配置";

  return (
    <Card>
      <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          <PlugZapIcon className="size-4" /> X · 通用资产测绘平台
          {loading || !status ? (
            <Badge variant="secondary">检测中…</Badge>
          ) : !status.configured ? (
            <Badge variant="outline">未配置 Token</Badge>
          ) : status.reachable ? (
            <Badge className="bg-emerald-600 hover:bg-emerald-600">
              <CheckCircle2Icon className="mr-1 size-3" /> 已连接
            </Badge>
          ) : (
            <Badge variant="destructive">
              <AlertCircleIcon className="mr-1 size-3" /> 不可达
            </Badge>
          )}
          {status && <Badge variant="secondary">{sourceLabel}</Badge>}
        </CardTitle>
        <Button variant="ghost" size="sm" onClick={onChanged} disabled={loading}>
          <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} /> 刷新
        </Button>
      </CardHeader>
      <CardContent className="space-y-3">
        {status && !status.configured && (
          <p className="text-amber-600 text-sm dark:text-amber-500">
            请前往 {status.url || "https://x.bai.edu.kg"}「系统设置 → AI API」生成 xai_ 开头的只读 Token 并填入下方。
          </p>
        )}
        {status?.error && <p className="text-destructive text-sm">连接报错：{status.error}</p>}
        <div className="grid gap-3 md:grid-cols-2">
          <div className="space-y-1.5">
            <Label>平台地址（AssetX Base URL）</Label>
            <Input placeholder="https://x.bai.edu.kg" value={url} onChange={(e) => setUrl(e.target.value)} />
          </div>
          <div className="space-y-1.5">
            <Label>AI API Token（Bearer xai_...，留空保留当前值）</Label>
            <Input
              type="password"
              placeholder={status?.configured ? "已配置（留空不修改）" : "xai_..."}
              value={token}
              onChange={(e) => setToken(e.target.value)}
            />
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <Button onClick={save} disabled={busy}>
            保存并测试连接
          </Button>
          {status?.reachable && (
            <span className="text-muted-foreground text-xs">
              账户：{status.username || "—"}（{status.role || "user"}） · 权限：
              {status.scopes?.length ? status.scopes.join(", ") : "—"}
            </span>
          )}
        </div>
      </CardContent>
    </Card>
  );
}

function AssetXSyncWorkbench() {
  const [dimension, setDimension] = React.useState<AXDimension>("vendor");
  const [assetTypes, setAssetTypes] = React.useState<Record<string, boolean>>({
    web: true,
    subdomain: true,
    service: true,
    ip: true,
    app: true,
  });
  const [createCompany, setCreateCompany] = React.useState(true);
  const [extraQuery, setExtraQuery] = React.useState("");

  const [vendors, setVendors] = React.useState<AssetXVendor[]>([]);
  const [scopes, setScopes] = React.useState<AssetXScope[]>([]);
  const [tasks, setTasks] = React.useState<AssetXTask[]>([]);
  const [hasMore, setHasMore] = React.useState(false);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(false);
  const [search, setSearch] = React.useState("");
  const [page, setPage] = React.useState(1);
  const [selected, setSelected] = React.useState<Set<string>>(new Set());

  const [syncing, setSyncing] = React.useState(false);
  const [result, setResult] = React.useState<AssetXSyncResult | null>(null);

  const load = React.useCallback(() => {
    setLoading(true);
    setSelected(new Set());
    const promise =
      dimension === "vendor"
        ? api.axVendors(page, 50, search).then((r) => {
            setVendors(r.items);
            setTotal(r.total);
            setHasMore(r.has_more);
          })
        : dimension === "scope"
          ? api.axScopes(page, 50, search).then((r) => {
              setScopes(r.items);
              setTotal(r.total);
              setHasMore(r.has_more);
            })
          : api.axTasks(page, 50, search).then((r) => {
              setTasks(r.items);
              setTotal(r.total);
              setHasMore(r.has_more);
            });
    promise.catch((e) => toast.error(`加载列表失败：${e.message}`)).finally(() => setLoading(false));
  }, [dimension, page, search]);

  React.useEffect(() => {
    load();
  }, [load]);

  const rows = dimension === "vendor" ? vendors : dimension === "scope" ? scopes : tasks;
  const idOf = (row: AssetXVendor | AssetXScope | AssetXTask) => String(row.id);

  const toggle = (id: string) => {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleAll = () => {
    setSelected((prev) => (prev.size === rows.length ? new Set() : new Set(rows.map(idOf))));
  };

  const chosenTypes = AX_ASSET_TYPES.filter((t) => assetTypes[t.key]).map((t) => t.key);

  const runSync = async () => {
    if (selected.size === 0 && !extraQuery.trim()) {
      return toast.error("请至少勾选一个目标，或填写检索过滤语句");
    }
    if (chosenTypes.length === 0) return toast.error("请至少选择一种资产类型");
    setSyncing(true);
    setResult(null);
    try {
      const targetNames: Record<string, string> = {};
      if (dimension === "vendor") {
        for (const v of vendors) {
          if (selected.has(String(v.id))) targetNames[String(v.id)] = v.name;
        }
      } else if (dimension === "scope") {
        for (const sc of scopes) {
          if (selected.has(String(sc.id)) && sc.vendor_name) targetNames[String(sc.id)] = sc.vendor_name;
        }
      }
      const r = await api.axSync({
        dimension: selected.size === 0 ? "query" : dimension,
        targets: [...selected],
        target_names: targetNames,
        query: extraQuery.trim() || undefined,
        asset_types: chosenTypes,
        create_company: dimension !== "task" ? createCompany : false,
      });
      setResult(r);
      const sum = Object.values(r.synced ?? {}).reduce((a, b) => a + b, 0);
      toast.success(`同步完成，共入库 ${sum} 条资产`);
    } catch (e) {
      toast.error(`同步失败：${(e as Error).message}`);
    } finally {
      setSyncing(false);
    }
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-base">从 X 平台选择同步范围</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <Tabs
          value={dimension}
          onValueChange={(v) => {
            setDimension(v as AXDimension);
            setPage(1);
          }}
        >
          <TabsList>
            <TabsTrigger value="vendor">按厂商</TabsTrigger>
            <TabsTrigger value="scope">按根域</TabsTrigger>
            <TabsTrigger value="task">按采集任务</TabsTrigger>
          </TabsList>
        </Tabs>

        <div className="flex flex-wrap items-center gap-4">
          <span className="font-medium text-sm">同步类型：</span>
          {AX_ASSET_TYPES.map((t) => (
            <label key={t.key} htmlFor={`ax-at-${t.key}`} className="flex items-center gap-1.5 text-sm">
              <Checkbox
                id={`ax-at-${t.key}`}
                checked={!!assetTypes[t.key]}
                onCheckedChange={(c) => setAssetTypes((prev) => ({ ...prev, [t.key]: !!c }))}
              />
              {t.label}
            </label>
          ))}
          {dimension !== "task" && (
            <label htmlFor="ax-create-company" className="flex items-center gap-1.5 text-sm">
              <Checkbox
                id="ax-create-company"
                checked={createCompany}
                onCheckedChange={(c) => setCreateCompany(!!c)}
              />
              自动建立企业并同步根域范围
            </label>
          )}
        </div>

        <div className="grid gap-2 md:grid-cols-2">
          <div className="relative">
            <SearchIcon className="absolute top-1/2 left-2 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              className="pl-8"
              placeholder={
                dimension === "vendor" ? "搜索厂商名…" : dimension === "scope" ? "搜索根域名…" : "搜索任务名 / 目标…"
              }
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  setPage(1);
                  load();
                }
              }}
            />
          </div>
          <Input
            placeholder='可选资产附加筛选语法（如 status:200 type:web 或 title:"管理后台"）'
            value={extraQuery}
            onChange={(e) => setExtraQuery(e.target.value)}
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={load} disabled={loading}>
            <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} /> 刷新列表
          </Button>
          <span className="text-muted-foreground text-xs">共 {total} 条</span>
          <div className="flex-1" />
          <span className="text-muted-foreground text-xs">已选 {selected.size}</span>
          <Button onClick={runSync} disabled={syncing || (selected.size === 0 && !extraQuery.trim())}>
            <DownloadIcon className={syncing ? "size-4 animate-pulse" : "size-4"} />
            {selected.size === 0 && extraQuery.trim() ? "按筛选语句同步" : "同步选中"}
          </Button>
        </div>

        <div className="rounded-md border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-10">
                  <Checkbox checked={rows.length > 0 && selected.size === rows.length} onCheckedChange={toggleAll} />
                </TableHead>
                {dimension === "vendor" ? (
                  <>
                    <TableHead>厂商名称</TableHead>
                    <TableHead>备注</TableHead>
                    <TableHead className="text-right">根域 / 资产</TableHead>
                  </>
                ) : dimension === "scope" ? (
                  <>
                    <TableHead>根域</TableHead>
                    <TableHead>所属厂商</TableHead>
                    <TableHead className="text-right">资产数</TableHead>
                  </>
                ) : (
                  <>
                    <TableHead>任务名称</TableHead>
                    <TableHead>来源 / 状态</TableHead>
                    <TableHead className="text-right">发现数</TableHead>
                  </>
                )}
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading ? (
                <TableRow>
                  <TableCell colSpan={4} className="py-8 text-center text-muted-foreground text-sm">
                    加载中…
                  </TableCell>
                </TableRow>
              ) : rows.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={4} className="py-8 text-center text-muted-foreground text-sm">
                    无数据
                  </TableCell>
                </TableRow>
              ) : dimension === "vendor" ? (
                vendors.map((v) => {
                  const id = String(v.id);
                  return (
                    <TableRow key={v.id} className="cursor-pointer" onClick={() => toggle(id)}>
                      <TableCell onClick={(e) => e.stopPropagation()}>
                        <Checkbox checked={selected.has(id)} onCheckedChange={() => toggle(id)} />
                      </TableCell>
                      <TableCell className="font-medium">{v.name}</TableCell>
                      <TableCell className="text-muted-foreground text-xs">{v.note || "—"}</TableCell>
                      <TableCell className="text-right text-xs">
                        {v.scopes} 域 / {v.assets} 资产
                      </TableCell>
                    </TableRow>
                  );
                })
              ) : dimension === "scope" ? (
                scopes.map((sc) => {
                  const id = String(sc.id);
                  return (
                    <TableRow key={sc.id} className="cursor-pointer" onClick={() => toggle(id)}>
                      <TableCell onClick={(e) => e.stopPropagation()}>
                        <Checkbox checked={selected.has(id)} onCheckedChange={() => toggle(id)} />
                      </TableCell>
                      <TableCell className="font-mono text-sm font-medium">{sc.domain}</TableCell>
                      <TableCell>
                        {sc.vendor_name ? <Badge variant="secondary">{sc.vendor_name}</Badge> : "—"}
                      </TableCell>
                      <TableCell className="text-right">{sc.assets ?? 0}</TableCell>
                    </TableRow>
                  );
                })
              ) : (
                tasks.map((t) => {
                  const id = String(t.id);
                  return (
                    <TableRow key={t.id} className="cursor-pointer" onClick={() => toggle(id)}>
                      <TableCell onClick={(e) => e.stopPropagation()}>
                        <Checkbox checked={selected.has(id)} onCheckedChange={() => toggle(id)} />
                      </TableCell>
                      <TableCell className="font-medium">{t.name}</TableCell>
                      <TableCell className="space-x-1.5">
                        {t.source && <Badge variant="secondary">{t.source}</Badge>}
                        <Badge variant="outline">{t.status || "—"}</Badge>
                      </TableCell>
                      <TableCell className="text-right">{t.found ?? 0}</TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
        </div>

        <div className="flex items-center justify-end gap-2">
          <Button variant="outline" size="sm" disabled={page <= 1 || loading} onClick={() => setPage((p) => p - 1)}>
            上一页
          </Button>
          <span className="text-muted-foreground text-xs">第 {page} 页</span>
          <Button variant="outline" size="sm" disabled={!hasMore || loading} onClick={() => setPage((p) => p + 1)}>
            下一页
          </Button>
        </div>

        {result && <SyncResult result={result} />}
      </CardContent>
    </Card>
  );
}

function SyncResult({ result }: { result: AssetXSyncResult }) {
  const synced = result.synced ?? {};
  const labels: Record<string, string> = { subdomain: "子域名", service: "服务", app: "App", ip: "IP" };
  return (
    <div className="space-y-2 rounded-md border bg-muted/40 p-3 text-sm">
      <div className="flex flex-wrap gap-3">
        {Object.entries(synced).map(([k, v]) => (
          <Badge key={k} variant="secondary">
            {labels[k] ?? k}: {v}
          </Badge>
        ))}
      </div>
      {result.companies && result.companies.length > 0 && (
        <p className="text-muted-foreground">新建/更新企业：{result.companies.join("、")}</p>
      )}
      {result.warnings && result.warnings.length > 0 && (
        <ul className="list-inside list-disc text-amber-600 dark:text-amber-500">
          {result.warnings.map((wm) => (
            <li key={wm}>{wm}</li>
          ))}
        </ul>
      )}
      {result.errors && result.errors.length > 0 && (
        <ul className="list-inside list-disc text-destructive">
          {result.errors.slice(0, 20).map((em) => (
            <li key={em}>{em}</li>
          ))}
          {result.errors.length > 20 && <li>…共 {result.errors.length} 条错误</li>}
        </ul>
      )}
    </div>
  );
}
