"use client";

import { useCallback, useEffect, useState } from "react";

import { CopyIcon, PlugZapIcon, PlusIcon, RefreshCwIcon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import {
  api,
  type McpServerAuditEntry,
  type McpServerScope,
  type McpServerSettings,
  type McpServerToken,
} from "@/lib/api";
import type { Company } from "@/lib/types";
import { copyText } from "@/lib/utils";

const SCOPES: { value: McpServerScope; label: string; help: string }[] = [
  {
    value: "read",
    label: "只读",
    help: "查看任务、进度、漏洞、企业、分类和模型配置",
  },
  {
    value: "task:create",
    label: "创建任务",
    help: "新建并启动任务",
  },
  {
    value: "task:control",
    label: "控制任务",
    help: "暂停、恢复任务，给任务补充提示",
  },
];

type TokenStatus = "active" | "revoked" | "expired";

const STATUS_LABELS: Record<TokenStatus, string> = {
  active: "有效",
  revoked: "已吊销",
  expired: "已过期",
};

function tokenStatus(token: McpServerToken): TokenStatus {
  if (token.revoked_at) return "revoked";
  if (token.expires_at && new Date(token.expires_at).getTime() <= Date.now()) return "expired";
  return "active";
}

function formatTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString("zh-CN", { hour12: false });
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

const emptyForm = {
  name: "",
  scopes: ["read"] as McpServerScope[],
  companyIds: [] as number[],
  days: "0",
  maxActive: "0",
  maxHourly: "0",
};

export function McpServerCard() {
  const [settings, setSettings] = useState<McpServerSettings | null>(null);
  const [tokens, setTokens] = useState<McpServerToken[]>([]);
  const [audit, setAudit] = useState<McpServerAuditEntry[]>([]);
  const [companies, setCompanies] = useState<Company[]>([]);
  const [allowedIps, setAllowedIps] = useState("");
  const [trustedProxies, setTrustedProxies] = useState("");
  const [savingAccess, setSavingAccess] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [saving, setSaving] = useState(false);
  const [createOpen, setCreateOpen] = useState(false);
  const [form, setForm] = useState(emptyForm);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<unknown>(null);
  const [createdToken, setCreatedToken] = useState<string | null>(null);
  const [confirm, setConfirm] = useState<{ action: "revoke" | "delete"; token: McpServerToken } | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const [nextSettings, nextTokens, nextAudit] = await Promise.all([
        api.mcpServerSettings(),
        api.mcpServerTokens(),
        api.mcpServerAudit(),
      ]);
      setSettings(nextSettings);
      setAllowedIps(nextSettings.allowed_ips.join("\n"));
      setTrustedProxies(nextSettings.trusted_proxies.join("\n"));
      setTokens(nextTokens);
      setAudit(nextAudit);
    } catch (e) {
      setError(e);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const endpoint = typeof window === "undefined" || !settings ? "" : `${window.location.origin}${settings.path}`;

  const copy = async (text: string) => {
    if (await copyText(text)) {
      toast.success("已复制");
    } else {
      toast.error("复制失败");
    }
  };

  const toggle = async (enabled: boolean) => {
    setSaving(true);
    try {
      setSettings(await api.setMcpServerEnabled(enabled));
      toast.success(enabled ? "MCP 服务端已开启" : "MCP 服务端已关闭");
    } catch (e) {
      toast.error(`保存失败：${errorMessage(e)}`);
    } finally {
      setSaving(false);
    }
  };

  const saveAccess = async (event: React.FormEvent) => {
    event.preventDefault();
    setSavingAccess(true);
    try {
      const next = await api.setMcpServerAccess({
        allowed_ips: allowedIps.split("\n"),
        trusted_proxies: trustedProxies.split("\n"),
      });
      setSettings(next);
      // Show the canonical form the server stored (trimmed, deduplicated, masked).
      setAllowedIps(next.allowed_ips.join("\n"));
      setTrustedProxies(next.trusted_proxies.join("\n"));
      toast.success("来源白名单已保存");
    } catch (e) {
      toast.error(`保存失败：${errorMessage(e)}`);
    } finally {
      setSavingAccess(false);
    }
  };

  const openCreate = () => {
    setForm(emptyForm);
    setCreateError(null);
    setCreateOpen(true);
    api
      .companies()
      .then(setCompanies)
      .catch(() => setCompanies([]));
  };

  const toggleIn = <T,>(list: T[], value: T, on: boolean) => (on ? [...list, value] : list.filter((v) => v !== value));

  const create = async (event: React.FormEvent) => {
    event.preventDefault();
    setCreating(true);
    setCreateError(null);
    try {
      const result = await api.createMcpServerToken({
        name: form.name.trim(),
        scopes: form.scopes,
        company_ids: form.companyIds,
        expires_in_days: Number.parseInt(form.days, 10) || 0,
        max_active_tasks: Number.parseInt(form.maxActive, 10) || 0,
        max_tasks_per_hour: Number.parseInt(form.maxHourly, 10) || 0,
      });
      setCreateOpen(false);
      setCreatedToken(result.token);
      void load();
    } catch (e) {
      setCreateError(e);
    } finally {
      setCreating(false);
    }
  };

  const runConfirmed = async () => {
    if (!confirm) return;
    const { action, token } = confirm;
    setConfirm(null);
    try {
      if (action === "revoke") {
        await api.revokeMcpServerToken(token.id);
        toast.success("令牌已吊销");
      } else {
        await api.deleteMcpServerToken(token.id);
        toast.success("令牌已删除");
      }
      void load();
    } catch (e) {
      toast.error(`保存失败：${errorMessage(e)}`);
    }
  };

  const limit = (n: number) => (n > 0 ? String(n) : "不限");

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <PlugZapIcon className="size-4" />
          MCP 服务端
        </CardTitle>
        <CardDescription>
          开启后，外部智能体可通过 MCP 连接 LANSU：查看任务与漏洞、创建任务、暂停或恢复任务。默认关闭。创建任务会对目标发起真实测试，请只把令牌交给可信的智能体。
        </CardDescription>
      </CardHeader>
      <CardContent>
        <FieldGroup>
          <Field orientation="horizontal">
            <FieldLabel htmlFor="mcp-server-enabled">启用 MCP 服务端</FieldLabel>
            <Switch
              id="mcp-server-enabled"
              checked={settings?.enabled ?? false}
              onCheckedChange={toggle}
              disabled={!settings || saving}
            />
          </Field>

          <Field>
            <FieldLabel htmlFor="mcp-server-endpoint">接入地址</FieldLabel>
            <div className="flex gap-2">
              <Input id="mcp-server-endpoint" readOnly value={endpoint} className="font-mono text-base md:text-xs" />
              <Button type="button" variant="outline" disabled={!endpoint} onClick={() => copy(endpoint)}>
                <CopyIcon />
                复制
              </Button>
            </div>
            <FieldDescription>
              传输方式为 Streamable HTTP。在智能体里填入此地址，并设置请求头 Authorization: Bearer &lt;访问令牌&gt;。
            </FieldDescription>
            <FieldDescription className="text-foreground">
              无法使用 HTTP Basic Auth：/mcp 不经过 Basic Auth 验证，也不接受 Basic 账号密码或 LANSU 登录密码，只能用访问令牌。
            </FieldDescription>
            {settings?.basic_auth_enabled ? (
              <FieldDescription>当前已启用 HTTP Basic Auth，/mcp 仍可直接凭访问令牌访问。</FieldDescription>
            ) : null}
          </Field>

          <form onSubmit={saveAccess} className="flex flex-col gap-4">
            <Field>
              <FieldLabel htmlFor="mcp-server-allowlist">来源白名单</FieldLabel>
              <Textarea
                id="mcp-server-allowlist"
                rows={3}
                className="font-mono text-base md:text-xs"
                value={allowedIps}
                disabled={!settings || savingAccess}
                placeholder="留空 = 不限制来源"
                onChange={(e) => setAllowedIps(e.target.value)}
              />
              <FieldDescription>
                只有这些来源地址能调用 /mcp，每行一个 IP 或 CIDR（如 203.0.113.7 或 10.0.0.0/8）。留空 = 不限制来源。白名单在令牌之前检查：不在名单内的来源即使持有有效令牌也会被拒绝（403）。
              </FieldDescription>
              {settings?.client_ip ? (
                <FieldDescription>服务器看到的你当前的来源地址：{settings.client_ip}</FieldDescription>
              ) : null}
            </Field>
            <Field>
              <FieldLabel htmlFor="mcp-server-proxies">可信代理</FieldLabel>
              <Textarea
                id="mcp-server-proxies"
                rows={2}
                className="font-mono text-base md:text-xs"
                value={trustedProxies}
                disabled={!settings || savingAccess}
                placeholder="没有反向代理则留空"
                onChange={(e) => setTrustedProxies(e.target.value)}
              />
              <FieldDescription>
                LANSU 部署在反向代理（nginx 等）之后时，填写代理的地址，每行一个 IP 或 CIDR；来自这些地址的请求改用 X-Forwarded-For 里的地址作为来源。不填则一律以直连地址为准——此时经代理进来的请求来源都是代理本身。不要填不受你控制的地址，否则对方可以伪造来源。
              </FieldDescription>
            </Field>
            <div>
              <Button type="submit" variant="outline" disabled={!settings || savingAccess}>
                {savingAccess ? "保存中…" : "保存来源白名单"}
              </Button>
            </div>
          </form>

          {error ? (
            <div className="flex items-center gap-2">
              <p role="alert" className="text-destructive text-sm">
                读取失败：{errorMessage(error)}
              </p>
              <Button type="button" variant="outline" size="sm" onClick={load}>
                重新加载
              </Button>
            </div>
          ) : null}

          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-sm">访问令牌</span>
              <Button type="button" size="sm" disabled={!settings} onClick={openCreate}>
                <PlusIcon />
                新建令牌
              </Button>
            </div>
            {tokens.length === 0 ? (
              <p className="text-muted-foreground text-sm">还没有访问令牌</p>
            ) : (
              <ul className="flex flex-col divide-y rounded-lg border">
                {tokens.map((token) => {
                  const status = tokenStatus(token);
                  return (
                    <li key={token.id} className="flex flex-wrap items-start justify-between gap-3 p-3">
                      <div className="flex min-w-0 flex-col gap-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate font-medium text-sm">{token.name}</span>
                          <Badge variant={status === "active" ? "secondary" : "destructive"}>
                            {STATUS_LABELS[status]}
                          </Badge>
                          <code className="text-muted-foreground text-xs">{token.token_prefix}…</code>
                        </div>
                        <div className="flex flex-wrap gap-1">
                          {SCOPES.filter((scope) => token.scopes.includes(scope.value)).map((scope) => (
                            <Badge key={scope.value} variant="outline">
                              {scope.label}
                            </Badge>
                          ))}
                          <Badge variant="outline">
                            {token.company_ids.length === 0 ? "不限企业" : `限定 ${token.company_ids.length} 个企业`}
                          </Badge>
                        </div>
                        <p className="text-muted-foreground text-xs">
                          {token.last_used_at ? `最近使用：${formatTime(token.last_used_at)}` : "从未使用"}
                          {" · "}
                          {token.expires_at ? `过期：${formatTime(token.expires_at)}` : "永不过期"}
                        </p>
                        {token.scopes.includes("task:create") ? (
                          <p className="text-muted-foreground text-xs">
                            未结束任务上限 {limit(token.max_active_tasks)} · 每小时建任务上限{" "}
                            {limit(token.max_tasks_per_hour)}
                          </p>
                        ) : null}
                      </div>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => setConfirm({ action: status === "active" ? "revoke" : "delete", token })}
                      >
                        {status === "active" ? "吊销" : "删除"}
                      </Button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>

          <div className="flex flex-col gap-2">
            <div className="flex items-center justify-between gap-2">
              <div>
                <span className="font-medium text-sm">调用审计</span>
                <p className="text-muted-foreground text-xs">最近 50 次工具调用</p>
              </div>
              <Button type="button" variant="outline" size="sm" onClick={load}>
                <RefreshCwIcon />
                刷新
              </Button>
            </div>
            {audit.length === 0 ? (
              <p className="text-muted-foreground text-sm">还没有调用记录</p>
            ) : (
              <ul className="flex max-h-80 flex-col divide-y overflow-y-auto rounded-lg border">
                {audit.map((entry) => (
                  <li key={entry.id} className="flex flex-col gap-1 p-3 text-xs">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant={entry.ok ? "secondary" : "destructive"}>{entry.ok ? "成功" : "失败"}</Badge>
                      <code className="font-medium">{entry.tool}</code>
                      <span className="text-muted-foreground">{entry.token_name}</span>
                      <span className="text-muted-foreground">{formatTime(entry.created_at)}</span>
                      <span className="text-muted-foreground">{entry.remote_addr}</span>
                    </div>
                    <code className="break-all text-muted-foreground">{entry.args}</code>
                    {entry.ok ? null : <span className="break-all text-destructive">{entry.result}</span>}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </FieldGroup>
      </CardContent>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="max-h-[90dvh] overflow-y-auto">
          <form onSubmit={create} className="flex flex-col gap-4">
            <DialogHeader>
              <DialogTitle>新建访问令牌</DialogTitle>
              <DialogDescription>令牌只在创建后显示一次，请立即保存。</DialogDescription>
            </DialogHeader>
            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="mcp-token-name">名称</FieldLabel>
                <Input
                  id="mcp-token-name"
                  required
                  maxLength={80}
                  value={form.name}
                  placeholder="例如：我的个人助手"
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                />
              </Field>
              <Field>
                <FieldLabel>权限范围</FieldLabel>
                {SCOPES.map((scope) => (
                  <label
                    key={scope.value}
                    htmlFor={`mcp-scope-${scope.value}`}
                    className="flex items-start gap-2 text-sm"
                  >
                    <Checkbox
                      id={`mcp-scope-${scope.value}`}
                      className="mt-0.5"
                      checked={form.scopes.includes(scope.value)}
                      onCheckedChange={(on) =>
                        setForm({ ...form, scopes: toggleIn(form.scopes, scope.value, on === true) })
                      }
                    />
                    <span>
                      {scope.label}
                      <span className="block text-muted-foreground text-xs">{scope.help}</span>
                    </span>
                  </label>
                ))}
              </Field>
              <Field>
                <FieldLabel>限定企业</FieldLabel>
                {companies.length === 0 ? (
                  <p className="text-muted-foreground text-sm">还没有企业</p>
                ) : (
                  <div className="flex max-h-40 flex-col gap-2 overflow-y-auto rounded-lg border p-2">
                    {companies.map((company) => (
                      <label
                        key={company.id}
                        htmlFor={`mcp-company-${company.id}`}
                        className="flex items-center gap-2 text-sm"
                      >
                        <Checkbox
                          id={`mcp-company-${company.id}`}
                          checked={form.companyIds.includes(company.id)}
                          onCheckedChange={(on) =>
                            setForm({ ...form, companyIds: toggleIn(form.companyIds, company.id, on === true) })
                          }
                        />
                        <span className="truncate">{company.name}</span>
                      </label>
                    ))}
                  </div>
                )}
                <FieldDescription>
                  不勾选 = 不限。勾选后，令牌只能在这些企业下创建任务（且目标须属于这些企业的范围），也只能看到和控制这些企业下的任务。
                </FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor="mcp-token-days">有效期（天）</FieldLabel>
                <Input
                  id="mcp-token-days"
                  type="number"
                  min={0}
                  max={3650}
                  value={form.days}
                  onChange={(e) => setForm({ ...form, days: e.target.value })}
                />
                <FieldDescription>0 = 永不过期</FieldDescription>
              </Field>
              {form.scopes.includes("task:create") ? (
                <>
                  <Field>
                    <FieldLabel htmlFor="mcp-token-active">未结束任务上限</FieldLabel>
                    <Input
                      id="mcp-token-active"
                      type="number"
                      min={0}
                      max={10000}
                      value={form.maxActive}
                      onChange={(e) => setForm({ ...form, maxActive: e.target.value })}
                    />
                    <FieldDescription>此令牌创建的、尚未结束的任务数上限（含暂停和排队）。0 = 不限</FieldDescription>
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="mcp-token-hourly">每小时建任务上限</FieldLabel>
                    <Input
                      id="mcp-token-hourly"
                      type="number"
                      min={0}
                      max={10000}
                      value={form.maxHourly}
                      onChange={(e) => setForm({ ...form, maxHourly: e.target.value })}
                    />
                    <FieldDescription>0 = 不限</FieldDescription>
                  </Field>
                </>
              ) : null}
              {createError ? (
                <p role="alert" className="text-destructive text-sm">
                  保存失败：{errorMessage(createError)}
                </p>
              ) : null}
            </FieldGroup>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>
                取消
              </Button>
              <Button type="submit" disabled={creating || form.scopes.length === 0}>
                {creating ? "创建中…" : "创建"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <Dialog open={createdToken !== null} onOpenChange={(open) => (open ? null : setCreatedToken(null))}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>令牌已创建</DialogTitle>
            <DialogDescription>
              这是唯一一次显示完整令牌。关闭后无法再查看，丢失只能吊销后重建。
            </DialogDescription>
          </DialogHeader>
          <div className="flex gap-2">
            <Input readOnly value={createdToken ?? ""} className="font-mono text-base md:text-xs" />
            <Button type="button" variant="outline" onClick={() => copy(createdToken ?? "")}>
              <CopyIcon />
              复制
            </Button>
          </div>
          <DialogFooter>
            <Button type="button" onClick={() => setCreatedToken(null)}>
              我已保存
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog open={confirm !== null} onOpenChange={(open) => (open ? null : setConfirm(null))}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{confirm?.action === "delete" ? "删除" : "吊销"}</AlertDialogTitle>
            <AlertDialogDescription>
              {confirm
                ? confirm.action === "delete"
                  ? `删除令牌「${confirm.token.name}」？它的调用审计会保留。`
                  : `吊销令牌「${confirm.token.name}」？使用它的智能体会立即失去访问权限，且无法恢复。`
                : null}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={runConfirmed}>
              {confirm?.action === "delete" ? "删除" : "吊销"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
