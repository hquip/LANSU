"use client";

import * as React from "react";

import { CableIcon, PlayIcon, PlusIcon, RefreshCwIcon, SquareIcon, Trash2Icon, UploadCloudIcon } from "lucide-react";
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
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { SSHJumpProvider } from "@/lib/types";

export default function EgressPage() {
  const [rows, setRows] = React.useState<SSHJumpProvider[]>([]);
  const [vaultReady, setVaultReady] = React.useState(true);
  const [loading, setLoading] = React.useState(true);
  const [addOpen, setAddOpen] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [busyId, setBusyId] = React.useState<number | null>(null);
  const [pendingDelete, setPendingDelete] = React.useState<SSHJumpProvider | null>(null);
  const [form, setForm] = React.useState({
    name: "",
    host: "",
    port: "22",
    user: "root",
    auth_kind: "key",
    secret: "",
  });

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const r = await api.sshProviders();
      setRows(r.providers ?? []);
      setVaultReady(r.vault_ready);
    } catch (e) {
      toast.error(`加载失败：${String(e)}`);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const add = async () => {
    if (!form.host.trim() || !form.user.trim() || !form.secret.trim()) {
      toast.error("host / user / 私钥或密码必填");
      return;
    }
    setSaving(true);
    try {
      await api.createSSHProvider({
        name: form.name.trim() || undefined,
        host: form.host.trim(),
        port: Number(form.port) || 22,
        user: form.user.trim(),
        auth_kind: form.auth_kind as "key" | "password",
        secret: form.secret,
      });
      toast.success("跳板已登记（密钥已加密入库）");
      setAddOpen(false);
      setForm({ name: "", host: "", port: "22", user: "root", auth_kind: "key", secret: "" });
      void load();
    } catch (e) {
      toast.error(`登记失败：${String(e)}`);
    } finally {
      setSaving(false);
    }
  };

  const start = async (row: SSHJumpProvider) => {
    if (busyId !== null) return;
    setBusyId(row.id);
    try {
      const r = await api.startSSHProvider(row.id);
      toast.success(`已启动：${r.socks_addr}`);
      void load();
    } catch (e) {
      toast.error(`启动失败：${String(e)}`);
    } finally {
      setBusyId(null);
    }
  };

  const stop = async (row: SSHJumpProvider) => {
    if (busyId !== null) return;
    setBusyId(row.id);
    try {
      await api.stopSSHProvider(row.id);
      toast.success("已停止");
      void load();
    } catch (e) {
      toast.error(`停止失败：${String(e)}`);
    } finally {
      setBusyId(null);
    }
  };

  const use = async (row: SSHJumpProvider) => {
    if (busyId !== null) return;
    setBusyId(row.id);
    try {
      const r = await api.useSSHProvider(row.id);
      toast.success(`已加入代理池：${r.socks_addr}`);
    } catch (e) {
      toast.error(`加入代理池失败：${String(e)}`);
    } finally {
      setBusyId(null);
    }
  };

  const confirmDelete = async () => {
    if (!pendingDelete) return;
    const row = pendingDelete;
    setPendingDelete(null);
    try {
      await api.deleteSSHProvider(row.id);
      toast.success("已删除");
      void load();
    } catch (e) {
      toast.error(`删除失败：${String(e)}`);
    }
  };

  return (
    <div className="flex h-full min-w-0 flex-col gap-4 overflow-y-auto">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="flex items-center gap-2 text-lg font-semibold">
            <CableIcon className="size-5" /> SSH 跳板
            {!vaultReady && <Badge variant="destructive">凭据保险库未就绪</Badge>}
          </h1>
          <p className="mt-1 text-xs text-muted-foreground">
            用已授权主机做 SOCKS5 出口：启动后把 <code>socks5://127.0.0.1:port</code> 加进代理池即可。
            私钥/密码加密存保险库，接口只返回 credential_id。
          </p>
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={() => void load()} disabled={loading}>
            <RefreshCwIcon className={loading ? "mr-1 size-4 animate-spin" : "mr-1 size-4"} />
            刷新
          </Button>
          <Button size="sm" onClick={() => setAddOpen(true)} disabled={!vaultReady}>
            <PlusIcon className="mr-1 size-4" /> 登记跳板
          </Button>
        </div>
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-sm font-medium">已登记跳板（{rows.length}）</CardTitle>
        </CardHeader>
        <CardContent>
          <Table className="w-full">
            <TableHeader>
              <TableRow>
                <TableHead className="hidden w-12 sm:table-cell">ID</TableHead>
                <TableHead>名称</TableHead>
                <TableHead>地址</TableHead>
                <TableHead className="hidden w-24 lg:table-cell">用户</TableHead>
                <TableHead className="hidden w-20 lg:table-cell">状态</TableHead>
                <TableHead className="hidden w-28 xl:table-cell">本地出口</TableHead>
                <TableHead className="w-32 text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.length === 0 && (
                <TableRow>
                  <TableCell colSpan={7} className="whitespace-normal py-10 text-center text-sm text-muted-foreground">
                    {loading ? "加载中…" : "还没有跳板。点右上角「登记跳板」，填 host/port/user 和私钥或密码。"}
                  </TableCell>
                </TableRow>
              )}
              {rows.map((r) => (
                <TableRow key={r.id}>
                  <TableCell className="hidden font-mono text-xs sm:table-cell">#{r.id}</TableCell>
                  <TableCell className="max-w-[10rem] truncate" title={r.name}>
                    <div className="truncate font-medium">{r.name}</div>
                    <div className="mt-1 flex flex-wrap items-center gap-1 lg:hidden">
                      {r.status === "running" ? <Badge className="h-4 px-1 text-[10px]">运行中</Badge> : <Badge variant="secondary" className="h-4 px-1 text-[10px]">已停止</Badge>}
                      {r.socks_addr ? <span className="font-mono text-[10px] text-muted-foreground">{r.socks_addr}</span> : null}
                    </div>
                  </TableCell>
                  <TableCell className="max-w-[11rem] truncate font-mono text-xs" title={`${r.host}:${r.port}`}>
                    {r.host}:{r.port}
                  </TableCell>
                  <TableCell className="hidden font-mono text-xs lg:table-cell">{r.user}</TableCell>
                  <TableCell className="hidden lg:table-cell">
                    {r.status === "running" ? <Badge>运行中</Badge> : <Badge variant="secondary">已停止</Badge>}
                  </TableCell>
                  <TableCell className="hidden font-mono text-xs xl:table-cell">{r.socks_addr || "—"}</TableCell>
                  <TableCell className="text-right">
                    <div className="flex justify-end gap-1">
                      {r.status === "running" ? (
                        <>
                          <Button
                            variant="ghost"
                            size="icon"
                            title="停止"
                            disabled={busyId === r.id}
                            onClick={() => void stop(r)}
                          >
                            <SquareIcon className="size-4" />
                          </Button>
                          <Button
                            variant="ghost"
                            size="icon"
                            title="加入代理池"
                            disabled={busyId === r.id}
                            onClick={() => void use(r)}
                          >
                            <UploadCloudIcon className="size-4" />
                          </Button>
                        </>
                      ) : (
                        <Button
                          variant="ghost"
                          size="icon"
                          title="启动"
                          disabled={busyId === r.id}
                          onClick={() => void start(r)}
                        >
                          <PlayIcon className="size-4" />
                        </Button>
                      )}
                      <Button
                        variant="ghost"
                        size="icon"
                        title="删除"
                        disabled={busyId === r.id}
                        onClick={() => setPendingDelete(r)}
                      >
                        <Trash2Icon className="size-4 text-destructive" />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Dialog open={addOpen} onOpenChange={setAddOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>登记 SSH 跳板</DialogTitle>
            <DialogDescription>仅登记你已获得授权的主机。私钥/密码会加密存进凭据保险库。</DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label>名称（可选）</Label>
                <Input
                  value={form.name}
                  onChange={(e) => setForm({ ...form, name: e.target.value })}
                  placeholder="香港跳板"
                />
              </div>
              <div className="space-y-1.5">
                <Label>认证方式</Label>
                <Select value={form.auth_kind} onValueChange={(v) => setForm({ ...form, auth_kind: v })}>
                  <SelectTrigger>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="key">私钥</SelectItem>
                    <SelectItem value="password">密码</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="space-y-1.5 sm:col-span-2">
                <Label>Host</Label>
                <Input
                  value={form.host}
                  onChange={(e) => setForm({ ...form, host: e.target.value })}
                  placeholder="1.2.3.4"
                />
              </div>
              <div className="space-y-1.5">
                <Label>端口</Label>
                <Input value={form.port} onChange={(e) => setForm({ ...form, port: e.target.value })} />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>用户</Label>
              <Input value={form.user} onChange={(e) => setForm({ ...form, user: e.target.value })} />
            </div>
            <div className="space-y-1.5">
              <Label>{form.auth_kind === "key" ? "私钥（PEM）" : "密码"}</Label>
              <Textarea
                rows={form.auth_kind === "key" ? 6 : 2}
                className="font-mono text-base md:text-xs"
                value={form.secret}
                onChange={(e) => setForm({ ...form, secret: e.target.value })}
                placeholder={form.auth_kind === "key" ? "-----BEGIN OPENSSH PRIVATE KEY-----" : ""}
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setAddOpen(false)}>
              取消
            </Button>
            <Button onClick={() => void add()} disabled={saving}>
              {saving ? "保存中…" : "保存"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog open={!!pendingDelete} onOpenChange={(o) => !o && setPendingDelete(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除跳板？</AlertDialogTitle>
            <AlertDialogDescription>
              删除跳板「{pendingDelete?.name}」后，依赖它的隧道会被停止、保险库凭据与代理池中对应的条目也会一并移除。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={() => void confirmDelete()}>删除</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
