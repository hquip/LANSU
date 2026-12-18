"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import {
  BellIcon,
  CheckCircle2Icon,
  CloudIcon,
  CookieIcon,
  ExternalLinkIcon,
  LaptopIcon,
  Loader2Icon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  ServerIcon,
  SquareIcon,
  Trash2Icon,
  XCircleIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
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
import { api, http } from "@/lib/api";
import { auth } from "@/lib/auth";
import {
  desktopBridge,
  desktopListen,
  type CookieVerifyReport,
  type DesktopHealthResult,
  type ExtractedCookiesReport,
  type LocalEngineStatus,
} from "@/lib/desktop-bridge";
import {
  type DesktopServerProfile,
  getActiveDesktopServer,
  getApiOrigin,
  isTauriDesktop,
  loadDesktopServers,
  normalizeServerOrigin,
  setActiveDesktopServerId,
} from "@/lib/server-endpoint";
import { cn } from "@/lib/utils";

type IdentityProfileLite = {
  id: string;
  task_id: number;
  label: string;
  origin: string;
  state: string;
  subject?: string;
  version: number;
  cookie_count: number;
};

type CookieSyncTriggerDetail = {
  taskId?: string;
  profileId?: string;
  origin?: string;
  loginUrl?: string;
};

const OPEN_COOKIE_SYNC_EVENT = "lansu:desktop-open-cookie-sync";

export function openDesktopCookieSyncDialog(detail?: CookieSyncTriggerDetail) {
  if (typeof window === "undefined") return;
  window.dispatchEvent(new CustomEvent<CookieSyncTriggerDetail>(OPEN_COOKIE_SYNC_EVENT, { detail: detail ?? {} }));
}

const LOGIN_PRESETS = [
  {
    name: "Google Cloud Console",
    loginUrl: "https://console.cloud.google.com/",
    origin: "https://console.cloud.google.com",
    probeUrl: "https://console.cloud.google.com/billing",
    extraUrls: ["https://accounts.google.com/", "https://www.google.com/"],
  },
  {
    name: "Google 账号登录",
    loginUrl: "https://accounts.google.com/",
    origin: "https://console.cloud.google.com",
    probeUrl: "https://console.cloud.google.com/",
    extraUrls: ["https://console.cloud.google.com/", "https://www.google.com/"],
  },
  {
    name: "Kaggle",
    loginUrl: "https://www.kaggle.com/account/login",
    origin: "https://www.kaggle.com",
    probeUrl: "https://www.kaggle.com/",
    extraUrls: [],
  },
];

export function DesktopServerSwitcher({ compact = false }: { compact?: boolean }) {
  const [mounted, setMounted] = React.useState(false);
  const [open, setOpen] = React.useState(false);
  const [servers, setServers] = React.useState<DesktopServerProfile[]>([]);
  const [active, setActive] = React.useState<DesktopServerProfile | null>(null);
  const [health, setHealth] = React.useState<DesktopHealthResult | null>(null);
  const [checking, setChecking] = React.useState(false);
  const [localStatus, setLocalStatus] = React.useState<LocalEngineStatus | null>(null);
  const [localBusy, setLocalBusy] = React.useState(false);
  const [localError, setLocalError] = React.useState("");

  // Add custom server form
  const [newName, setNewName] = React.useState("");
  const [newUrl, setNewUrl] = React.useState("");
  const [newKind, setNewKind] = React.useState<"cloud" | "local">("cloud");
  const [localBinPath, setLocalBinPath] = React.useState("");
  const [localDataDir, setLocalDataDir] = React.useState("");

  const probeActive = React.useCallback(async (srv: DesktopServerProfile) => {
    setChecking(true);
    try {
      const res = await desktopBridge.checkServerHealth(srv.url);
      setHealth(res);
    } finally {
      setChecking(false);
    }
  }, []);

  React.useEffect(() => {
    if (!isTauriDesktop()) return;
    setMounted(true);
    void desktopBridge.hydrateConfig().then((cfg) => {
      setServers(cfg.servers);
      const cur = cfg.servers.find((s) => s.id === cfg.active_server_id) ?? cfg.servers[0];
      setActive(cur);
      setLocalBinPath(cur.local_binary_path ?? "");
      setLocalDataDir(cur.local_data_dir ?? "");
      void probeActive(cur);
      void desktopBridge.syncMonitorSession(cur.url, auth.getToken(), cur.name);
    });
  }, [probeActive]);

  const refreshLocalStatus = React.useCallback(async () => {
    if (!isTauriDesktop()) return;
    try {
      const st = await desktopBridge.localEngineStatus();
      setLocalStatus(st);
    } catch {
      // Ignore on unsupported hosts.
    }
  }, []);

  React.useEffect(() => {
    if (!open || !mounted) return;
    void refreshLocalStatus();
    if (active) void probeActive(active);
  }, [open, mounted, active, probeActive, refreshLocalStatus]);

  if (!mounted || !active) return null;

  async function handleSwitch(target: DesktopServerProfile) {
    const next = setActiveDesktopServerId(target.id);
    await desktopBridge.persistConfig(servers, next.id);
    setActive(next);
    const token = auth.getToken();
    await desktopBridge.syncMonitorSession(next.url, token, next.name);
    setOpen(false);
    toast.success(`已切换至「${next.name}」(${next.url})`);
    if (token) {
      window.location.href = "/dashboard";
    } else {
      window.location.href = "/login";
    }
  }

  async function handleAddServer(e: React.FormEvent) {
    e.preventDefault();
    const norm = normalizeServerOrigin(newUrl);
    if (!norm) {
      toast.error("请输入有效的 http:// 或 https:// 服务器地址");
      return;
    }
    const item: DesktopServerProfile = {
      id: `srv-${Date.now()}`,
      name: newName.trim() || new URL(norm).host,
      url: norm,
      kind: newKind,
    };
    const nextList = [...servers, item];
    setServers(nextList);
    await desktopBridge.persistConfig(nextList, active?.id ?? nextList[0].id);
    setNewName("");
    setNewUrl("");
    toast.success(`已添加服务器「${item.name}」`);
  }

  async function handleDeleteServer(id: string) {
    if (servers.length <= 1) {
      toast.error("至少保留一个服务器配置");
      return;
    }
    const nextList = servers.filter((s) => s.id !== id);
    const nextActiveId = active?.id === id ? nextList[0].id : (active?.id ?? nextList[0].id);
    setServers(nextList);
    await desktopBridge.persistConfig(nextList, nextActiveId);
    if (active?.id === id) {
      await handleSwitch(nextList[0]);
    }
  }

  async function handleStartLocal() {
    setLocalBusy(true);
    setLocalError("");
    try {
      const st = await desktopBridge.startLocalEngine(localBinPath.trim(), localDataDir.trim(), 18790);
      setLocalStatus(st);
      toast.success("本地 LANSU 引擎已启动");
      const localSrv = servers.find((s) => s.kind === "local");
      if (localSrv) {
        const updated = servers.map((s) =>
          s.id === localSrv.id
            ? { ...s, local_binary_path: localBinPath.trim() || undefined, local_data_dir: localDataDir.trim() || undefined }
            : s,
        );
        setServers(updated);
        await desktopBridge.persistConfig(updated, active?.id ?? updated[0].id);
        if (active?.id === localSrv.id) {
          void probeActive(localSrv);
          setTimeout(() => {
            window.location.href = auth.getToken() ? "/dashboard/" : "/login/";
          }, 500);
        }
      }
    } catch (e) {
      const msg = (e as Error).message || String(e);
      setLocalError(msg);
      toast.error("启动本地引擎失败：" + msg);
    } finally {
      setLocalBusy(false);
    }
  }

  async function handleStopLocal() {
    setLocalBusy(true);
    try {
      const st = await desktopBridge.stopLocalEngine();
      setLocalStatus(st);
      toast.success("已停止托管的本地 LANSU 引擎");
      if (active?.kind === "local") void probeActive(active);
    } catch (e) {
      toast.error("停止失败：" + (e as Error).message);
    } finally {
      setLocalBusy(false);
    }
  }

  return (
    <>
      <Button
        type="button"
        variant="outline"
        size="sm"
        onClick={() => setOpen(true)}
        className={cn(
          "h-8 gap-1.5 rounded-full border-border/80 bg-background/80 px-2.5 text-xs font-medium",
          compact && "h-7 px-2",
        )}
        title={`当前连接：${active.name} (${active.url})`}
      >
        <span
          className={cn(
            "size-2 shrink-0 rounded-full",
            checking
              ? "animate-pulse bg-amber-500"
              : health?.ok
                ? "bg-emerald-500"
                : "bg-rose-500",
          )}
        />
        {active.kind === "local" ? (
          <LaptopIcon className="size-3.5 shrink-0 text-sky-600 dark:text-sky-400" />
        ) : (
          <CloudIcon className="size-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
        )}
        <span className="max-w-28 truncate">{active.name}</span>
      </Button>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="max-h-[90dvh] overflow-y-auto sm:max-w-xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <ServerIcon className="size-4 text-emerald-600" />
              多服务器连接与本地引擎管理
            </DialogTitle>
            <DialogDescription>
              支持一键在云端服务器与本地实例之间切换，各自独立保存登录态；关闭主窗口默认最小化到系统托盘。
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4">
            <div className="space-y-2">
              <div className="flex items-center justify-between">
                <Label className="text-xs text-muted-foreground">已配置服务器</Label>
                <div className="flex items-center gap-1.5">
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="h-7 gap-1 px-2 text-xs"
                    onClick={() => void desktopBridge.sendTestNotification().then(() => toast.success("已发送系统通知"))}
                  >
                    <BellIcon className="size-3.5" />
                    测试桌面通知
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="h-7 gap-1 px-2 text-xs"
                    disabled={checking}
                    onClick={() => active && void probeActive(active)}
                  >
                    <RefreshCwIcon className={cn("size-3.5", checking && "animate-spin")} />
                    检查状态
                  </Button>
                </div>
              </div>

              <div className="space-y-2">
                {servers.map((srv) => {
                  const isCurrent = srv.id === active.id;
                  return (
                    <div
                      key={srv.id}
                      className={cn(
                        "flex items-center justify-between gap-2 rounded-xl border p-3 text-sm transition-colors",
                        isCurrent ? "border-emerald-500/60 bg-emerald-500/5" : "bg-card",
                      )}
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center gap-2">
                          {srv.kind === "local" ? (
                            <LaptopIcon className="size-4 shrink-0 text-sky-600" />
                          ) : (
                            <CloudIcon className="size-4 shrink-0 text-emerald-600" />
                          )}
                          <span className="truncate font-medium">{srv.name}</span>
                          <Badge variant="secondary" className="h-5 text-[10px]">
                            {srv.kind === "local" ? "本地" : "云端"}
                          </Badge>
                          {isCurrent && (
                            <Badge variant="outline" className="h-5 border-emerald-500/50 text-[10px] text-emerald-700 dark:text-emerald-300">
                              当前
                            </Badge>
                          )}
                        </div>
                        <p className="mt-1 truncate font-mono text-xs text-muted-foreground">{srv.url}</p>
                        {isCurrent && health && (
                          <p className="mt-1 flex items-center gap-1 text-[11px]">
                            {health.ok ? (
                              <>
                                <CheckCircle2Icon className="size-3 text-emerald-600" />
                                <span className="text-emerald-700 dark:text-emerald-400">
                                  在线 · {health.latency_ms}ms
                                </span>
                              </>
                            ) : (
                              <>
                                <XCircleIcon className="size-3 text-rose-500" />
                                <span className="text-rose-600 dark:text-rose-400">
                                  离线{health.error ? `（${health.error}）` : ""}
                                </span>
                              </>
                            )}
                          </p>
                        )}
                      </div>
                      <div className="flex shrink-0 items-center gap-1.5">
                        {!isCurrent && (
                          <Button size="sm" variant="default" className="h-7 px-3 text-xs" onClick={() => void handleSwitch(srv)}>
                            切换
                          </Button>
                        )}
                        {srv.id !== "cloud-default" && srv.id !== "local-default" && (
                          <Button
                            size="icon"
                            variant="ghost"
                            className="size-7 text-muted-foreground hover:text-destructive"
                            onClick={() => void handleDeleteServer(srv.id)}
                            aria-label="删除服务器"
                          >
                            <Trash2Icon className="size-3.5" />
                          </Button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>

            <div className="space-y-2.5 rounded-xl border bg-muted/25 p-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-xs font-medium">
                  <LaptopIcon className="size-3.5 text-sky-600" />
                  本地引擎快捷控制（127.0.0.1:18790）
                </div>
                <Badge variant={localStatus?.running ? "default" : "secondary"} className="h-5 text-[10px]">
                  {localStatus?.running ? `运行中${localStatus.pid ? ` · PID ${localStatus.pid}` : ""}` : "未运行"}
                </Badge>
              </div>
              <div className="grid gap-2 sm:grid-cols-2">
                <Input
                  className="h-8 text-xs"
                  placeholder="lansu.exe 路径（留空自动查找同目录）"
                  value={localBinPath}
                  onChange={(e) => setLocalBinPath(e.target.value)}
                />
                <Input
                  className="h-8 text-xs"
                  placeholder="本地数据目录（可选，留空用默认）"
                  value={localDataDir}
                  onChange={(e) => setLocalDataDir(e.target.value)}
                />
              </div>
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-7 gap-1 text-xs"
                  disabled={localBusy || localStatus?.running}
                  onClick={() => void handleStartLocal()}
                >
                  {localBusy ? <Loader2Icon className="size-3 animate-spin" /> : <PlayIcon className="size-3" />}
                  {localBusy ? "正在启动本地数据库与引擎..." : "启动本地引擎"}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="h-7 gap-1 text-xs"
                  disabled={localBusy || !localStatus?.managed}
                  onClick={() => void handleStopLocal()}
                >
                  <SquareIcon className="size-3" />
                  停止托管引擎
                </Button>
              </div>
              {localError && (
                <p role="alert" className="break-all rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-700 dark:text-rose-300">
                  {localError}
                </p>
              )}
            </div>

            <form onSubmit={(e) => void handleAddServer(e)} className="space-y-2 rounded-xl border p-3">
              <Label className="text-xs font-medium">新增服务器节点</Label>
              <div className="grid gap-2 sm:grid-cols-3">
                <Input
                  className="h-8 text-xs"
                  placeholder="名称（如 备用节点）"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                />
                <Input
                  className="h-8 text-xs sm:col-span-2"
                  placeholder="https://your-lansu-host.example"
                  value={newUrl}
                  onChange={(e) => setNewUrl(e.target.value)}
                />
              </div>
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-3 text-xs">
                  <label className="flex cursor-pointer items-center gap-1">
                    <input
                      type="radio"
                      checked={newKind === "cloud"}
                      onChange={() => setNewKind("cloud")}
                    />
                    云端服务器
                  </label>
                  <label className="flex cursor-pointer items-center gap-1">
                    <input
                      type="radio"
                      checked={newKind === "local"}
                      onChange={() => setNewKind("local")}
                    />
                    本地实例
                  </label>
                </div>
                <Button type="submit" size="sm" variant="secondary" className="h-7 gap-1 text-xs">
                  <PlusIcon className="size-3" />
                  添加节点
                </Button>
              </div>
            </form>
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}

export function DesktopCookieSyncDialog({
  open,
  onOpenChange,
  initial,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  initial?: CookieSyncTriggerDetail;
}) {
  const [tasks, setTasks] = React.useState<{ id: string; name?: string; description: string; status?: string }[]>([]);
  const [taskId, setTaskId] = React.useState("");
  const [profiles, setProfiles] = React.useState<IdentityProfileLite[]>([]);
  const [mode, setMode] = React.useState<"replace" | "create" | "loot">("replace");
  const [profileId, setProfileId] = React.useState("");

  // Login window URL + target origin
  const [loginUrl, setLoginUrl] = React.useState(LOGIN_PRESETS[0].loginUrl);
  const [targetOrigin, setTargetOrigin] = React.useState(LOGIN_PRESETS[0].origin);
  const [extraUrlsText, setExtraUrlsText] = React.useState(LOGIN_PRESETS[0].extraUrls.join("\n"));

  // New profile creation fields
  const [newLabel, setNewLabel] = React.useState("Google 账号 A");
  const [probeUrl, setProbeUrl] = React.useState(LOGIN_PRESETS[0].probeUrl);
  const [subjectPath, setSubjectPath] = React.useState("email");
  const [expectedSubject, setExpectedSubject] = React.useState("");
  const [autoVerify, setAutoVerify] = React.useState(true);
  const [localPrecheck, setLocalPrecheck] = React.useState(true);

  const [windowOpened, setWindowOpened] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [extractReport, setExtractReport] = React.useState<ExtractedCookiesReport | null>(null);
  const [verifyReport, setVerifyReport] = React.useState<CookieVerifyReport | null>(null);
  const [statusMsg, setStatusMsg] = React.useState("");
  const [errorMsg, setErrorMsg] = React.useState("");

  React.useEffect(() => {
    if (!open) return;
    setErrorMsg("");
    setStatusMsg("");
    setExtractReport(null);
    setVerifyReport(null);
    if (initial?.loginUrl) setLoginUrl(initial.loginUrl);
    if (initial?.origin) {
      setTargetOrigin(initial.origin);
      if (!initial.loginUrl) setLoginUrl(initial.origin);
    }
    void api
      .tasks()
      .then((res) => {
        const list = res.tasks ?? [];
        setTasks(list);
        if (initial?.taskId) {
          setTaskId(initial.taskId);
        } else if (!taskId && list.length > 0) {
          const preferred =
            list.find((t) => t.status === "running" || t.status === "paused" || t.status === "queued") ?? list[0];
          setTaskId(preferred.id);
        }
      })
      .catch((e) => setErrorMsg("读取任务列表失败：" + (e as Error).message));
  }, [open, initial, taskId]);

  React.useEffect(() => {
    if (!open || !taskId) {
      setProfiles([]);
      return;
    }
    void http<{ identities: IdentityProfileLite[] }>(`/tasks/${taskId}/auth/identities`)
      .then((res) => {
        const list = res.identities ?? [];
        setProfiles(list);
        if (initial?.profileId && list.some((p) => p.id === initial.profileId)) {
          setProfileId(initial.profileId);
          setMode("replace");
          const matched = list.find((p) => p.id === initial.profileId);
          if (matched?.origin) {
            setTargetOrigin(matched.origin);
            setLoginUrl(matched.origin);
          }
        } else if (list.length > 0) {
          setProfileId((cur) => (list.some((p) => p.id === cur) ? cur : list[0].id));
          setMode((m) => (m === "replace" ? "replace" : m));
        } else {
          setProfileId("");
          setMode("loot");
        }
      })
      .catch(() => {
        setProfiles([]);
      });
  }, [open, taskId, initial?.profileId]);

  function applyPreset(preset: (typeof LOGIN_PRESETS)[number]) {
    setLoginUrl(preset.loginUrl);
    setTargetOrigin(preset.origin);
    setProbeUrl(preset.probeUrl);
    setExtraUrlsText(preset.extraUrls.join("\n"));
    setNewLabel(preset.name);
  }

  async function handleOpenLoginWindow() {
    const clean = loginUrl.trim();
    if (!clean.startsWith("http://") && !clean.startsWith("https://")) {
      setErrorMsg("请输入以 https:// 或 http:// 开头的完整登录网址");
      return;
    }
    setBusy(true);
    setErrorMsg("");
    try {
      await desktopBridge.openAuthLoginWindow(clean, `LANSU 登录同步 · ${new URL(clean).host}`);
      setWindowOpened(true);
      if (!targetOrigin.trim()) {
        setTargetOrigin(new URL(clean).origin);
      }
      setStatusMsg("已打开内置真实浏览器登录窗。请在弹出窗口中完成登录（支持 2FA/Passkey/验证码），完成后点击下方「提取并同步 Cookie」。");
    } catch (e) {
      setErrorMsg("打开内置登录窗失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleClearLoginSession() {
    setBusy(true);
    setErrorMsg("");
    setStatusMsg("");
    setExtractReport(null);
    setVerifyReport(null);
    try {
      await desktopBridge.clearAuthLoginSession();
      setWindowOpened(false);
      setStatusMsg("已彻底清空内置登录窗的 Cookie 与会话缓存。现在点「1. 打开内置登录窗」即可干净单账号登录（彻底避免多账号 authuser 串号导致的 ESF 500）。");
      toast.success("已清空内置登录窗会话，可切换新账号登录");
    } catch (e) {
      setErrorMsg("清空登录窗会话失败：" + (e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleExtractAndSync() {
    if (!taskId) {
      setErrorMsg("请先选择目标任务");
      return;
    }
    setBusy(true);
    setErrorMsg("");
    setStatusMsg("");
    setVerifyReport(null);
    try {
      let originToUse = normalizeServerOrigin(targetOrigin);
      if (mode === "replace" && profileId) {
        const chosen = profiles.find((p) => p.id === profileId);
        if (chosen?.origin) originToUse = chosen.origin;
      }
      if (!originToUse) {
        const liveUrl = await desktopBridge.getAuthLoginWindowUrl().catch(() => loginUrl);
        originToUse = normalizeServerOrigin(liveUrl || loginUrl);
      }
      if (!originToUse) {
        throw new Error("无法确定目标源 Origin，请填写如 https://console.cloud.google.com");
      }

      const extraUrls = extraUrlsText
        .split(/[\r\n,]+/)
        .map((s) => s.trim())
        .filter((s) => s.startsWith("http://") || s.startsWith("https://"));
      if (loginUrl.trim().startsWith("http")) {
        extraUrls.unshift(loginUrl.trim());
      }

      const extracted = await desktopBridge.extractLoginCookies(originToUse, extraUrls);
      setExtractReport(extracted);
      if (extracted.matched_count === 0) {
        throw new Error(`未在内置登录窗中提取到属于 ${originToUse} 的 Cookie，请确认已在登录窗完成登录`);
      }

      if (localPrecheck) {
        const check = await desktopBridge.verifyExtractedCookies(originToUse, extracted.cookie_header);
        setVerifyReport(check);
        if (!check.ok) {
          throw new Error(check.diagnosis);
        }
      }

      if (mode === "replace") {
        const chosen = profiles.find((p) => p.id === profileId);
        if (!chosen) throw new Error("请选择要更新的身份档案");
        const replaced = await http<IdentityProfileLite>(
          `/tasks/${taskId}/auth/identities/${encodeURIComponent(chosen.id)}`,
          {
            method: "POST",
            body: JSON.stringify({
              action: "replace",
              version: chosen.version,
              credentials: { cookies: extracted.cookies },
            }),
          },
        );
        let msg = `已同步 ${extracted.matched_count} 项 Cookie（含 ${extracted.http_only_count} 项 HttpOnly）到身份「${chosen.label}」`;
        if (autoVerify) {
          try {
            const verified = await http<IdentityProfileLite>(
              `/tasks/${taskId}/auth/identities/${encodeURIComponent(chosen.id)}`,
              {
                method: "POST",
                body: JSON.stringify({ action: "verify", version: replaced.version }),
              },
            );
            msg += verified.state === "verified" ? "，服务端实测校验通过并已交回等待中的 Agent！" : `，服务端校验状态：${verified.state}`;
          } catch (ve) {
            msg += `（Cookie 已写入，自动校验提示：${(ve as Error).message}）`;
          }
        }
        setStatusMsg(msg);
        toast.success("目标 Cookie 已一键同步到当前服务器");
      } else if (mode === "create") {
        if (!newLabel.trim() || !probeUrl.trim() || !expectedSubject.trim()) {
          throw new Error("新建身份需填写身份名称、同源探针 URL 和预期用户标识");
        }
        const created = await http<IdentityProfileLite>(`/tasks/${taskId}/auth/identities`, {
          method: "POST",
          body: JSON.stringify({
            label: newLabel.trim(),
            origin: originToUse,
            probe: {
              url: probeUrl.trim(),
              subject_path: subjectPath.trim() || "email",
              expected_subject: expectedSubject.trim(),
            },
            login: {},
            credentials: { cookies: extracted.cookies },
            browser_origins: extraUrls.map((u) => normalizeServerOrigin(u)).filter(Boolean).slice(0, 6),
          }),
        });
        let msg = `已创建身份「${created.label}」并加密同步 ${extracted.matched_count} 项 Cookie（含 ${extracted.http_only_count} 项 HttpOnly）`;
        if (autoVerify) {
          try {
            const verified = await http<IdentityProfileLite>(
              `/tasks/${taskId}/auth/identities/${encodeURIComponent(created.id)}`,
              {
                method: "POST",
                body: JSON.stringify({ action: "verify", version: created.version }),
              },
            );
            msg += verified.state === "verified" ? "，服务端核验通过！" : `，状态：${verified.state}`;
          } catch {
            // Keep saved notice even if probe fails.
          }
        }
        setStatusMsg(msg);
        toast.success("新身份档案已创建并同步 Cookie");
      } else {
        // Loot mode: write full cookie header directly into task_loot as a verified session_token
        const cookieHeader =
          extracted.cookie_header.length > 32000
            ? extracted.cookie_header.slice(0, 32000)
            : extracted.cookie_header;
        const label = (newLabel.trim() || `${originToUse} 会话 Cookie`).slice(0, 180);
        const evidence = `桌面客户端内置浏览器登录提取（origin=${originToUse}，共 ${extracted.matched_count} 项，含 ${extracted.http_only_count} 项 HttpOnly：${extracted.key_cookie_names.slice(0, 12).join(", ") || "完整会话"}）`;
        await http(`/tasks/${taskId}/loot`, {
          method: "POST",
          body: JSON.stringify({
            loot_type: "session_token",
            label,
            secret: { cookie: cookieHeader },
            evidence,
            confidence: "observed",
            status: "verified",
          }),
        });
        setStatusMsg(
          `已将 ${extracted.matched_count} 项最新 Cookie（含 ${extracted.http_only_count} 项 HttpOnly）写入任务 #${taskId} 凭证战利品库（task_loot），所有并发 Worker 立即可用！`,
        );
        toast.success(`已同步最新 Cookie 到任务 #${taskId} 凭证库`);
      }
    } catch (e) {
      setErrorMsg((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[92dvh] overflow-y-auto sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <CookieIcon className="size-4 text-amber-600" />
            内置登录窗 · 一键同步 / 续期目标站 Cookie
          </DialogTitle>
          <DialogDescription>
            使用本机真实 Edge WebView2 登录窗完成登录（完整支持 Passkey / 2FA / 验证码），通过原生 CookieManager 提取全部{" "}
            <strong>HttpOnly + Secure</strong> Cookie（如 Google SID / __Secure-1PSID / __Secure-1PSIDTS / SAPISID / OSID），直接加密推送到当前服务器（{getApiOrigin() || "当前站"}）。
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4 text-sm">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-xs text-muted-foreground">常用入口：</span>
            {LOGIN_PRESETS.map((p) => (
              <Button
                key={p.name}
                type="button"
                size="sm"
                variant="outline"
                className="h-6 rounded-full px-2.5 text-[11px]"
                onClick={() => applyPreset(p)}
              >
                {p.name}
              </Button>
            ))}
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label className="text-xs">目标任务</Label>
              <select
                className="h-9 w-full rounded-md border bg-background px-2.5 text-xs"
                value={taskId}
                onChange={(e) => setTaskId(e.target.value)}
              >
                <option value="">选择任务</option>
                {tasks.map((t) => (
                  <option key={t.id} value={t.id}>
                    #{t.id} · {t.name || t.description}
                  </option>
                ))}
              </select>
            </div>

            <div className="space-y-1">
              <Label className="text-xs">同步目标</Label>
              <select
                className="h-9 w-full rounded-md border bg-background px-2.5 text-xs"
                value={mode}
                onChange={(e) => setMode(e.target.value as "replace" | "create" | "loot")}
              >
                <option value="replace" disabled={profiles.length === 0}>
                  覆盖已有身份档案 Cookie（当前 {profiles.length} 个）
                </option>
                <option value="create">新建加密身份档案</option>
                <option value="loot">写入任务凭证库（task_loot，无需配置探针）</option>
              </select>
            </div>
          </div>

          {mode === "replace" && profiles.length > 0 && (
            <div className="space-y-1">
              <Label className="text-xs">选择要续期 / 替换的身份档案</Label>
              <select
                className="h-9 w-full rounded-md border bg-background px-2.5 text-xs"
                value={profileId}
                onChange={(e) => {
                  const nextId = e.target.value;
                  setProfileId(nextId);
                  const matched = profiles.find((p) => p.id === nextId);
                  if (matched?.origin) {
                    setTargetOrigin(matched.origin);
                    setLoginUrl(matched.origin);
                  }
                }}
              >
                {profiles.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.label} · {p.origin}（{p.state} · {p.cookie_count} Cookie）
                  </option>
                ))}
              </select>
            </div>
          )}

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="space-y-1">
              <Label className="text-xs">1. 登录网址（在内置窗口中打开）</Label>
              <Input
                className="h-9 font-mono text-xs"
                value={loginUrl}
                onChange={(e) => setLoginUrl(e.target.value)}
                placeholder="https://console.cloud.google.com/"
              />
            </div>
            <div className="space-y-1">
              <Label className="text-xs">2. 目标源 Origin（过滤归属域 Cookie）</Label>
              <Input
                className="h-9 font-mono text-xs"
                value={targetOrigin}
                onChange={(e) => setTargetOrigin(e.target.value)}
                placeholder="https://console.cloud.google.com"
              />
            </div>
          </div>

          {mode === "create" && (
            <div className="grid gap-2.5 rounded-xl border bg-muted/20 p-3 sm:grid-cols-2">
              <div className="space-y-1">
                <Label className="text-xs">身份名称</Label>
                <Input className="h-8 text-xs" value={newLabel} onChange={(e) => setNewLabel(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">同源探针 URL</Label>
                <Input className="h-8 font-mono text-xs" value={probeUrl} onChange={(e) => setProbeUrl(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">用户标识字段路径</Label>
                <Input className="h-8 font-mono text-xs" value={subjectPath} onChange={(e) => setSubjectPath(e.target.value)} />
              </div>
              <div className="space-y-1">
                <Label className="text-xs">预期用户标识（邮箱/UID）</Label>
                <Input
                  className="h-8 text-xs"
                  placeholder="user@gmail.com"
                  value={expectedSubject}
                  onChange={(e) => setExpectedSubject(e.target.value)}
                />
              </div>
            </div>
          )}

          {mode === "loot" && (
            <div className="space-y-1">
              <Label className="text-xs">账号标注名称（用于区分账号 A / B）</Label>
              <Input
                className="h-8 text-xs"
                placeholder="例如：Google 账号 A（50 美金试用）"
                value={newLabel}
                onChange={(e) => setNewLabel(e.target.value)}
              />
            </div>
          )}

          <details className="rounded-lg border p-2.5 text-xs">
            <summary className="cursor-pointer text-muted-foreground">
              高级：附加采样 URL（跨 SSO 域一并读取，每行一个）
            </summary>
            <textarea
              className="mt-2 w-full rounded-md border bg-background p-2 font-mono text-xs"
              rows={2}
              value={extraUrlsText}
              onChange={(e) => setExtraUrlsText(e.target.value)}
              placeholder={"https://accounts.google.com/\nhttps://www.google.com/"}
            />
          </details>

          <label className="flex cursor-pointer items-center gap-2 text-xs">
            <input
              type="checkbox"
              checked={localPrecheck}
              onChange={(e) => setLocalPrecheck(e.target.checked)}
            />
            同步前本机实测 Cookie 可用性（自动拦截 Google ESF 500 / 302 假登录态，不覆盖好会话）
          </label>

          {mode !== "loot" && (
            <label className="flex cursor-pointer items-center gap-2 text-xs">
              <input
                type="checkbox"
                checked={autoVerify}
                onChange={(e) => setAutoVerify(e.target.checked)}
              />
              同步后立即触发服务端校验（自动唤醒正在等待该身份的 Agent）
            </label>
          )}

          {extractReport && (
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-3 text-xs">
              <p className="font-medium text-emerald-700 dark:text-emerald-300">
                已从内置登录窗提取 {extractReport.matched_count} / {extractReport.total_captured} 项有效 Cookie（含{" "}
                {extractReport.http_only_count} 项 HttpOnly）
              </p>
              {extractReport.key_cookie_names.length > 0 && (
                <p className="mt-1 break-all font-mono text-[11px] text-muted-foreground">
                  关键认证字段：{extractReport.key_cookie_names.join(" · ")}
                </p>
              )}
            </div>
          )}

          {verifyReport && (
            <div
              className={cn(
                "rounded-xl border p-3 text-xs",
                verifyReport.ok
                  ? "border-emerald-500/30 bg-emerald-500/5 text-emerald-800 dark:text-emerald-300"
                  : "border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300",
              )}
            >
              <p className="font-medium">{verifyReport.diagnosis}</p>
              {verifyReport.missing_recommended.length > 0 && (
                <p className="mt-1 font-mono text-[11px]">
                  缺失推荐字段：{verifyReport.missing_recommended.join(" · ")}
                </p>
              )}
            </div>
          )}

          {statusMsg && (
            <p role="status" className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-2.5 text-xs text-emerald-800 dark:text-emerald-300">
              {statusMsg}
            </p>
          )}
          {errorMsg && (
            <p role="alert" className="rounded-lg border border-rose-500/30 bg-rose-500/10 p-2.5 text-xs text-rose-700 dark:text-rose-300">
              {errorMsg}
            </p>
          )}
        </div>

        <DialogFooter className="flex-wrap gap-2 sm:justify-between">
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" size="sm" disabled={busy} onClick={() => void handleOpenLoginWindow()}>
              <ExternalLinkIcon className="size-3.5" />
              {windowOpened ? "聚焦 / 重新打开登录窗" : "1. 打开内置登录窗"}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={() => void handleClearLoginSession()}
              title="清空内置登录窗的 Cookie 缓存，切换账号 A / 账号 B 时使用，避免 Google authuser 串号"
            >
              <Trash2Icon className="size-3.5 text-rose-500" />
              清空会话（切号）
            </Button>
            {windowOpened && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                disabled={busy}
                onClick={() => {
                  void desktopBridge.closeAuthLoginWindow();
                  setWindowOpened(false);
                }}
              >
                关闭登录窗
              </Button>
            )}
          </div>
          <Button type="button" size="sm" disabled={busy || !taskId} onClick={() => void handleExtractAndSync()}>
            {busy ? <Loader2Icon className="size-3.5 animate-spin" /> : <CookieIcon className="size-3.5" />}
            2. 提取并同步到当前服务器
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/**
 * Toolbar pills rendered inside MainContent header ONLY in Tauri Desktop mode.
 */
export function DesktopToolbarControls() {
  const [mounted, setMounted] = React.useState(false);
  React.useEffect(() => {
    if (isTauriDesktop()) setMounted(true);
  }, []);
  if (!mounted) return null;

  return (
    <div className="flex items-center gap-1.5">
      <DesktopServerSwitcher />
      <Button
        type="button"
        variant="outline"
        size="sm"
        className="h-8 gap-1.5 rounded-full px-2.5 text-xs"
        onClick={() => openDesktopCookieSyncDialog()}
        title="打开内置浏览器登录并一键同步 Cookie 到当前服务器"
      >
        <CookieIcon className="size-3.5 text-amber-600" />
        <span className="hidden xl:inline">同步 Cookie</span>
      </Button>
    </div>
  );
}

/**
 * Global invisible bridge mounted in (main)/layout.tsx that keeps the Rust
 * tray/notification daemon synced with the active server + JWT and handles
 * deep-link events from system tray clicks & native OS notifications.
 */
export function DesktopRuntimeBridge() {
  const router = useRouter();
  const [cookieOpen, setCookieOpen] = React.useState(false);
  const [cookieInitial, setCookieInitial] = React.useState<CookieSyncTriggerDetail | undefined>(undefined);

  React.useEffect(() => {
    if (!isTauriDesktop()) return;

    // Sync active session to Rust background monitor on mount
    const active = getActiveDesktopServer();
    void desktopBridge.syncMonitorSession(active.url, auth.getToken(), active.name);

    const onLocalTrigger = (ev: Event) => {
      const detail = (ev as CustomEvent<CookieSyncTriggerDetail>).detail;
      setCookieInitial(detail);
      setCookieOpen(true);
    };
    window.addEventListener(OPEN_COOKIE_SYNC_EVENT, onLocalTrigger);

    let unlistenNav: (() => void) | undefined;
    let unlistenCookie: (() => void) | undefined;
    let unlistenSwitch: (() => void) | undefined;
    let unlistenAlert: (() => void) | undefined;

    void desktopListen<{ path: string }>("desktop:navigate", (payload) => {
      if (payload?.path) {
        router.push(payload.path);
      }
    }).then((fn) => {
      unlistenNav = fn;
    });

    void desktopListen<CookieSyncTriggerDetail>("desktop:open-cookie-sync", (payload) => {
      setCookieInitial(payload);
      setCookieOpen(true);
    }).then((fn) => {
      unlistenCookie = fn;
    });

    void desktopListen<{
      kind?: string;
      title?: string;
      body?: string;
      path?: string;
      cookieSync?: CookieSyncTriggerDetail;
    }>("desktop:alert", (payload) => {
      if (!payload?.title) return;
      if (payload.cookieSync) {
        toast.warning(payload.title, {
          description: payload.body,
          duration: 20000,
          action: {
            label: "一键同步 Cookie",
            onClick: () => {
              setCookieInitial(payload.cookieSync);
              setCookieOpen(true);
            },
          },
        });
      } else if (payload.path) {
        const dest = payload.path;
        toast.info(payload.title, {
          description: payload.body,
          duration: 15000,
          action: {
            label: payload.kind === "approval" ? "去审批" : "查看详情",
            onClick: () => router.push(dest),
          },
        });
      }
    }).then((fn) => {
      unlistenAlert = fn;
    });

    void desktopListen<{ server_id: string }>("desktop:switch-server", (payload) => {
      if (!payload?.server_id) return;
      const servers = loadDesktopServers();
      const target = servers.find((s) => s.id === payload.server_id);
      if (!target) return;
      setActiveDesktopServerId(target.id);
      const tok = auth.getToken();
      void desktopBridge.syncMonitorSession(target.url, tok, target.name);
      window.location.href = tok ? "/dashboard" : "/login";
    }).then((fn) => {
      unlistenSwitch = fn;
    });

    return () => {
      window.removeEventListener(OPEN_COOKIE_SYNC_EVENT, onLocalTrigger);
      unlistenNav?.();
      unlistenCookie?.();
      unlistenSwitch?.();
      unlistenAlert?.();
    };
  }, [router]);

  if (!isTauriDesktop()) return null;

  return (
    <DesktopCookieSyncDialog
      open={cookieOpen}
      onOpenChange={setCookieOpen}
      initial={cookieInitial}
    />
  );
}
