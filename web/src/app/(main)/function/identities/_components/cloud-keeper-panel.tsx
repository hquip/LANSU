"use client";

import * as React from "react";

import {
  ArrowDownIcon,
  ArrowUpIcon,
  CheckCircle2Icon,
  CornerDownLeftIcon,
  DeleteIcon,
  GlobeIcon,
  Loader2Icon,
  MonitorIcon,
  PowerOffIcon,
  RefreshCwIcon,
  SendIcon,
  ShieldCheckIcon,
  SparklesIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { http } from "@/lib/api";

export type IdentityKeepaliveInfo = {
  enabled: boolean;
  interval_minutes?: number;
  url?: string;
  sync_to_loot?: boolean;
  last_refreshed_at?: string;
  last_error?: string;
  refresh_count?: number;
  profile_dir_ready?: boolean;
  mirror_from_task_id?: number;
  mirror_from_profile_id?: string;
};

export type KeeperProfileView = {
  id: string;
  task_id: number;
  label: string;
  origin: string;
  state: string;
  subject?: string;
  reason?: string;
  has_password?: boolean;
  cookie_count: number;
  probe: { url: string; subject_path: string; expected_subject: string };
  keepalive?: IdentityKeepaliveInfo;
};

type KeeperSessionResp = {
  open?: boolean;
  closed?: boolean;
  cleared?: boolean;
  synced?: boolean;
  url?: string;
  jpeg?: string;
  width?: number;
  height?: number;
  headed_xvfb?: boolean;
  cookie_count?: number;
  key_cookies?: string[];
  profile_dir_ready?: boolean;
  identity?: KeeperProfileView;
};

function fmtTime(iso?: string) {
  if (!iso) return "尚未刷新";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime()) || d.getFullYear() < 2000) return "尚未刷新";
  return d.toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function CloudKeeperPanel({
  taskId,
  profile,
  onUpdated,
}: {
  taskId: string;
  profile: KeeperProfileView;
  onUpdated: () => Promise<void>;
}) {
  const ka = profile.keepalive ?? { enabled: false, interval_minutes: 8, sync_to_loot: true };
  const [kaEnabled, setKaEnabled] = React.useState(!!ka.enabled);
  const [intervalMin, setIntervalMin] = React.useState(String(ka.interval_minutes || 8));
  const [kaURL, setKaURL] = React.useState(ka.url || "");
  const [syncToLoot, setSyncToLoot] = React.useState(ka.sync_to_loot !== false);
  const [savingKA, setSavingKA] = React.useState(false);
  const [refreshingKA, setRefreshingKA] = React.useState(false);

  const [sessionOpen, setSessionOpen] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [navURL, setNavURL] = React.useState(ka.url || profile.probe.url || profile.origin);
  const [currentURL, setCurrentURL] = React.useState("");
  const [jpeg, setJpeg] = React.useState("");
  const [headedXvfb, setHeadedXvfb] = React.useState(false);
  const [cookieCount, setCookieCount] = React.useState(0);
  const [keyCookies, setKeyCookies] = React.useState<string[]>([]);
  const [autoPoll, setAutoPoll] = React.useState(true);
  const [typeText, setTypeText] = React.useState("");
  const [maskInput, setMaskInput] = React.useState(false);
  const [syncMsg, setSyncMsg] = React.useState("");
  const [screenFocused, setScreenFocused] = React.useState(false);
  const screenBoxRef = React.useRef<HTMLDivElement>(null);
  const keyBufRef = React.useRef("");
  const keyFlushTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const wheelTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const wheelDeltaRef = React.useRef<{ x: number; y: number; dy: number }>({ x: 640, y: 400, dy: 0 });

  React.useEffect(() => {
    const nextKa = profile.keepalive ?? { enabled: false, interval_minutes: 8, sync_to_loot: true };
    setKaEnabled(!!nextKa.enabled);
    setIntervalMin(String(nextKa.interval_minutes || 8));
    setKaURL(nextKa.url || "");
    setSyncToLoot(nextKa.sync_to_loot !== false);
    setNavURL(nextKa.url || profile.probe.url || profile.origin);
    setSessionOpen(false);
    setJpeg("");
    setCurrentURL("");
    setKeyCookies([]);
    setSyncMsg("");
  }, [profile.id]);

  const callSession = React.useCallback(
    async (payload: Record<string, unknown>, silent = false): Promise<KeeperSessionResp | null> => {
      if (!silent) setBusy(true);
      try {
        const res = await http<KeeperSessionResp>(
          `/tasks/${taskId}/auth/identities/${profile.id}/keeper/session`,
          { method: "POST", body: JSON.stringify(payload) },
        );
        if (res.jpeg) setJpeg("data:image/jpeg;base64," + res.jpeg);
        if (typeof res.url === "string") {
          setCurrentURL(res.url);
          if (res.url && payload.action === "open") setNavURL(res.url);
        }
        if (typeof res.headed_xvfb === "boolean") setHeadedXvfb(res.headed_xvfb);
        if (typeof res.cookie_count === "number") setCookieCount(res.cookie_count);
        if (Array.isArray(res.key_cookies)) setKeyCookies(res.key_cookies);
        if (res.open) setSessionOpen(true);
        if (res.closed || res.cleared) {
          setSessionOpen(false);
          setJpeg("");
        }
        return res;
      } catch (e) {
        if (!silent) toast.error((e as Error).message || "云端浏览器操作失败");
        return null;
      } finally {
        if (!silent) setBusy(false);
      }
    },
    [taskId, profile.id],
  );

  // Live screen polling while interactive cloud login browser is open (great for watching 2FA/redirects).
  React.useEffect(() => {
    if (!sessionOpen || !autoPoll) return;
    const timer = setInterval(() => {
      if (!busy) {
        void callSession({ action: "screen" }, true);
      }
    }, 2500);
    return () => clearInterval(timer);
  }, [sessionOpen, autoPoll, busy, callSession]);

  const saveKeepalive = async (nextEnabled = kaEnabled) => {
    setSavingKA(true);
    try {
      await http(`/tasks/${taskId}/auth/identities/${profile.id}/keepalive`, {
        method: "PUT",
        body: JSON.stringify({
          enabled: nextEnabled,
          interval_minutes: Math.max(3, Math.min(60, Number(intervalMin) || 8)),
          url: kaURL.trim(),
          sync_to_loot: syncToLoot,
        }),
      });
      setKaEnabled(nextEnabled);
      toast.success(nextEnabled ? "已开启云端同 IP 自动保活" : "已更新保活配置");
      await onUpdated();
    } catch (e) {
      toast.error((e as Error).message || "保存保活配置失败");
    } finally {
      setSavingKA(false);
    }
  };

  const refreshNow = async () => {
    setRefreshingKA(true);
    try {
      const res = await http<{ refreshed: boolean; key_cookies?: string[]; identity?: KeeperProfileView }>(
        `/tasks/${taskId}/auth/identities/${profile.id}/keepalive/refresh`,
        { method: "POST" },
      );
      toast.success(
        `静默续期完成：已刷新 ${res.identity?.cookie_count ?? 0} 条 Cookie${res.key_cookies?.length ? `（含 ${res.key_cookies.slice(0, 5).join(", ")}）` : ""}`,
      );
      await onUpdated();
    } catch (e) {
      toast.error((e as Error).message || "静默续期失败");
      await onUpdated();
    } finally {
      setRefreshingKA(false);
    }
  };

  const syncFromBrowser = async (enableAuto: boolean) => {
    setSyncMsg("");
    const res = await callSession({
      action: "sync",
      enable_keepalive: enableAuto,
      interval_minutes: Math.max(3, Math.min(60, Number(intervalMin) || 8)),
      keepalive_url: kaURL.trim() || currentURL || profile.probe.url || profile.origin,
      sync_to_loot: syncToLoot,
    });
    if (res?.synced) {
      const st = res.identity?.state ?? "";
      const keys = res.key_cookies?.slice(0, 6).join(", ") || "";
      const msg =
        st === "verified"
          ? `登录态已同步并验证通过（${res.identity?.cookie_count ?? 0} 条 Cookie${keys ? `：${keys}` : ""}）${enableAuto ? "，云端自动保活已启动！" : ""}`
          : `已提取保存 ${res.identity?.cookie_count ?? 0} 条 Cookie${keys ? `（${keys}）` : ""}，当前状态：${res.identity?.reason || st}`;
      setSyncMsg(msg);
      toast.success(msg);
      setKaEnabled(enableAuto);
      await onUpdated();
    }
  };

  const sendTypedText = async (pressEnter: boolean) => {
    if (!typeText) return;
    const text = typeText;
    setTypeText("");
    await callSession({ action: "type", text, press_enter: pressEnter });
  };

  const flushBufferedKeys = React.useCallback(async () => {
    if (keyFlushTimerRef.current) {
      clearTimeout(keyFlushTimerRef.current);
      keyFlushTimerRef.current = null;
    }
    const pending = keyBufRef.current;
    if (!pending) return;
    keyBufRef.current = "";
    await callSession({ action: "type", text: pending, press_enter: false }, true);
  }, [callSession]);

  const handleViewportKeyDown = React.useCallback(
    async (e: React.KeyboardEvent<HTMLDivElement>) => {
      if (!sessionOpen) return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "v") {
        // Let onPaste handle clipboard text cleanly.
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "a") {
        e.preventDefault();
        await flushBufferedKeys();
        await callSession({ action: "key", key: "select_all" }, true);
        return;
      }
      const specialKeys = new Set([
        "Enter",
        "Backspace",
        "Tab",
        "Escape",
        "ArrowDown",
        "ArrowUp",
        "ArrowLeft",
        "ArrowRight",
      ]);
      if (specialKeys.has(e.key)) {
        e.preventDefault();
        await flushBufferedKeys();
        await callSession({ action: "key", key: e.key }, true);
        return;
      }
      if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) {
        e.preventDefault();
        keyBufRef.current += e.key;
        if (keyFlushTimerRef.current) clearTimeout(keyFlushTimerRef.current);
        keyFlushTimerRef.current = setTimeout(() => {
          void flushBufferedKeys();
        }, 180);
      }
    },
    [sessionOpen, flushBufferedKeys, callSession],
  );

  const handleViewportPaste = React.useCallback(
    async (e: React.ClipboardEvent<HTMLDivElement>) => {
      if (!sessionOpen) return;
      const pasted = e.clipboardData.getData("text");
      if (!pasted) return;
      e.preventDefault();
      await flushBufferedKeys();
      await callSession({ action: "type", text: pasted, press_enter: false }, true);
    },
    [sessionOpen, flushBufferedKeys, callSession],
  );

  const handleViewportWheel = React.useCallback(
    (e: React.WheelEvent<HTMLDivElement>) => {
      if (!sessionOpen) return;
      e.preventDefault();
      const rect = e.currentTarget.getBoundingClientRect();
      const x = Math.round(((e.clientX - rect.left) * 1280) / rect.width);
      const y = Math.round(((e.clientY - rect.top) * 800) / rect.height);
      wheelDeltaRef.current = {
        x: Math.max(1, Math.min(1279, x)),
        y: Math.max(1, Math.min(799, y)),
        dy: wheelDeltaRef.current.dy + Math.round(e.deltaY),
      };
      if (wheelTimerRef.current) clearTimeout(wheelTimerRef.current);
      wheelTimerRef.current = setTimeout(() => {
        const { x: wx, y: wy, dy } = wheelDeltaRef.current;
        wheelDeltaRef.current = { x: 640, y: 400, dy: 0 };
        if (dy !== 0) {
          void callSession({ action: "scroll", x: wx, y: wy, delta_y: dy }, true);
        }
      }, 160);
    },
    [sessionOpen, callSession],
  );

  const ready = !!profile.keepalive?.profile_dir_ready || sessionOpen;
  const isGoogle = profile.origin.toLowerCase().includes("google.com");

  return (
    <section className="space-y-4 rounded-xl border border-emerald-500/30 bg-card p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h2 className="flex items-center gap-2 font-semibold text-base">
            <MonitorIcon className="size-4 text-emerald-600" />
            云端同 IP 持久化浏览器登录与自动保活
            <Badge variant={ka.enabled ? "default" : "outline"} className="text-[11px]">
              {ka.enabled ? `自动保活中 · 每 ${ka.interval_minutes || 8} 分钟` : "未开启自动保活"}
            </Badge>
          </h2>
          <p className="text-muted-foreground text-xs leading-relaxed">
            在云端服务器本机以真实 Chrome 持久化目录（保留 <code>accounts.google.com</code> 根票据）登录一次后，后台每 8 分钟静默唤醒浏览器 5 秒原生触发 Google <code>RotateCookies</code> 轮换最新 <code>__Secure-1PSIDTS</code> / <code>OSID</code> 并自动写回身份库，同 IP 零跨区吊销，关掉本机也能持续数天～数周不过期。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant={ready ? "secondary" : "outline"} className="text-xs">
            {ready ? "持久化档案已就绪" : "尚未首次登录"}
          </Badge>
          {ka.refresh_count ? (
            <Badge variant="outline" className="text-xs">
              已自动续期 {ka.refresh_count} 次 · {fmtTime(ka.last_refreshed_at)}
            </Badge>
          ) : null}
        </div>
      </div>

      {ka.mirror_from_task_id ? (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2.5 text-xs">
          <div className="space-y-0.5">
            <p className="font-medium text-emerald-800 dark:text-emerald-300">
              🔗 已绑定跨任务联动保活：跟随任务 #{ka.mirror_from_task_id} 自动同步最新 Cookie
            </p>
            <p className="text-muted-foreground">
              源任务每次后台保活刷新后会自动把新 Cookie 与有效期同步到本任务，无需在本任务重复登录或另开 Chrome。
            </p>
          </div>
          <Button
            size="sm"
            variant="outline"
            disabled={refreshingKA}
            onClick={async () => {
              setRefreshingKA(true);
              try {
                await http(`/tasks/${taskId}/auth/identities/sync`, {
                  method: "POST",
                  body: JSON.stringify({
                    source_task_id: ka.mirror_from_task_id,
                    profile_ids: ka.mirror_from_profile_id ? [ka.mirror_from_profile_id] : [],
                    target_origin: profile.origin,
                    sync_to_loot: true,
                  }),
                });
                toast.success(`已从任务 #${ka.mirror_from_task_id} 拉取最新登录态`);
                await onUpdated();
              } catch (e) {
                toast.error((e as Error).message || "拉取失败");
              } finally {
                setRefreshingKA(false);
              }
            }}
          >
            {refreshingKA ? <Loader2Icon className="mr-1 size-3.5 animate-spin" /> : <RefreshCwIcon className="mr-1 size-3.5" />}
            立即拉取源任务最新 Cookie
          </Button>
        </div>
      ) : null}

      {ka.last_error && (
        <p role="alert" className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-destructive text-xs">
          最近一次保活异常：{ka.last_error}
        </p>
      )}
      {syncMsg && (
        <p role="status" className="rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-emerald-700 dark:text-emerald-300 text-xs">
          {syncMsg}
        </p>
      )}

      {/* Keepalive Settings Bar */}
      <div className="grid gap-3 rounded-lg border bg-muted/20 p-3 md:grid-cols-[auto_110px_1fr_auto] md:items-end">
        <div className="flex items-center gap-2.5 pb-1">
          <Switch
            id={`ka-switch-${profile.id}`}
            checked={kaEnabled}
            disabled={savingKA || !ready}
            onCheckedChange={(v) => void saveKeepalive(v)}
          />
          <Label htmlFor={`ka-switch-${profile.id}`} className="text-xs font-medium">
            定时保活
          </Label>
        </div>

        <div className="space-y-1">
          <Label htmlFor={`ka-interval-${profile.id}`} className="text-[11px] text-muted-foreground">
            间隔（分钟）
          </Label>
          <Input
            id={`ka-interval-${profile.id}`}
            type="number"
            min={3}
            max={60}
            className="h-8 text-xs"
            value={intervalMin}
            onChange={(e) => setIntervalMin(e.target.value)}
          />
        </div>

        <div className="space-y-1">
          <Label htmlFor={`ka-url-${profile.id}`} className="text-[11px] text-muted-foreground">
            保活刷新地址（留空默认用探针/目标源）
          </Label>
          <Input
            id={`ka-url-${profile.id}`}
            className="h-8 text-xs"
            placeholder={profile.probe.url || profile.origin}
            value={kaURL}
            onChange={(e) => setKaURL(e.target.value)}
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button size="sm" variant="outline" disabled={savingKA} onClick={() => void saveKeepalive(kaEnabled)}>
            {savingKA ? <Loader2Icon className="mr-1 size-3.5 animate-spin" /> : null}
            保存设置
          </Button>
          <Button size="sm" variant="secondary" disabled={refreshingKA || !ready} onClick={() => void refreshNow()}>
            {refreshingKA ? (
              <Loader2Icon className="mr-1 size-3.5 animate-spin" />
            ) : (
              <RefreshCwIcon className="mr-1 size-3.5" />
            )}
            立即静默续期
          </Button>
        </div>

        <label className="flex cursor-pointer items-center gap-2 text-xs text-muted-foreground md:col-span-4">
          <input
            type="checkbox"
            checked={syncToLoot}
            onChange={(e) => setSyncToLoot(e.target.checked)}
          />
          每次续期同时写入任务战利品（Loot: <code>[自动保活] {profile.label}</code>），让普通 HTTP 工具也能直接复用最新 Cookie
        </label>
      </div>

      {/* Interactive Cloud Browser Controls */}
      <div className="space-y-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <Input
            className="h-8 min-w-[220px] flex-1 font-mono text-xs"
            value={navURL}
            onChange={(e) => setNavURL(e.target.value)}
            placeholder="https://console.cloud.google.com/?hl=en&authuser=0"
          />
          {!sessionOpen ? (
            <Button
              size="sm"
              disabled={busy}
              onClick={() => void callSession({ action: "open", url: navURL.trim() || profile.origin })}
            >
              {busy ? <Loader2Icon className="mr-1.5 size-3.5 animate-spin" /> : <GlobeIcon className="mr-1.5 size-3.5" />}
              打开云端登录浏览器
            </Button>
          ) : (
            <>
              <Button
                size="sm"
                variant="outline"
                disabled={busy}
                onClick={() => void callSession({ action: "navigate", url: navURL.trim() })}
              >
                跳转
              </Button>
              <Button size="sm" variant="outline" disabled={busy} onClick={() => void callSession({ action: "screen" })}>
                <RefreshCwIcon className="mr-1 size-3.5" />
                刷画面
              </Button>
            </>
          )}
          {isGoogle && sessionOpen && (
            <>
              <Button
                size="sm"
                variant="ghost"
                className="h-8 text-xs"
                disabled={busy}
                onClick={() => {
                  const u = "https://accounts.google.com/";
                  setNavURL(u);
                  void callSession({ action: "navigate", url: u });
                }}
              >
                Google 登录页
              </Button>
              <Button
                size="sm"
                variant="ghost"
                className="h-8 text-xs"
                disabled={busy}
                onClick={() => {
                  const u = "https://console.cloud.google.com/?hl=en&authuser=0";
                  setNavURL(u);
                  void callSession({ action: "navigate", url: u });
                }}
              >
                GCP 控制台
              </Button>
            </>
          )}
          {sessionOpen && (
            <Button size="sm" variant="outline" disabled={busy} onClick={() => void callSession({ action: "close" })}>
              <PowerOffIcon className="mr-1 size-3.5" />
              关闭（保留档案）
            </Button>
          )}
          {ready && (
            <Button
              size="sm"
              variant="ghost"
              className="text-destructive hover:text-destructive"
              disabled={busy}
              onClick={async () => {
                const res = await callSession({ action: "clear" });
                if (res?.cleared) {
                  toast.success("已清空该身份的云端浏览器档案，可重新干净登录新账号");
                  await onUpdated();
                }
              }}
            >
              <Trash2Icon className="mr-1 size-3.5" />
              清空档案（切号）
            </Button>
          )}
        </div>

        {/* Live Screen + Keyboard/Mouse Interaction */}
        {sessionOpen && (
          <div className="space-y-3 rounded-lg border bg-muted/10 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="outline" className="text-[11px]">
                  {headedXvfb ? "Xvfb 真实有头 Chrome" : "Chrome Headless"}
                </Badge>
                <span className="max-w-md truncate font-mono text-[11px]" title={currentURL}>
                  {currentURL || "加载中…"}
                </span>
              </div>
              <label className="flex cursor-pointer items-center gap-1.5 text-[11px]">
                <input type="checkbox" checked={autoPoll} onChange={(e) => setAutoPoll(e.target.checked)} />
                自动刷新画面（2.5s）
              </label>
            </div>

            {jpeg && (
              <div
                ref={screenBoxRef}
                tabIndex={0}
                onFocus={() => setScreenFocused(true)}
                onBlur={() => {
                  setScreenFocused(false);
                  void flushBufferedKeys();
                }}
                onKeyDown={(e) => void handleViewportKeyDown(e)}
                onPaste={(e) => void handleViewportPaste(e)}
                onWheel={handleViewportWheel}
                className={`relative overflow-hidden rounded-lg border bg-black outline-none transition-shadow ${
                  screenFocused ? "ring-2 ring-emerald-500/80" : ""
                }`}
              >
                <img
                  alt="云端持久化 Chrome 实时画面"
                  src={jpeg}
                  draggable={false}
                  className={`block w-full select-none ${busy ? "cursor-wait opacity-75" : "cursor-crosshair"}`}
                  onClick={(e) => {
                    screenBoxRef.current?.focus();
                    if (busy) return;
                    const rect = e.currentTarget.getBoundingClientRect();
                    const x = Math.round(((e.clientX - rect.left) * 1280) / rect.width);
                    const y = Math.round(((e.clientY - rect.top) * 800) / rect.height);
                    void callSession({ action: "click", x, y });
                  }}
                />
                <div className="pointer-events-none absolute right-2 bottom-2 rounded bg-black/70 px-2 py-0.5 text-[11px] text-white/90">
                  {screenFocused
                    ? "● 已聚焦画面：可直接键盘打字 / 回车 / 退格 / Ctrl+V 粘贴 / 滚轮"
                    : "点击画面任意输入框后即可直接键盘打字或粘贴"}
                </div>
              </div>
            )}

            {/* Direct Text Typing + Key Controls */}
            <div className="flex flex-wrap items-center gap-2">
              <Input
                type={maskInput ? "password" : "text"}
                autoComplete="off"
                className="h-8 min-w-[200px] flex-1 text-xs"
                value={typeText}
                onChange={(e) => setTypeText(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    void sendTypedText(true);
                  }
                }}
                placeholder="先点击上方画面中的输入框，再在此输入邮箱/密码/2FA 验证码并回车发送…"
              />
              <label className="flex cursor-pointer items-center gap-1 text-[11px] text-muted-foreground">
                <input type="checkbox" checked={maskInput} onChange={(e) => setMaskInput(e.target.checked)} />
                隐藏输入
              </label>
              <Button size="sm" variant="outline" disabled={busy || !typeText} onClick={() => void sendTypedText(false)}>
                <SendIcon className="mr-1 size-3.5" />
                仅输入
              </Button>
              <Button size="sm" variant="secondary" disabled={busy || !typeText} onClick={() => void sendTypedText(true)}>
                <CornerDownLeftIcon className="mr-1 size-3.5" />
                输入并回车
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={busy}
                onClick={() => void callSession({ action: "type_saved_username", press_enter: true })}
              >
                填入已存账号并回车
              </Button>
              {profile.has_password && (
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy}
                  onClick={() => void callSession({ action: "type_saved_password", press_enter: true })}
                >
                  填入已存密码并回车
                </Button>
              )}
              <Button size="sm" variant="outline" disabled={busy} onClick={() => void callSession({ action: "key", key: "Enter" })}>
                Enter
              </Button>
              <Button size="sm" variant="outline" disabled={busy} onClick={() => void callSession({ action: "key", key: "Backspace" })}>
                <DeleteIcon className="size-3.5" />
              </Button>
              <Button size="sm" variant="outline" disabled={busy} onClick={() => void callSession({ action: "scroll", delta_y: -360 })}>
                <ArrowUpIcon className="size-3.5" />
              </Button>
              <Button size="sm" variant="outline" disabled={busy} onClick={() => void callSession({ action: "scroll", delta_y: 360 })}>
                <ArrowDownIcon className="size-3.5" />
              </Button>
            </div>

            {/* Key Cookies + One-Click Sync & Enable Keepalive */}
            <div className="flex flex-wrap items-center justify-between gap-3 border-t pt-2.5">
              <div className="flex flex-wrap items-center gap-1.5 text-xs">
                <span className="text-muted-foreground">已检测到目标域 Cookie {cookieCount} 项：</span>
                {keyCookies.slice(0, 8).map((k) => (
                  <Badge key={k} variant="secondary" className="font-mono text-[10px]">
                    {k}
                  </Badge>
                ))}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <Button size="sm" variant="outline" disabled={busy} onClick={() => void syncFromBrowser(false)}>
                  <ShieldCheckIcon className="mr-1 size-3.5" />
                  仅同步 Cookie
                </Button>
                <Button size="sm" disabled={busy} onClick={() => void syncFromBrowser(true)}>
                  {busy ? (
                    <Loader2Icon className="mr-1.5 size-3.5 animate-spin" />
                  ) : (
                    <SparklesIcon className="mr-1.5 size-3.5" />
                  )}
                  登录完成 · 同步并开启自动保活
                </Button>
              </div>
            </div>
          </div>
        )}
      </div>

      {!sessionOpen && ready && ka.enabled && (
        <div className="flex items-center gap-2 text-emerald-700 dark:text-emerald-400 text-xs">
          <CheckCircle2Icon className="size-4 shrink-0" />
          <span>
            后台保活已接管：每 {ka.interval_minutes || 8} 分钟自动在同 IP 静默刷新 <code>{ka.url || profile.probe.url || profile.origin}</code> 并热更新 Cookie（空闲时 0 内存占用）。
          </span>
        </div>
      )}
    </section>
  );
}
