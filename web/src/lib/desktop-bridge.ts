"use client";

import {
  type DesktopServerProfile,
  getActiveDesktopServer,
  isTauriDesktop,
  loadDesktopServers,
  saveDesktopServers,
  setActiveDesktopServerId,
} from "@/lib/server-endpoint";

type TauriGlobal = {
  core?: {
    invoke: <T = unknown>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
  };
  event?: {
    listen: <T = unknown>(
      event: string,
      handler: (ev: { payload: T }) => void,
    ) => Promise<() => void>;
  };
};

function tauri(): TauriGlobal | null {
  if (typeof window === "undefined") return null;
  const g = (window as unknown as { __TAURI__?: TauriGlobal }).__TAURI__;
  return g ?? null;
}

export async function desktopInvoke<T = unknown>(
  cmd: string,
  args?: Record<string, unknown>,
): Promise<T> {
  const t = tauri();
  if (!t?.core?.invoke) {
    throw new Error("当前不在 LANSU 桌面客户端环境中");
  }
  return t.core.invoke<T>(cmd, args);
}

export async function desktopListen<T = unknown>(
  event: string,
  handler: (payload: T) => void,
): Promise<() => void> {
  const t = tauri();
  if (!t?.event?.listen) return () => {};
  return t.event.listen<T>(event, (ev) => handler(ev.payload));
}

export interface DesktopConfigSnapshot {
  servers: DesktopServerProfile[];
  active_server_id: string;
}

export interface DesktopHealthResult {
  ok: boolean;
  status: number;
  latency_ms: number;
  error?: string;
}

export interface LocalEngineStatus {
  running: boolean;
  managed: boolean;
  pid?: number;
  url: string;
  binary_path?: string;
  data_dir?: string;
}

export interface ExtractedIdentityCookie {
  name: string;
  value: string;
  domain?: string;
  path?: string;
  expires?: number;
  httpOnly?: boolean;
  secure?: boolean;
  sameSite?: string;
}

export interface ExtractedCookiesReport {
  origin: string;
  total_captured: number;
  matched_count: number;
  http_only_count: number;
  key_cookie_names: string[];
  cookies: ExtractedIdentityCookie[];
  cookie_header: string;
}

export interface CookieVerifyReport {
  ok: boolean;
  status: number;
  probe_url: string;
  body_bytes: number;
  location?: string;
  missing_recommended: string[];
  diagnosis: string;
}

export const desktopBridge = {
  isDesktop: isTauriDesktop,

  async hydrateConfig(): Promise<DesktopConfigSnapshot> {
    if (!isTauriDesktop()) {
      return {
        servers: loadDesktopServers(),
        active_server_id: getActiveDesktopServer().id,
      };
    }
    try {
      const cfg = await desktopInvoke<DesktopConfigSnapshot>("desktop_get_config");
      if (cfg?.servers?.length) {
        saveDesktopServers(cfg.servers);
        if (cfg.active_server_id) {
          setActiveDesktopServerId(cfg.active_server_id);
        }
      }
      return {
        servers: loadDesktopServers(),
        active_server_id: getActiveDesktopServer().id,
      };
    } catch {
      return {
        servers: loadDesktopServers(),
        active_server_id: getActiveDesktopServer().id,
      };
    }
  },

  async persistConfig(servers: DesktopServerProfile[], activeServerId: string): Promise<void> {
    const saved = saveDesktopServers(servers);
    const active = setActiveDesktopServerId(activeServerId);
    if (!isTauriDesktop()) return;
    try {
      await desktopInvoke("desktop_save_config", {
        servers: saved,
        activeServerId: active.id,
      });
    } catch {
      // Best-effort sync to disk config; localStorage remains authoritative in UI.
    }
  },

  async syncMonitorSession(baseUrl: string, token: string | null, serverName?: string): Promise<void> {
    if (!isTauriDesktop()) return;
    try {
      await desktopInvoke("desktop_sync_session", {
        baseUrl,
        token: token ?? "",
        serverName: serverName ?? "",
      });
    } catch {
      // Ignore if monitor command isn't ready during early boot.
    }
  },

  async checkServerHealth(url: string): Promise<DesktopHealthResult> {
    if (isTauriDesktop()) {
      try {
        return await desktopInvoke<DesktopHealthResult>("desktop_check_health", { url });
      } catch {
        // Fallback to browser fetch below.
      }
    }
    const start = performance.now();
    try {
      const resp = await fetch(`${url.replace(/\/+$/, "")}/api/health`, { cache: "no-store" });
      return {
        ok: resp.ok,
        status: resp.status,
        latency_ms: Math.round(performance.now() - start),
      };
    } catch (e) {
      return {
        ok: false,
        status: 0,
        latency_ms: Math.round(performance.now() - start),
        error: (e as Error).message,
      };
    }
  },

  async localEngineStatus(): Promise<LocalEngineStatus> {
    return desktopInvoke<LocalEngineStatus>("desktop_local_engine_status");
  },

  async startLocalEngine(binaryPath?: string, dataDir?: string, port?: number): Promise<LocalEngineStatus> {
    return desktopInvoke<LocalEngineStatus>("desktop_start_local_engine", {
      binaryPath: binaryPath ?? "",
      dataDir: dataDir ?? "",
      port: port ?? 18790,
    });
  },

  async stopLocalEngine(): Promise<LocalEngineStatus> {
    return desktopInvoke<LocalEngineStatus>("desktop_stop_local_engine");
  },

  async openAuthLoginWindow(url: string, title?: string): Promise<{ opened: boolean; url: string }> {
    return desktopInvoke("desktop_open_auth_window", {
      url,
      title: title || "LANSU 内置登录窗口（登录后回主窗口一键同步 Cookie）",
    });
  },

  async closeAuthLoginWindow(): Promise<void> {
    await desktopInvoke("desktop_close_auth_window");
  },

  async clearAuthLoginSession(): Promise<void> {
    await desktopInvoke("desktop_clear_auth_window_cookies");
  },

  async getAuthLoginWindowUrl(): Promise<string> {
    return desktopInvoke<string>("desktop_get_auth_window_url");
  },

  async extractLoginCookies(targetOrigin: string, extraUrls?: string[]): Promise<ExtractedCookiesReport> {
    return desktopInvoke<ExtractedCookiesReport>("desktop_extract_login_cookies", {
      targetOrigin,
      extraUrls: extraUrls ?? [],
    });
  },

  async verifyExtractedCookies(targetOrigin: string, cookieHeader: string): Promise<CookieVerifyReport> {
    return desktopInvoke<CookieVerifyReport>("desktop_verify_extracted_cookies", {
      targetOrigin,
      cookieHeader,
    });
  },

  async sendTestNotification(): Promise<void> {
    await desktopInvoke("desktop_test_notification");
  },
};
