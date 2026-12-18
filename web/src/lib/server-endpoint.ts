"use client";

export type ServerKind = "cloud" | "local";

export interface DesktopServerProfile {
  id: string;
  name: string;
  url: string;
  kind: ServerKind;
  local_binary_path?: string;
  local_data_dir?: string;
}

const SERVERS_KEY = "lansu_desktop_servers_v1";
const ACTIVE_SERVER_KEY = "lansu_desktop_active_server_v1";
const TOKEN_KEY = "lansu_token";
const TOKEN_PREFIX = "lansu_token::";

export const DEFAULT_DESKTOP_SERVERS: DesktopServerProfile[] = [
  {
    id: "cloud-default",
    name: "云端主站",
    url: "https://agent.bai.edu.kg",
    kind: "cloud",
  },
  {
    id: "local-default",
    name: "本地实例",
    url: "http://127.0.0.1:18790",
    kind: "local",
  },
];

export function isTauriDesktop(): boolean {
  if (typeof window === "undefined") return false;
  const w = window as unknown as {
    __TAURI_INTERNALS__?: unknown;
    __TAURI__?: unknown;
  };
  return Boolean(
    w.__TAURI_INTERNALS__ ||
      w.__TAURI__ ||
      window.location.protocol === "tauri:" ||
      window.location.hostname === "tauri.localhost",
  );
}

export function normalizeServerOrigin(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, "");
  if (!trimmed) return "";
  try {
    const u = new URL(trimmed);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    return `${u.protocol}//${u.host}`;
  } catch {
    return "";
  }
}

export function loadDesktopServers(): DesktopServerProfile[] {
  if (typeof window === "undefined") return DEFAULT_DESKTOP_SERVERS;
  try {
    const raw = localStorage.getItem(SERVERS_KEY);
    if (!raw) return DEFAULT_DESKTOP_SERVERS;
    const parsed = JSON.parse(raw) as DesktopServerProfile[];
    if (!Array.isArray(parsed) || parsed.length === 0) return DEFAULT_DESKTOP_SERVERS;
    const valid = parsed
      .map((s) => ({
        ...s,
        url: normalizeServerOrigin(s.url),
        name: (s.name || "").trim() || s.url,
        kind: (s.kind === "local" ? "local" : "cloud") as ServerKind,
      }))
      .filter((s) => s.id && s.url);
    return valid.length > 0 ? valid : DEFAULT_DESKTOP_SERVERS;
  } catch {
    return DEFAULT_DESKTOP_SERVERS;
  }
}

export function saveDesktopServers(servers: DesktopServerProfile[]): DesktopServerProfile[] {
  const clean = servers
    .map((s) => ({
      ...s,
      url: normalizeServerOrigin(s.url),
      name: (s.name || "").trim() || s.url,
      kind: (s.kind === "local" ? "local" : "cloud") as ServerKind,
    }))
    .filter((s) => s.id && s.url);
  const next = clean.length > 0 ? clean : DEFAULT_DESKTOP_SERVERS;
  if (typeof window !== "undefined") {
    localStorage.setItem(SERVERS_KEY, JSON.stringify(next));
  }
  return next;
}

export function getActiveDesktopServer(): DesktopServerProfile {
  const list = loadDesktopServers();
  if (typeof window === "undefined") return list[0];
  const activeId = localStorage.getItem(ACTIVE_SERVER_KEY);
  return list.find((s) => s.id === activeId) ?? list[0];
}

export function setActiveDesktopServerId(id: string): DesktopServerProfile {
  const list = loadDesktopServers();
  const chosen = list.find((s) => s.id === id) ?? list[0];
  if (typeof window !== "undefined") {
    localStorage.setItem(ACTIVE_SERVER_KEY, chosen.id);
  }
  return chosen;
}

/**
 * Returns the active API origin (`https://agent.bai.edu.kg` or `http://127.0.0.1:18790`)
 * when running inside the Tauri desktop app, or `""` (same-origin) in regular browsers.
 */
export function getApiOrigin(): string {
  if (!isTauriDesktop()) return "";
  return normalizeServerOrigin(getActiveDesktopServer().url);
}

/**
 * Builds a full `/api/...` URL respecting the active desktop server origin.
 */
export function apiUrl(pathWithApiPrefix: string): string {
  const origin = getApiOrigin();
  if (!origin) return pathWithApiPrefix;
  if (pathWithApiPrefix.startsWith("http://") || pathWithApiPrefix.startsWith("https://")) {
    return pathWithApiPrefix;
  }
  return `${origin}${pathWithApiPrefix.startsWith("/") ? "" : "/"}${pathWithApiPrefix}`;
}

export function tokenStorageKeyForOrigin(origin?: string): string {
  const o = normalizeServerOrigin(origin ?? getApiOrigin());
  return o ? `${TOKEN_PREFIX}${o}` : TOKEN_KEY;
}

export function readStoredToken(origin?: string): string | null {
  if (typeof window === "undefined") return null;
  const key = tokenStorageKeyForOrigin(origin);
  const scoped = localStorage.getItem(key);
  if (scoped) return scoped;
  // Backward-compatible fallback for single-origin Web mode.
  if (key === TOKEN_KEY) return null;
  return null;
}

export function writeStoredToken(token: string, origin?: string): void {
  if (typeof window === "undefined") return;
  const key = tokenStorageKeyForOrigin(origin);
  localStorage.setItem(key, token);
  if (key === TOKEN_KEY) {
    localStorage.setItem(TOKEN_KEY, token);
  }
}

export function removeStoredToken(origin?: string): void {
  if (typeof window === "undefined") return;
  const key = tokenStorageKeyForOrigin(origin);
  localStorage.removeItem(key);
}
