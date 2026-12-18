import {
  getActiveDesktopServer,
  getApiOrigin,
  isTauriDesktop,
  readStoredToken,
  removeStoredToken,
  writeStoredToken,
} from "@/lib/server-endpoint";
import { desktopBridge } from "@/lib/desktop-bridge";

const TOKEN_KEY = "lansu_token";
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60; // 7 天（秒）

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

export const auth = {
  getToken(): string | null {
    if (typeof window === "undefined") return null;
    // Mock demo：无真实登录，返回一个假 token 让路由守卫放行、直接进主界面。
    return readStoredToken() ?? (process.env.NEXT_PUBLIC_MOCK === "1" ? "mock-demo" : null);
  },

  setToken(token: string): void {
    writeStoredToken(token);
    if (!isTauriDesktop()) {
      // 同步写 cookie，供 Next.js middleware 服务端读取
      document.cookie = `${TOKEN_KEY}=${encodeURIComponent(token)}; path=/; max-age=${COOKIE_MAX_AGE}; SameSite=Lax`;
    } else {
      const active = getActiveDesktopServer();
      void desktopBridge.syncMonitorSession(getApiOrigin(), token, active.name);
    }
  },

  clearToken(): void {
    removeStoredToken();
    document.cookie = `${TOKEN_KEY}=; path=/; max-age=0`;
    if (isTauriDesktop()) {
      const active = getActiveDesktopServer();
      void desktopBridge.syncMonitorSession(getApiOrigin(), "", active.name);
    }
  },

  // 从 JWT payload 的 sub 字段解析当前用户，仅用于展示，不做签名验证。
  getCurrentUser(): CurrentUser | null {
    const token = this.getToken();
    if (!token) return null;
    try {
      const parts = token.split(".");
      if (parts.length !== 3) return null;
      // base64url → base64
      const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")));
      const username: string = payload.sub ?? "LANSU";
      return { id: "1", name: username, username, email: "", avatar: "", role: "operator" };
    } catch {
      return null;
    }
  },
};
