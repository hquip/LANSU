"use client";

import { type ReactNode, useEffect, useState } from "react";

import { usePathname } from "next/navigation";

import { sidebarItems } from "@/navigation/sidebar/sidebar-items";
import { MOCK } from "@/lib/mock/enabled";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { useCurrentUser } from "@/hooks/use-current-user";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

import { EgressIpNavbar, EgressIpProvider } from "./egress-ip-banner";
import { LiveClock } from "./live-clock";
import { AccountSwitcher } from "./sidebar/account-switcher";
import { LayoutControls } from "./sidebar/layout-controls";
import { SearchDialog } from "./sidebar/search-dialog";
import { ThemeSwitcher } from "./sidebar/theme-switcher";
import { UpdateBadge } from "./update-badge";

// 任务详情页保持原样：它自带头部/Tabs 与内边距，这里不再叠加全局头部和 padding。
function isFullBleed(pathname: string) {
  const p = (() => {
    try {
      return decodeURIComponent(pathname);
    } catch {
      return pathname;
    }
  })();
  // 静态导出开了 trailingSlash，列表页自身的 pathname 是 "/function/tasks/"，
  // 先去掉尾斜杠再判前缀，否则列表页会被误判成详情页而丢掉全局头部。
  const normalized = p.replace(/\/+$/, "");
  return normalized.startsWith("/function/tasks/");
}

export function MainContent({ children }: { children: ReactNode }) {
  return (
    <EgressIpProvider>
      <MainContentInner>{children}</MainContentInner>
    </EgressIpProvider>
  );
}

function MainContentInner({ children }: { children: ReactNode }) {
  const currentUser = useCurrentUser();
  const pathname = usePathname();
  const [version, setVersion] = useState("");
  const route = sidebarItems.flatMap(g => g.items).filter(i => "url" in i && i.url && pathname.startsWith(i.url)).sort((a,b) => (("url" in b && b.url?.length)||0)-(("url" in a && a.url?.length)||0))[0];

  useEffect(() => {
    api
      .version()
      .then((h) => setVersion((h.version ?? "").replace(/^v(?=\d)/, "")))
      .catch(() => setVersion(""));
  }, []);

  if (isFullBleed(pathname)) {
    return <>{children}</>;
  }

  return (
    <>
      <header
        className={cn(
          "flex h-[72px] shrink-0 items-center gap-2 border-b border-border/70 transition-[width,height] ease-linear",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:overflow-hidden [html[data-navbar-style=sticky]_&]:rounded-t-[inherit] [html[data-navbar-style=sticky]_&]:bg-background/50 [html[data-navbar-style=sticky]_&]:backdrop-blur-md",
        )}
      >
        <div className="flex min-w-0 w-full items-center gap-3 px-4 lg:gap-4 lg:px-6">
          <div className="flex shrink-0 items-center gap-1 lg:gap-2">
            <SidebarTrigger className="-ml-1" />
            <Separator
              orientation="vertical"
              className="mx-2 data-[orientation=vertical]:h-4 data-[orientation=vertical]:self-center"
            />
          </div>
          <div className="min-w-0 flex-1">
            <p className="text-[10px] tracking-[.15em] text-muted-foreground">LANSU / WORKSPACE{MOCK ? " · 演示数据" : ""}</p>
            <p className="mt-1 text-[13px] font-medium">{route?.title ?? "工作空间"}</p>
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <SearchDialog />
            <span className="hidden xl:block"><EgressIpNavbar /></span>
            <span className="hidden lg:block"><LiveClock /></span>
            {version && (
              <span className="hidden 2xl:inline font-medium text-muted-foreground text-[10px] tabular-nums">版本 · {version}</span>
            )}
            <UpdateBadge />
            <span className="hidden md:block"><LayoutControls /></span>
            <ThemeSwitcher />
            <AccountSwitcher users={[currentUser]} />
          </div>
        </div>
      </header>
      <div className="min-h-0 min-w-0 flex-1 overflow-x-hidden p-5 has-data-[content-padding=false]:p-0 md:p-8 md:has-data-[content-padding=false]:p-0">
        {children}
      </div>
    </>
  );
}
