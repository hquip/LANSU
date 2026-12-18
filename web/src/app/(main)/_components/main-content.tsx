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
import { DesktopToolbarControls } from "@/components/desktop-toolbar";
import { LiveClock } from "./live-clock";
import { MobileBottomNav } from "./mobile-bottom-nav";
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
  return normalized.startsWith("/function/tasks/") || normalized === "/function/findings/detail";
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
          "flex h-14 shrink-0 items-center gap-2 border-b border-border/70 transition-[width,height] ease-linear max-md:sticky max-md:top-0 max-md:z-40 max-md:bg-background/95 max-md:backdrop-blur-md md:h-[72px]",
          "[html[data-navbar-style=sticky]_&]:sticky [html[data-navbar-style=sticky]_&]:top-0 [html[data-navbar-style=sticky]_&]:z-50 [html[data-navbar-style=sticky]_&]:rounded-t-[inherit] [html[data-navbar-style=sticky]_&]:bg-background/95 [html[data-navbar-style=sticky]_&]:backdrop-blur-md [html[data-navbar-style=sticky]_&]:shadow-xs",
        )}
      >
        <div className="flex min-w-0 w-full items-center gap-2 px-3 sm:gap-3 sm:px-4 lg:gap-4 lg:px-6">
          <div className="flex shrink-0 items-center gap-1 lg:gap-2">
            <SidebarTrigger className="-ml-1" />
            <Separator
              orientation="vertical"
              className="mx-1 hidden data-[orientation=vertical]:h-4 data-[orientation=vertical]:self-center sm:block sm:mx-2"
            />
          </div>
          <div className="min-w-0 flex-1">
            <p className="hidden truncate text-[10px] tracking-[.15em] text-muted-foreground sm:block">LANSU / WORKSPACE{MOCK ? " · 演示数据" : ""}</p>
            <p className="truncate text-[13px] font-medium sm:mt-1">{route?.title ?? "工作空间"}</p>
          </div>
          <div className="flex shrink-0 items-center gap-1.5 sm:gap-2">
            <DesktopToolbarControls />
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
      <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-x-clip p-3.5 pb-[calc(4.5rem+env(safe-area-inset-bottom))] max-md:[[data-mobile-keyboard=open]_&]:pb-3.5 has-data-[content-padding=false]:p-0 has-data-[content-padding=false]:pb-0 sm:p-5 sm:pb-[calc(4.75rem+env(safe-area-inset-bottom))] md:p-8 md:pb-8 md:has-data-[content-padding=false]:p-0 md:has-data-[content-padding=false]:pb-0">
        {children}
      </div>
      <MobileBottomNav />
    </>
  );
}
