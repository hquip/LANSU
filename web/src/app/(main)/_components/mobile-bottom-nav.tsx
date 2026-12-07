"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";

import { BugIcon, LayoutDashboardIcon, MenuIcon, MessageSquareIcon, TargetIcon } from "lucide-react";

import { useSidebar } from "@/components/ui/sidebar";
import { cn } from "@/lib/utils";

const MOBILE_NAV_ITEMS = [
  { title: "总览", url: "/dashboard", icon: LayoutDashboardIcon },
  { title: "对话", url: "/chat", icon: MessageSquareIcon },
  { title: "任务", url: "/function/tasks", icon: TargetIcon },
  { title: "发现", url: "/function/findings", icon: BugIcon },
] as const;

function normalizePath(p: string) {
  if (!p || p === "/") return "/";
  return p.replace(/\/+$/, "");
}

export function MobileBottomNav() {
  const pathname = usePathname();
  const router = useRouter();
  const { openMobile, setOpenMobile } = useSidebar();
  const [pendingUrl, setPendingUrl] = React.useState<string | null>(null);
  const currentPath = normalizePath(pathname);

  React.useEffect(() => {
    setPendingUrl(null);
  }, [currentPath]);

  const isActive = (url: string) => {
    const target = pendingUrl ? normalizePath(pendingUrl) : currentPath;
    const norm = normalizePath(url);
    return target === norm || target.startsWith(`${norm}/`);
  };

  return (
    <nav
      aria-label="移动端主导航"
      className="fixed inset-x-0 bottom-0 z-40 border-t border-border/80 bg-background/95 pb-[env(safe-area-inset-bottom)] shadow-[0_-4px_16px_rgba(16,38,30,0.06)] md:hidden"
    >
      <div className="grid h-14 grid-cols-5 items-center px-1">
        {MOBILE_NAV_ITEMS.map((item) => {
          const Icon = item.icon;
          const active = !openMobile && isActive(item.url);
          return (
            <Link
              key={item.url}
              href={item.url}
              prefetch={false}
              onTouchStart={() => router.prefetch(item.url)}
              onClick={() => {
                if (normalizePath(item.url) !== currentPath) {
                  setPendingUrl(item.url);
                }
                setOpenMobile(false);
              }}
              aria-current={active ? "page" : undefined}
              className={cn(
                "flex h-full flex-col items-center justify-center gap-0.5 rounded-lg text-[10px] font-medium transition-colors",
                active ? "text-primary" : "text-muted-foreground active:text-foreground",
              )}
            >
              <span
                className={cn(
                  "flex h-7 w-11 items-center justify-center rounded-full transition-colors",
                  active && "bg-primary/12",
                )}
              >
                <Icon className="size-[18px]" strokeWidth={active ? 2.2 : 1.8} />
              </span>
              <span className="leading-none">{item.title}</span>
            </Link>
          );
        })}
        <button
          type="button"
          onClick={() => setOpenMobile(!openMobile)}
          aria-expanded={openMobile}
          aria-label="打开完整菜单"
          className={cn(
            "flex h-full flex-col items-center justify-center gap-0.5 rounded-lg text-[10px] font-medium transition-colors",
            openMobile ? "text-primary" : "text-muted-foreground active:text-foreground",
          )}
        >
          <span
            className={cn(
              "flex h-7 w-11 items-center justify-center rounded-full transition-colors",
              openMobile && "bg-primary/12",
            )}
          >
            <MenuIcon className="size-[18px]" strokeWidth={openMobile ? 2.2 : 1.8} />
          </span>
          <span className="leading-none">更多</span>
        </button>
      </div>
    </nav>
  );
}
