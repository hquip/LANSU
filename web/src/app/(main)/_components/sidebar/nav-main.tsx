"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";

import { ChevronRight, Loader2Icon } from "lucide-react";
import { api } from "@/lib/api";

import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarMenuSub,
  SidebarMenuSubButton,
  SidebarMenuSubItem,
  useSidebar,
} from "@/components/ui/sidebar";
import { cn } from "@/lib/utils";
import type {
  NavBadge,
  NavGroup,
  NavMainItem,
  NavMainLinkItem,
  NavMainParentItem,
} from "@/navigation/sidebar/sidebar-items";

interface NavMainProps {
  readonly items: readonly NavGroup[];
}
interface NavItemProps {
  readonly item: NavMainItem;
  readonly isItemActive: (item: NavMainItem) => boolean;
  readonly isItemPending: (url: string) => boolean;
  readonly isSubItemActive: (url: string) => boolean;
  readonly isSubmenuOpen: (item: NavMainParentItem) => boolean;
  readonly onPrefetch: (url: string) => void;
  readonly onNavigateStart: (url: string, e: React.MouseEvent<HTMLAnchorElement>) => void;
}

interface NavLinkItemProps {
  readonly item: NavMainLinkItem;
  readonly isActive: boolean;
  readonly isPending: boolean;
  readonly showIconFallback: boolean;
  readonly onPrefetch: (url: string) => void;
  readonly onNavigateStart: (url: string, e: React.MouseEvent<HTMLAnchorElement>) => void;
}

interface NavLinkIconProps {
  readonly item: NavMainLinkItem;
  readonly showFallback: boolean;
}

interface NavDropdownItemProps {
  readonly item: NavMainParentItem;
  readonly isActive: boolean;
  readonly isSubItemActive: (url: string) => boolean;
  readonly onPrefetch: (url: string) => void;
  readonly onNavigateStart: (url: string, e: React.MouseEvent<HTMLAnchorElement>) => void;
}

interface NavCollapsibleItemProps {
  readonly item: NavMainParentItem;
  readonly isActive: boolean;
  readonly defaultOpen: boolean;
  readonly isSubItemActive: (url: string) => boolean;
  readonly onPrefetch: (url: string) => void;
  readonly onNavigateStart: (url: string, e: React.MouseEvent<HTMLAnchorElement>) => void;
}

const prefetchedUrls = new Set<string>();

function normalizeRoutePath(value: string): string {
  const trimmed = value.replace(/\/+$/, "");
  return trimmed || "/";
}

function isPlainLeftClick(e: React.MouseEvent<HTMLAnchorElement>): boolean {
  return e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey;
}

function CollapsedIconFallback({ title }: { title: string }) {
  return (
    <span className="flex size-4 shrink-0 items-center justify-center rounded-xs font-medium text-[10px] outline">
      {title.slice(0, 1)}
    </span>
  );
}

function hasSubItems(item: NavMainItem): item is NavMainParentItem {
  return Boolean(item.subItems?.length);
}

export function NavMain({ items }: NavMainProps) {
  const router = useRouter();
  const { isMobile, setOpenMobile } = useSidebar();
  const rawPath = usePathname();
  // 路由段含中文，pathname 可能是百分号编码；静态导出带尾斜杠，统一归一化后再比较。
  const path = React.useMemo(() => {
    try {
      return normalizeRoutePath(decodeURIComponent(rawPath));
    } catch {
      return normalizeRoutePath(rawPath);
    }
  }, [rawPath]);

  const [pendingUrl, setPendingUrl] = React.useState<string | null>(null);

  React.useEffect(() => {
    setPendingUrl(null);
  }, [path]);

  React.useEffect(() => {
    if (!pendingUrl) return;
    const t = setTimeout(() => setPendingUrl(null), 5000);
    return () => clearTimeout(t);
  }, [pendingUrl]);

  const activePath = pendingUrl ?? path;

  const onPrefetch = React.useCallback(
    (url: string) => {
      const target = normalizeRoutePath(url);
      if (target === path || prefetchedUrls.has(target)) return;
      prefetchedUrls.add(target);
      try {
        router.prefetch(url);
      } catch {
        /* ignore transient prefetch errors */
      }
    },
    [path, router],
  );

  const onNavigateStart = React.useCallback(
    (url: string, e: React.MouseEvent<HTMLAnchorElement>) => {
      if (!isPlainLeftClick(e)) return;
      if (isMobile) setOpenMobile(false);
      const target = normalizeRoutePath(url);
      if (target !== path) setPendingUrl(target);
    },
    [isMobile, path, setOpenMobile],
  );

  const matchesRoute = (targetUrl: string) => {
    const target = normalizeRoutePath(targetUrl);
    return activePath === target || (target !== "/" && activePath.startsWith(`${target}/`));
  };

  const isItemActive = (item: NavMainItem) => {
    if (hasSubItems(item)) {
      return item.subItems.some((sub) => matchesRoute(sub.url));
    }
    return matchesRoute(item.url);
  };

  const isItemPending = (url: string) => pendingUrl !== null && pendingUrl === normalizeRoutePath(url);

  const isSubItemActive = (url: string) => matchesRoute(url);

  const isSubmenuOpen = (item: NavMainParentItem) => {
    return item.subItems.some((sub) => matchesRoute(sub.url));
  };

  return (
    <>
      {items.map((group) => (
        <SidebarGroup key={group.id}>
          {group.label && (
            <SidebarGroupLabel className="group-data-[collapsible=icon]:pointer-events-none">
              {group.label}
            </SidebarGroupLabel>
          )}
          <SidebarGroupContent>
            <SidebarMenu>
              {group.items.map((item) => (
                <NavItem
                  key={item.id}
                  item={item}
                  isItemActive={isItemActive}
                  isItemPending={isItemPending}
                  isSubItemActive={isSubItemActive}
                  isSubmenuOpen={isSubmenuOpen}
                  onPrefetch={onPrefetch}
                  onNavigateStart={onNavigateStart}
                />
              ))}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
      ))}
    </>
  );
}

function NavItem({
  item,
  isItemActive,
  isItemPending,
  isSubItemActive,
  isSubmenuOpen,
  onPrefetch,
  onNavigateStart,
}: NavItemProps) {
  const { state, isMobile } = useSidebar();
  const isCollapsedDesktop = state === "collapsed" && !isMobile;

  if (!hasSubItems(item)) {
    return (
      <NavLinkItem
        item={item}
        isActive={isItemActive(item)}
        isPending={isItemPending(item.url)}
        showIconFallback={isCollapsedDesktop}
        onPrefetch={onPrefetch}
        onNavigateStart={onNavigateStart}
      />
    );
  }

  if (isCollapsedDesktop) {
    return (
      <NavDropdownItem
        item={item}
        isActive={isItemActive(item)}
        isSubItemActive={isSubItemActive}
        onPrefetch={onPrefetch}
        onNavigateStart={onNavigateStart}
      />
    );
  }

  return (
    <NavCollapsibleItem
      item={item}
      isActive={isItemActive(item)}
      defaultOpen={isSubmenuOpen(item)}
      isSubItemActive={isSubItemActive}
      onPrefetch={onPrefetch}
      onNavigateStart={onNavigateStart}
    />
  );
}

// InterceptPendingBadge polls /api/intercept/pending every 10 s (paused while hidden)
// and shows a badge when there are unresolved approval requests.
function InterceptPendingBadge() {
  const [count, setCount] = React.useState(0);
  React.useEffect(() => {
    let live = true;
    let loading = false;
    async function poll() {
      if (loading || document.hidden) return;
      loading = true;
      try {
        const list = await api.interceptPending();
        if (live) setCount(list.length);
      } catch { /* ignore */ }
      finally { loading = false; }
    }
    void poll();
    const t = setInterval(poll, 10000);
    const onVisibility = () => { if (!document.hidden) void poll(); };
    document.addEventListener("visibilitychange", onVisibility);
    return () => { live = false; clearInterval(t); document.removeEventListener("visibilitychange", onVisibility); };
  }, []);
  if (count === 0) return null;
  return (
    <SidebarMenuBadge className="flex h-4.5 min-w-[18px] items-center justify-center rounded-full bg-amber-500 px-1 text-[10px] font-semibold leading-none text-white shadow-sm ring-1 ring-amber-400/40">
      {count > 99 ? "99+" : count}
    </SidebarMenuBadge>
  );
}

function NavLinkItem({ item, isActive, isPending, showIconFallback, onPrefetch, onNavigateStart }: NavLinkItemProps) {
  return (
    <SidebarMenuItem>
      <SidebarMenuButton asChild aria-disabled={item.disabled} tooltip={item.title} isActive={isActive}>
        <Link
          prefetch={false}
          href={item.url}
          target={item.newTab ? "_blank" : undefined}
          rel={item.newTab ? "noreferrer" : undefined}
          onMouseEnter={() => {
            if (!item.newTab && !item.disabled) onPrefetch(item.url);
          }}
          onFocus={() => {
            if (!item.newTab && !item.disabled) onPrefetch(item.url);
          }}
          onClick={(e) => {
            if (!item.newTab && !item.disabled) onNavigateStart(item.url, e);
          }}
        >
          {isPending ? <Loader2Icon className="animate-spin" /> : <NavLinkIcon item={item} showFallback={showIconFallback} />}
          <span>{item.title}</span>
        </Link>
      </SidebarMenuButton>
      {item.id === "approvals" ? <InterceptPendingBadge /> : <NavItemBadge badge={item.badge} />}
    </SidebarMenuItem>
  );
}

function NavLinkIcon({ item, showFallback }: NavLinkIconProps) {
  const Icon = item.icon;

  if (Icon) {
    return <Icon />;
  }

  if (showFallback) {
    return <CollapsedIconFallback title={item.title} />;
  }

  return null;
}

function NavDropdownItem({ item, isActive, isSubItemActive, onPrefetch, onNavigateStart }: NavDropdownItemProps) {
  const Icon = item.icon;

  return (
    <SidebarMenuItem>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <SidebarMenuButton tooltip={item.title} isActive={isActive} disabled={item.disabled}>
            {Icon ? <Icon /> : <CollapsedIconFallback title={item.title} />}
            <span>{item.title}</span>
          </SidebarMenuButton>
        </DropdownMenuTrigger>

        <DropdownMenuContent side="right" align="start" sideOffset={12} className="w-48">
          <DropdownMenuGroup>
            {item.subItems.map((subItem) => {
              const SubIcon = subItem.icon;

              return (
                <DropdownMenuItem key={subItem.id} asChild disabled={subItem.disabled}>
                  <Link
                    prefetch={false}
                    href={subItem.url}
                    target={subItem.newTab ? "_blank" : undefined}
                    rel={subItem.newTab ? "noreferrer" : undefined}
                    aria-current={isSubItemActive(subItem.url) ? "page" : undefined}
                    className="flex items-center gap-2"
                    onMouseEnter={() => {
                      if (!subItem.newTab && !subItem.disabled) onPrefetch(subItem.url);
                    }}
                    onClick={(e) => {
                      if (!subItem.newTab && !subItem.disabled) onNavigateStart(subItem.url, e);
                    }}
                  >
                    {SubIcon && <SubIcon />}
                    <span>{subItem.title}</span>
                  </Link>
                </DropdownMenuItem>
              );
            })}
          </DropdownMenuGroup>
        </DropdownMenuContent>
      </DropdownMenu>
    </SidebarMenuItem>
  );
}

function NavCollapsibleItem({
  item,
  isActive,
  defaultOpen,
  isSubItemActive,
  onPrefetch,
  onNavigateStart,
}: NavCollapsibleItemProps) {
  const Icon = item.icon;

  return (
    <Collapsible asChild defaultOpen={defaultOpen} className="group/collapsible">
      <SidebarMenuItem>
        <CollapsibleTrigger asChild>
          <SidebarMenuButton tooltip={item.title} isActive={isActive} disabled={item.disabled}>
            {Icon && <Icon />}
            <span>{item.title}</span>
            <ChevronRight className="ml-auto transition-transform duration-200 group-data-[state=open]/collapsible:rotate-90" />
          </SidebarMenuButton>
        </CollapsibleTrigger>
        <NavItemBadge badge={item.badge} />

        <CollapsibleContent>
          <SidebarMenuSub>
            {item.subItems.map((subItem) => {
              const SubIcon = subItem.icon;

              return (
                <SidebarMenuSubItem key={subItem.id}>
                  <SidebarMenuSubButton
                    asChild
                    aria-disabled={subItem.disabled}
                    isActive={isSubItemActive(subItem.url)}
                  >
                    <Link
                      prefetch={false}
                      href={subItem.url}
                      target={subItem.newTab ? "_blank" : undefined}
                      rel={subItem.newTab ? "noreferrer" : undefined}
                      onMouseEnter={() => {
                        if (!subItem.newTab && !subItem.disabled) onPrefetch(subItem.url);
                      }}
                      onClick={(e) => {
                        if (!subItem.newTab && !subItem.disabled) onNavigateStart(subItem.url, e);
                      }}
                    >
                      {SubIcon && <SubIcon />}
                      <span>{subItem.title}</span>
                    </Link>
                  </SidebarMenuSubButton>
                </SidebarMenuSubItem>
              );
            })}
          </SidebarMenuSub>
        </CollapsibleContent>
      </SidebarMenuItem>
    </Collapsible>
  );
}

function NavItemBadge({ badge }: { badge?: NavBadge }) {
  if (!badge) {
    return null;
  }

  return (
    <SidebarMenuBadge
      className={cn(
        "rounded-sm border capitalize",
        badge === "new" &&
          "border-green-600 text-green-600 peer-hover/menu-button:text-green-600 peer-data-active/menu-button:text-green-600",
        (badge === "soon" || badge === "local") && "border-muted-foreground text-muted-foreground",
      )}
    >
      {badge === "local" ? "本地" : badge}
    </SidebarMenuBadge>
  );
}
