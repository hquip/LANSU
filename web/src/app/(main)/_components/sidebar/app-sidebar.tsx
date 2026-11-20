"use client";

import { Brand } from "@/components/brand";
import Link from "next/link";

import { useShallow } from "zustand/react/shallow";

import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
} from "@/components/ui/sidebar";
import { APP_CONFIG } from "@/config/app-config";
import { useCurrentUser } from "@/hooks/use-current-user";
import { sidebarItems } from "@/navigation/sidebar/sidebar-items";
import { usePreferencesStore } from "@/stores/preferences/preferences-provider";

import { NavMain } from "./nav-main";
import { NavUser } from "./nav-user";
import { SidebarSupportCard } from "./sidebar-support-card";


export function AppSidebar({ ...props }: React.ComponentProps<typeof Sidebar>) {
  const currentUser = useCurrentUser();
  const { sidebarVariant, sidebarCollapsible, isSynced } = usePreferencesStore(
    useShallow((s) => ({
      sidebarVariant: s.sidebarVariant,
      sidebarCollapsible: s.sidebarCollapsible,
      isSynced: s.isSynced,
    })),
  );

  const variant = isSynced ? sidebarVariant : props.variant;
  const collapsible = isSynced ? sidebarCollapsible : props.collapsible;

  return (
    <Sidebar {...props} variant={variant} collapsible={collapsible} className="lansu-sidebar">
      <SidebarHeader className="px-5 pt-7 pb-5">
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton asChild className="h-auto p-0 hover:bg-transparent active:bg-transparent">
              <Link prefetch={false} href="/dashboard">
                <span className="group-data-[collapsible=icon]:hidden"><Brand inverse /></span><span className="hidden group-data-[collapsible=icon]:block"><Brand compact inverse /></span>
              </Link>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarHeader>
      <SidebarContent className="px-3">
        <NavMain items={sidebarItems} />
        {/* <NavDocuments items={data.documents} /> */}
        {/* <NavSecondary items={data.navSecondary} className="mt-auto" /> */}
      </SidebarContent>
      <SidebarFooter className="px-4 pb-4">
 <div className="mb-3 rounded-xl border border-white/10 bg-white/[0.03] p-3 group-data-[collapsible=icon]:hidden"><p className="text-[10px] tracking-[0.15em] text-[#9cc8b6]">YOUR PRIVATE WORKSPACE</p><p className="mt-1.5 text-xs text-[#6c9f8c]">专注目标 · 保留每一步证据</p></div>
        <NavUser user={currentUser} />
      </SidebarFooter>
    </Sidebar>
  );
}
