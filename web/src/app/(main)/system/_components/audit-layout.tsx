import type { ReactNode } from "react";

import { Badge } from "@/components/ui/badge";

const statuses = {
  pending: { label: "待复核", dot: "bg-amber-500" },
  reviewing: { label: "复核中", dot: "bg-sky-500" },
  closed: { label: "已结案", dot: "bg-emerald-500" },
} as const;

export type AuditStatus = keyof typeof statuses;
export const auditStatuses = Object.keys(statuses) as AuditStatus[];

export function AuditStatusLabel({ status }: { status: AuditStatus }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs">
      <span aria-hidden="true" className={`size-1.5 shrink-0 rounded-full ${statuses[status].dot}`} />
      {statuses[status].label}
    </span>
  );
}

export function AuditHeader({ title, icon, children }: { title: string; icon: ReactNode; children?: ReactNode }) {
  return (
    <header className="flex flex-wrap items-center justify-between gap-3">
      <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
        <h1 className="flex items-center gap-2 font-semibold text-xl">
          <span aria-hidden="true" className="shrink-0 text-muted-foreground [&>svg]:size-5">
            {icon}
          </span>
          {title}
        </h1>
        <Badge variant="outline">前端演示</Badge>
      </div>
      {children}
    </header>
  );
}

export function AuditPanel({ title, action, children }: { title: string; action?: ReactNode; children: ReactNode }) {
  return (
    <section aria-label={title} className="min-w-0 rounded-lg border bg-card">
      <div className="flex min-h-12 flex-wrap items-center justify-between gap-2 border-b px-4 py-2">
        <h2 className="font-semibold text-sm">{title}</h2>
        {action}
      </div>
      {children}
    </section>
  );
}

export function AuditEmpty({ children }: { children: ReactNode }) {
  return <p className="px-4 py-9 text-center text-muted-foreground text-sm">{children}</p>;
}
