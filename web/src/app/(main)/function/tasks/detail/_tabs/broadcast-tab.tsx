"use client";

import * as React from "react";

import {
  ArrowDownIcon,
  ArrowUpIcon,
  ArrowUpToLineIcon,
  BugIcon,
  CalendarIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  CompassIcon,
  FlagIcon,
  FlaskConicalIcon,
  LayersIcon,
  LightbulbIcon,
  type LucideIcon,
  PauseIcon,
  PlayIcon,
  SearchIcon,
  TargetIcon,
} from "lucide-react";

import { StatusBadge } from "@/components/status-badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardFooter } from "@/components/ui/card";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import { type Tone, toneClasses, toneDot } from "@/lib/status";
import { taskAssetTypeLabel } from "@/lib/task-assets";
import type { Edge, ExploreKind, FindingAsset, NewAssetType, TaskNode } from "@/lib/types";
import { cn } from "@/lib/utils";

const PAGE_SIZES = [20, 50, 100];
const POLL_MS = 8000;

type KindMeta = { label: string; icon: LucideIcon; dot: string; chip: string; border: string };

const KIND_META: Record<string, KindMeta> = {
  begin: {
    label: "起点",
    icon: FlagIcon,
    dot: "bg-slate-600",
    chip: "bg-slate-500/12 text-slate-700 dark:text-slate-300",
    border: "border-l-slate-500",
  },
  task: {
    label: "根任务",
    icon: FlagIcon,
    dot: "bg-slate-600",
    chip: "bg-slate-500/12 text-slate-700 dark:text-slate-300",
    border: "border-l-slate-500",
  },
  goal: {
    label: "目标",
    icon: TargetIcon,
    dot: "bg-emerald-500",
    chip: "bg-emerald-500/12 text-emerald-700 dark:text-emerald-400",
    border: "border-l-emerald-500",
  },
  intent: {
    label: "意图",
    icon: CompassIcon,
    dot: "bg-blue-500",
    chip: "bg-blue-500/12 text-blue-700 dark:text-blue-400",
    border: "border-l-blue-500",
  },
  fact: {
    label: "事实",
    icon: FlaskConicalIcon,
    dot: "bg-amber-500",
    chip: "bg-amber-500/12 text-amber-700 dark:text-amber-400",
    border: "border-l-amber-400",
  },
  finding: {
    label: "漏洞",
    icon: BugIcon,
    dot: "bg-rose-500",
    chip: "bg-rose-500/15 text-rose-700 dark:text-rose-400",
    border: "border-l-rose-500",
  },
  hint: {
    label: "提示",
    icon: LightbulbIcon,
    dot: "bg-violet-500",
    chip: "bg-violet-500/12 text-violet-700 dark:text-violet-400",
    border: "border-l-violet-500",
  },
  digest: {
    label: "压缩",
    icon: LayersIcon,
    dot: "bg-teal-500",
    chip: "bg-teal-500/12 text-teal-700 dark:text-teal-400",
    border: "border-l-teal-500",
  },
};

const FILTER_KINDS: ExploreKind[] = ["goal", "intent", "fact", "finding", "hint", "digest"];

const REL_LABEL: Record<string, string> = {
  spawns: "派生",
  derived_from: "推演",
  yields: "产出",
  proves: "证明",
  covers: "压缩",
};

const STATE_META: Record<string, Record<string, { label: string; tone: Tone }>> = {
  fact: {
    origin: { label: "起点", tone: "slate" },
    confirmed: { label: "已确认", tone: "green" },
    dismissed: { label: "已否定", tone: "slate" },
  },
  finding: {
    confirmed: { label: "已确认", tone: "red" },
    candidate: { label: "待核验", tone: "amber" },
    dismissed: { label: "已排除", tone: "slate" },
  },
  hint: {
    active: { label: "待采纳", tone: "violet" },
    consumed: { label: "已采纳", tone: "slate" },
  },
  digest: {
    active: { label: "生效中", tone: "green" },
    superseded: { label: "已替代", tone: "slate" },
  },
};

function viewKind(n: TaskNode): string {
  return n.type === "fact" && n.state === "origin" ? "begin" : n.type;
}

const SUMMARY_FIELDS: Record<string, string[]> = {
  begin: ["summary", "description"],
  task: ["summary", "description"],
  goal: ["text"],
  intent: ["summary"],
  fact: ["summary"],
  finding: ["name", "summary"],
  hint: ["text", "summary"],
  digest: ["body", "summary"],
};

function summaryOf(n: TaskNode): string {
  const raw = n.payload ?? "";
  if (!raw.trim()) return "";
  for (const field of SUMMARY_FIELDS[viewKind(n)] ?? []) {
    try {
      const obj: unknown = JSON.parse(raw);
      if (obj && typeof obj === "object") {
        const v = (obj as Record<string, unknown>)[field];
        if (typeof v === "string" && v.trim()) return v;
      }
    } catch {
      return raw;
    }
  }
  return raw;
}

// splitSummary extracts leading 【tag · headline】 into structured title + body so
// timeline cards read cleanly instead of dumping dense prompt blocks.
function splitSummary(raw: string): { tag?: string; title: string; detail: string } {
  const s = raw.replace(/\s+/g, " ").trim();
  if (!s) return { title: "", detail: "" };
  const m = s.match(/^【([^】]{2,72})】\s*(.*)$/);
  if (m) {
    const bracket = m[1].trim();
    const rest = m[2].trim();
    const parts = bracket.split(/[·｜|]/).map((p) => p.trim()).filter(Boolean);
    if (parts.length >= 2 && parts[0].length <= 6) {
      return { tag: parts[0], title: parts.slice(1).join(" · "), detail: rest };
    }
    return { title: bracket, detail: rest };
  }
  const punc = s.search(/[：:；;。]/);
  if (punc >= 8 && punc <= 48) {
    return { title: s.slice(0, punc).trim(), detail: s.slice(punc + 1).trim() };
  }
  return { title: s, detail: "" };
}

function prettyPayload(raw?: string): string {
  if (!raw?.trim()) return "（无 payload）";
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

function relTime(ts: number, now: number): string {
  if (!now || !ts) return "";
  const sec = Math.max(0, (now - ts) / 1000);
  if (sec < 60) return "刚刚";
  if (sec < 3600) return `${Math.floor(sec / 60)} 分钟前`;
  if (sec < 86400) return `${Math.floor(sec / 3600)} 小时前`;
  return `${Math.floor(sec / 86400)} 天前`;
}

const dayFmt = new Intl.DateTimeFormat("zh-CN", { month: "long", day: "numeric", weekday: "short" });
const clockFmt = new Intl.DateTimeFormat("zh-CN", {
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
});

function NodeStateBadge({ node }: { node: TaskNode }) {
  if (node.type === "goal") return <StatusBadge domain="goal" value={node.state} dot />;
  if (node.type === "intent") return <StatusBadge domain="intent" value={node.state} dot />;
  const meta = STATE_META[node.type]?.[node.state];
  if (!meta) return null;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap",
        toneClasses[meta.tone],
      )}
    >
      <span className={cn("size-1.5 rounded-full", toneDot[meta.tone])} />
      {meta.label}
    </span>
  );
}

function KindChip({ kind }: { kind: string }) {
  const meta = KIND_META[kind] ?? KIND_META.fact;
  const Icon = meta.icon;
  return (
    <span className={cn("inline-flex items-center gap-1 rounded-md px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap", meta.chip)}>
      <Icon className="size-3" />
      {meta.label}
    </span>
  );
}

function AssetList({ assets, dense = false }: { assets: FindingAsset[]; dense?: boolean }) {
  if (assets.length === 0) return null;
  return (
    <div>
      <div className="mb-1.5 text-xs font-medium text-muted-foreground">涉及资产 · {assets.length}</div>
      <ul className="flex flex-wrap gap-1.5">
        {assets.map((a) => {
          const typeLabel =
            (taskAssetTypeLabel as (t: NewAssetType) => string | undefined)(a.type as NewAssetType) || a.type;
          return (
            <li
              key={a.id}
              className={cn(
                "inline-flex max-w-full items-center gap-1.5 rounded-lg border bg-background px-2 py-0.5",
                dense && "text-xs",
              )}
              title={`${typeLabel} · ${a.label}`}
            >
              <span className="shrink-0 rounded bg-muted px-1 text-[10px] text-muted-foreground">{typeLabel}</span>
              <code className="truncate font-mono text-xs">{a.label}</code>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function RelatedNodeCard({ node, assets }: { node: TaskNode; assets: FindingAsset[] }) {
  const kind = viewKind(node);
  const meta = KIND_META[kind] ?? KIND_META.fact;
  const ts = Date.parse(node.ts);
  const summary = summaryOf(node);
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-1.5">
        <KindChip kind={kind} />
        <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">#{node.id}</code>
        <NodeStateBadge node={node} />
        {node.priority > 0 && (kind === "goal" || kind === "intent") && (
          <span className="rounded bg-muted px-1.5 py-0.5 text-xs text-muted-foreground">P{node.priority}</span>
        )}
      </div>
      <div className="flex flex-wrap gap-x-3 gap-y-0.5 text-xs text-muted-foreground">
        <span>类型 {meta.label}</span>
        <span>来源 {node.origin || "system"}</span>
        <span>{Number.isNaN(ts) ? node.ts : new Date(ts).toLocaleString("zh-CN")}</span>
      </div>
      <p className="line-clamp-4 text-xs leading-relaxed break-words">{summary || "（无摘要）"}</p>
      <AssetList assets={assets} dense />
    </div>
  );
}

function RelatedList({
  title,
  rows,
  refs,
  assets,
}: {
  title: string;
  rows: Array<{ rel: string; id: string }>;
  refs: Record<string, TaskNode>;
  assets: Record<string, FindingAsset[]>;
}) {
  if (rows.length === 0) return null;
  return (
    <div className="min-w-0 flex-1 rounded-xl border bg-background/70 p-3">
      <div className="mb-2 text-xs font-medium text-muted-foreground">
        {title}（{rows.length}）
      </div>
      <ul className="flex max-h-48 flex-col gap-1.5 overflow-y-auto pr-1">
        {rows.map((row) => {
          const node = refs[row.id];
          return (
            <li key={`${row.rel}-${row.id}`} className="flex min-w-0 items-center gap-2 text-xs">
              <span className="shrink-0 rounded bg-muted px-1.5 py-0.5 text-[10.5px] text-muted-foreground">
                {REL_LABEL[row.rel] ?? row.rel}
              </span>
              {node ? (
                <Popover>
                  <PopoverTrigger asChild>
                    <button
                      type="button"
                      className="flex min-w-0 cursor-pointer items-center gap-1.5 text-left hover:underline"
                    >
                      <KindChip kind={viewKind(node)} />
                      <code className="text-muted-foreground shrink-0 font-mono text-[10.5px]">#{node.id}</code>
                      <span className="truncate">{summaryOf(node) || `节点 #${node.id}`}</span>
                    </button>
                  </PopoverTrigger>
                  <PopoverContent align="start" className="w-[min(24rem,calc(100vw-2rem))]">
                    <RelatedNodeCard node={node} assets={assets[node.id] ?? []} />
                  </PopoverContent>
                </Popover>
              ) : (
                <span className="text-muted-foreground">节点 #{row.id}</span>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function BroadcastRow({
  node,
  edges,
  refs,
  assets,
  now,
  fresh,
}: {
  node: TaskNode;
  edges: Edge[];
  refs: Record<string, TaskNode>;
  assets: Record<string, FindingAsset[]>;
  now: number;
  fresh: boolean;
}) {
  const [open, setOpen] = React.useState(false);
  const kind = viewKind(node);
  const meta = KIND_META[kind] ?? KIND_META.fact;
  const Icon = meta.icon;
  const ts = Date.parse(node.ts);
  const rawSummary = summaryOf(node);
  const { tag, title, detail } = splitSummary(rawSummary);
  const upstream = edges.filter((e) => e.dst === node.id).map((e) => ({ rel: e.rel, id: e.src }));
  const downstream = edges.filter((e) => e.src === node.id).map((e) => ({ rel: e.rel, id: e.dst }));

  return (
    <div className="relative grid grid-cols-1 gap-x-2.5 sm:grid-cols-[4.5rem_2rem_minmax(0,1fr)]">
      {/* 时间列 */}
      <div className="hidden py-3.5 text-right text-xs text-muted-foreground tabular-nums sm:block">
        <div className="font-medium text-foreground/80">{Number.isNaN(ts) ? "--:--:--" : clockFmt.format(ts)}</div>
        <div className="mt-0.5 text-[10.5px] opacity-75">{relTime(ts, now)}</div>
      </div>

      {/* 时间轴 */}
      <div className="relative hidden justify-center sm:flex">
        <span className="absolute inset-y-0 w-px bg-border/80" />
        <span
          className={cn(
            "relative mt-3.5 flex size-6 items-center justify-center rounded-full text-white shadow-xs ring-4 ring-background",
            meta.dot,
          )}
        >
          <Icon className="size-3" />
        </span>
      </div>

      {/* 卡片列 */}
      <div className="min-w-0 py-1.5 sm:py-2">
        <div
          className={cn(
            "overflow-hidden rounded-xl border border-l-[3px] bg-card transition-all hover:shadow-xs",
            meta.border,
            fresh && "ring-1 ring-primary/30 bg-primary/[0.03]",
          )}
        >
          <button
            type="button"
            onClick={() => setOpen((v) => !v)}
            className="flex w-full min-w-0 items-start gap-2.5 p-3 text-left"
          >
            <ChevronRightIcon
              className={cn("mt-0.5 size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")}
            />
            <div className="min-w-0 flex-1">
              <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                <KindChip kind={kind} />
                <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] text-muted-foreground">
                  #{node.id}
                </code>
                <span className="text-[10.5px] text-muted-foreground tabular-nums sm:hidden">
                  {Number.isNaN(ts) ? "--:--:--" : clockFmt.format(ts)}
                </span>
                <NodeStateBadge node={node} />
                {node.priority > 0 && (kind === "goal" || kind === "intent") && (
                  <span
                    className={cn(
                      "rounded px-1.5 py-0.5 text-[10.5px] font-semibold tabular-nums",
                      toneClasses[node.priority >= 8 ? "red" : node.priority >= 5 ? "amber" : "slate"],
                    )}
                  >
                    P{node.priority}
                  </span>
                )}
                {tag && (
                  <span className="rounded bg-muted/80 px-1.5 py-0.5 text-[10.5px] font-medium text-foreground/80">
                    {tag}
                  </span>
                )}
                {fresh && (
                  <span className="rounded-full bg-primary px-2 py-0.5 text-[10px] font-semibold text-primary-foreground">
                    新
                  </span>
                )}
                <div className="ml-auto flex shrink-0 items-center gap-2 text-[11px] text-muted-foreground">
                  {upstream.length > 0 && <span className="tabular-nums">↑{upstream.length}</span>}
                  {downstream.length > 0 && <span className="tabular-nums">↓{downstream.length}</span>}
                  <span className="font-mono">{node.origin || "system"}</span>
                </div>
              </div>

              <div className={cn("mt-1.5 text-[13.5px] font-medium leading-snug text-foreground", !open && "line-clamp-1")}>
                {title || `节点 #${node.id}`}
              </div>

              {detail && !open && (
                <p className="text-muted-foreground mt-0.5 line-clamp-2 text-xs leading-relaxed">{detail}</p>
              )}
            </div>
          </button>

          {open && (
            <div className="flex flex-col gap-3 border-t bg-muted/20 p-3.5">
              {rawSummary && (
                <div className="rounded-lg border bg-background p-3 text-xs leading-relaxed break-words whitespace-pre-wrap">
                  {rawSummary}
                </div>
              )}

              {node.state === "deleted" && node.delete_reason && (
                <div className="rounded-lg border border-destructive/30 bg-destructive/5 px-3 py-2 text-xs">
                  <span className="font-medium text-destructive">删除原因</span>
                  <span className="ml-2 break-words text-muted-foreground">{node.delete_reason}</span>
                </div>
              )}

              <AssetList assets={assets[node.id] ?? []} />

              {(upstream.length > 0 || downstream.length > 0) && (
                <div className="flex flex-col gap-3 sm:flex-row">
                  <RelatedList title="上游 · 推演依据" rows={upstream} refs={refs} assets={assets} />
                  <RelatedList title="下游 · 产生结果" rows={downstream} refs={refs} assets={assets} />
                </div>
              )}

              <details className="group">
                <summary className="text-muted-foreground hover:text-foreground cursor-pointer text-xs font-medium select-none">
                  查看原始 JSON 载荷
                </summary>
                <pre className="mt-2 max-h-64 overflow-auto rounded-lg border bg-background p-3 font-mono text-[11px] leading-relaxed whitespace-pre-wrap">
                  {prettyPayload(node.payload)}
                </pre>
              </details>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export function BroadcastTab({ taskId }: { taskId: string }) {
  const [kinds, setKinds] = React.useState<ExploreKind[]>([]);
  const [queryInput, setQueryInput] = React.useState("");
  const [query, setQuery] = React.useState("");
  const [order, setOrder] = React.useState<"asc" | "desc">("desc");
  const [page, setPage] = React.useState(1);
  const [size, setSize] = React.useState(20);
  const [live, setLive] = React.useState(true);

  const [items, setItems] = React.useState<TaskNode[]>([]);
  const [edges, setEdges] = React.useState<Edge[]>([]);
  const [refs, setRefs] = React.useState<Record<string, TaskNode>>({});
  const [assets, setAssets] = React.useState<Record<string, FindingAsset[]>>({});
  const [total, setTotal] = React.useState(0);
  const [loaded, setLoaded] = React.useState(false);
  const [freshIDs, setFreshIDs] = React.useState<Set<string>>(new Set());
  const [pending, setPending] = React.useState(0);
  const [now, setNow] = React.useState(0);

  const seenRef = React.useRef<Set<string>>(new Set());
  const baselineRef = React.useRef<number | null>(null);
  const streamRef = React.useRef("");
  const atLive = page === 1 && order === "desc";

  React.useEffect(() => {
    setNow(Date.now());
    const t = setInterval(() => setNow(Date.now()), 30000);
    return () => clearInterval(t);
  }, []);

  React.useEffect(() => {
    const t = setTimeout(() => {
      setQuery(queryInput);
      setPage(1);
    }, 300);
    return () => clearTimeout(t);
  }, [queryInput]);

  React.useEffect(() => {
    let alive = true;
    let rendered = false;
    const stream = `${taskId}|${kinds.join(",")}|${query}|${order}`;
    if (streamRef.current !== stream) {
      streamRef.current = stream;
      seenRef.current = new Set();
      baselineRef.current = null;
      setPending(0);
    }
    const load = () =>
      api
        .explorationNodes(taskId, { page, size, kinds, q: query, order })
        .then((r) => {
          if (!alive) return;
          if (atLive || !rendered) {
            rendered = true;
            setItems(r.items);
            setEdges(r.edges);
            setRefs(r.refs);
            setAssets(r.assets);
          }
          setTotal(r.total);
          if (atLive) {
            const seen = seenRef.current;
            setFreshIDs(seen.size === 0 ? new Set() : new Set(r.items.filter((n) => !seen.has(n.id)).map((n) => n.id)));
            seenRef.current = new Set(r.items.map((n) => n.id));
            baselineRef.current = r.total;
            setPending(0);
          } else {
            const base = baselineRef.current;
            setPending(base === null ? 0 : Math.max(0, r.total - base));
          }
          setLoaded(true);
        })
        .catch(() => {
          /* keep last good page */
        });
    void load();
    if (!live) {
      return () => {
        alive = false;
      };
    }
    const timer = setInterval(load, POLL_MS);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [taskId, page, size, kinds, query, order, live, atLive]);

  const toggleKind = (kind: ExploreKind) => {
    setKinds((cur) => (cur.includes(kind) ? cur.filter((k) => k !== kind) : [...cur, kind]));
    setPage(1);
  };

  const backToLive = () => {
    setPage(1);
    setOrder("desc");
    setPending(0);
  };

  const nodeIndex = React.useMemo(() => {
    const idx: Record<string, TaskNode> = { ...refs };
    for (const n of items) idx[n.id] = n;
    return idx;
  }, [refs, items]);

  const pageCount = Math.max(1, Math.ceil(total / size));
  const start = total === 0 ? 0 : (page - 1) * size + 1;
  const end = (page - 1) * size + items.length;

  React.useEffect(() => {
    if (page > pageCount) setPage(pageCount);
  }, [page, pageCount]);

  const groups: Array<{ day: string; rows: TaskNode[] }> = [];
  for (const node of items) {
    const ts = Date.parse(node.ts);
    const day = Number.isNaN(ts) ? "未知日期" : dayFmt.format(ts);
    const last = groups[groups.length - 1];
    if (last && last.day === day) last.rows.push(node);
    else groups.push({ day, rows: [node] });
  }

  return (
    <Card className="overflow-hidden py-0 shadow-xs">
      {/* 顶部工具栏 */}
      <div className="flex flex-wrap items-center gap-2 border-b bg-muted/20 px-4 py-3">
        <div className="relative w-full sm:w-64">
          <SearchIcon className="absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={queryInput}
            onChange={(e) => setQueryInput(e.target.value)}
            placeholder="搜索标题 / 来源 / #ID…"
            className="h-8 rounded-lg bg-background pl-8 text-base md:text-xs"
            aria-label="搜索播报"
          />
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {FILTER_KINDS.map((kind) => {
            const meta = KIND_META[kind];
            const active = kinds.includes(kind);
            return (
              <button
                key={kind}
                type="button"
                onClick={() => toggleKind(kind)}
                aria-pressed={active}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium transition-all",
                  active
                    ? cn(meta.chip, "border-current/25 shadow-2xs")
                    : "border-border/70 bg-background text-muted-foreground hover:bg-accent hover:text-foreground",
                )}
              >
                <span className={cn("size-1.5 rounded-full", meta.dot)} />
                {meta.label}
              </button>
            );
          })}
          {kinds.length > 0 && (
            <Button
              variant="ghost"
              size="sm"
              className="h-7 px-2 text-xs"
              onClick={() => {
                setKinds([]);
                setPage(1);
              }}
            >
              重置筛选
            </Button>
          )}
        </div>
        <div className="ml-auto flex items-center gap-2">
          <span className="text-muted-foreground hidden text-xs tabular-nums md:inline">共 {total} 条动态</span>
          <Button
            variant="outline"
            size="sm"
            className="h-8 rounded-lg text-xs"
            onClick={() => {
              setOrder((o) => (o === "desc" ? "asc" : "desc"));
              setPage(1);
            }}
          >
            {order === "desc" ? <ArrowDownIcon /> : <ArrowUpIcon />}
            {order === "desc" ? "最新在前" : "最早在前"}
          </Button>
          <Button
            variant={live ? "outline" : "secondary"}
            size="sm"
            className="h-8 rounded-lg text-xs"
            onClick={() => setLive((v) => !v)}
          >
            {live ? <PauseIcon /> : <PlayIcon />}
            {live ? "实时播报" : "已暂停"}
          </Button>
        </div>
      </div>

      {!atLive && pending > 0 && (
        <button
          type="button"
          onClick={backToLive}
          className="flex w-full items-center justify-center gap-1.5 border-b bg-primary/10 py-1.5 text-xs font-medium text-primary hover:bg-primary/15"
        >
          <ArrowUpToLineIcon className="size-3.5" />
          有 {pending > 99 ? "99+" : pending} 条新进展 · 点击回到最新
        </button>
      )}

      <CardContent className="px-4 py-3">
        {!loaded ? (
          <div className="flex flex-col gap-3 py-4">
            {[0, 1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-16 w-full rounded-xl" />
            ))}
          </div>
        ) : items.length === 0 ? (
          <p className="py-12 text-center text-sm text-muted-foreground">
            {query || kinds.length > 0 ? "没有符合筛选条件的动态。" : "当前任务尚未产生探索动态。"}
          </p>
        ) : (
          groups.map((group) => (
            <div key={group.day} className="mb-2 last:mb-0">
              <div className="my-2 sm:pl-[6.75rem]">
                <span className="bg-muted/70 text-muted-foreground inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-[11px] font-medium">
                  <CalendarIcon className="size-3" />
                  {group.day}
                </span>
              </div>
              {group.rows.map((node) => (
                <BroadcastRow
                  key={node.id}
                  node={node}
                  edges={edges}
                  refs={nodeIndex}
                  assets={assets}
                  now={now}
                  fresh={freshIDs.has(node.id)}
                />
              ))}
            </div>
          ))
        )}
      </CardContent>

      <CardFooter className="flex flex-wrap items-center gap-2 border-t bg-muted/15 px-4 py-2.5 text-xs text-muted-foreground">
        <Select
          value={String(size)}
          onValueChange={(v) => {
            setSize(Number(v));
            setPage(1);
          }}
        >
          <SelectTrigger size="sm" className="h-7 w-24 rounded-lg">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectGroup>
              {PAGE_SIZES.map((n) => (
                <SelectItem key={n} value={String(n)}>
                  {n} / 页
                </SelectItem>
              ))}
            </SelectGroup>
          </SelectContent>
        </Select>
        <span className="tabular-nums">
          第 {start}–{end} 条 / 共 {total} 条
        </span>
        <div className="ml-auto flex items-center gap-2">
          <Button
            variant="outline"
            size="icon-sm"
            className="rounded-lg"
            disabled={page <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            aria-label="上一页"
          >
            <ChevronLeftIcon />
          </Button>
          <span className="tabular-nums">
            {page} / {pageCount}
          </span>
          <Button
            variant="outline"
            size="icon-sm"
            className="rounded-lg"
            disabled={page >= pageCount}
            onClick={() => setPage((p) => Math.min(pageCount, p + 1))}
            aria-label="下一页"
          >
            <ChevronRightIcon />
          </Button>
        </div>
      </CardFooter>
    </Card>
  );
}
