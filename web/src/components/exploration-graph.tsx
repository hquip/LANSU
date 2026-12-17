"use client";
"use no memo";

import * as React from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  type Edge as RFEdge,
  Handle,
  MarkerType,
  MiniMap,
  type Node as RFNode,
  type NodeProps,
  Panel,
  Position,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesState,
  useReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  Bug,
  ChevronDown,
  ChevronUp,
  Compass,
  Crosshair,
  Flag,
  FlaskConical,
  GitBranch,
  Layers,
  Lightbulb,
  type LucideIcon,
  Maximize2,
  Map as MapIcon,
  Search,
  Sparkles,
  Target,
  X,
} from "lucide-react";

import { cn } from "@/lib/utils";
import { api } from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { StatusBadge } from "@/components/status-badge";
import { ScrollArea } from "@/components/ui/scroll-area";
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { toneClasses, type Tone } from "@/lib/status";
import type { Edge, ExploreKind, TaskNode } from "@/lib/types";

export const relLabel: Record<string, string> = {
  spawns: "派生",
  derived_from: "推演",
  yields: "产出",
  proves: "证明",
};

export const relColor: Record<string, string> = {
  spawns: "#10b981",
  derived_from: "#6366f1",
  yields: "#f59e0b",
  proves: "#f43f5e",
};

type ViewMode = "backbone" | "valuable" | "frontier" | "full";
type WireStyle = "default" | "smoothstep";

type TypeMeta = {
  label: string;
  icon: LucideIcon;
  iconBg: string;
  chip: string;
  hex: string;
};

const typeMeta: Record<ExploreKind, TypeMeta> = {
  task: { label: "根任务", icon: Flag, iconBg: "bg-slate-600", chip: "bg-slate-500/15 text-slate-600 dark:text-slate-300", hex: "#64748b" },
  begin: { label: "任务起点", icon: Flag, iconBg: "bg-slate-800 dark:bg-slate-600", chip: "bg-slate-500/15 text-slate-700 dark:text-slate-300", hex: "#334155" },
  goal: { label: "目标", icon: Target, iconBg: "bg-emerald-500", chip: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400", hex: "#10b981" },
  hint: { label: "提示", icon: Lightbulb, iconBg: "bg-violet-500", chip: "bg-violet-500/15 text-violet-600 dark:text-violet-400", hex: "#8b5cf6" },
  intent: { label: "意图", icon: Compass, iconBg: "bg-blue-500", chip: "bg-blue-500/15 text-blue-600 dark:text-blue-400", hex: "#3b82f6" },
  fact: { label: "事实", icon: FlaskConical, iconBg: "bg-amber-500", chip: "bg-amber-500/15 text-amber-600 dark:text-amber-400", hex: "#f59e0b" },
  finding: { label: "漏洞发现", icon: Bug, iconBg: "bg-rose-500", chip: "bg-rose-500/15 text-rose-600 dark:text-rose-400", hex: "#f43f5e" },
  digest: { label: "冷摘要", icon: Layers, iconBg: "bg-teal-500", chip: "bg-teal-500/15 text-teal-600 dark:text-teal-400", hex: "#14b8a6" },
};

function viewKind(n: TaskNode): ExploreKind {
  return n.type === "fact" && n.state === "origin" ? "begin" : n.type;
}

function prioTone(p: number): Tone {
  return p >= 8 ? "red" : p >= 5 ? "amber" : "slate";
}

const summaryFields: Record<ExploreKind, string[]> = {
  task: ["summary", "description"],
  begin: ["summary", "description"],
  goal: ["text"],
  hint: ["text", "summary"],
  intent: ["summary"],
  fact: ["summary"],
  finding: ["name", "summary"],
  digest: ["body"],
};

export type ParsedHeadline = {
  tag?: string;
  headline: string;
  body: string;
  severity?: string;
  vulnclass?: string;
};

// extractHeadline turns dense prompt-like summaries ("【出网·dev 门户契约提取】详情...")
// into a crisp scannable card title + clean subtitle instead of repeating "意图" 140 times.
function extractHeadline(rawSummary: string, fallback: string, severity?: string, vulnclass?: string): ParsedHeadline {
  const s = rawSummary.replace(/\s+/g, " ").trim();
  if (!s) return { headline: fallback, body: "", severity, vulnclass };

  // Strip noisy boilerplate prefix on origin node
  if (s.startsWith("任务起点：")) {
    const rest = s.slice(5).trim();
    const cut = rest.indexOf("【");
    if (cut > 0) {
      return {
        headline: rest.slice(0, cut).trim(),
        body: rest.slice(cut).trim(),
        severity,
        vulnclass,
      };
    }
    return { headline: rest.slice(0, 34), body: rest.slice(34).trim(), severity, vulnclass };
  }

  // Match leading 【...】
  const m = s.match(/^【([^】]{2,64})】\s*(.*)$/);
  if (m) {
    const bracket = m[1].trim();
    const rest = m[2].trim();
    const parts = bracket.split(/[·｜|]/).map((p) => p.trim()).filter(Boolean);
    if (parts.length >= 2 && parts[0].length <= 6) {
      return {
        tag: parts[0],
        headline: parts.slice(1).join(" · "),
        body: rest,
        severity,
        vulnclass,
      };
    }
    return {
      headline: bracket,
      body: rest,
      severity,
      vulnclass,
    };
  }

  // Otherwise split at first natural punctuation if reasonably short
  const puncIdx = s.search(/[：:；;。！？!?]/);
  if (puncIdx >= 6 && puncIdx <= 32) {
    return {
      headline: s.slice(0, puncIdx).trim(),
      body: s.slice(puncIdx + 1).trim(),
      severity,
      vulnclass,
    };
  }

  if (s.length <= 28) {
    return { headline: s, body: "", severity, vulnclass };
  }
  return {
    headline: `${s.slice(0, 26)}…`,
    body: s,
    severity,
    vulnclass,
  };
}

function parseNodeMeta(n: TaskNode): {
  summary: string;
  headline: ParsedHeadline;
  memberIds: string[];
} {
  const raw = n.payload ?? "";
  const kind = viewKind(n);
  const fields = summaryFields[kind] ?? [];
  let summary = raw;
  let memberIds: string[] = [];
  let severity: string | undefined;
  let vulnclass: string | undefined;

  if (raw.trim()) {
    try {
      const obj: unknown = JSON.parse(raw);
      if (obj && typeof obj === "object") {
        const rec = obj as Record<string, unknown>;
        for (const f of fields) {
          const v = rec[f];
          if (typeof v === "string" && v.trim()) {
            summary = v.trim();
            break;
          }
        }
        if (typeof rec.severity === "string" && rec.severity) severity = rec.severity;
        if (typeof rec.vulnclass === "string" && rec.vulnclass) vulnclass = rec.vulnclass;
        if (Array.isArray(rec.cluster_member_ids)) {
          memberIds = rec.cluster_member_ids.map(String);
        } else if (rec.member_ids && typeof rec.member_ids === "object") {
          const m = rec.member_ids as { facts?: Array<string | number>; intents?: Array<string | number> };
          memberIds = [...(m.facts ?? []), ...(m.intents ?? [])].map(String);
        }
      }
    } catch {
      /* plain text fallback */
    }
  }

  const fallback = (typeMeta[kind] ?? typeMeta.intent).label;
  return {
    summary,
    headline: extractHeadline(summary, fallback, severity, vulnclass),
    memberIds,
  };
}

function collapseDigestGraph(nodes: TaskNode[], edges: Edge[]): { viewNodes: TaskNode[]; viewEdges: Edge[] } {
  const activeDigests = new Set(
    nodes.filter((n) => n.type === "digest" && n.state === "active").map((n) => n.id),
  );
  const memberToDigest = new Map<string, string>();
  for (const e of edges) {
    if (e.rel === "covers" && activeDigests.has(e.src)) memberToDigest.set(e.dst, e.src);
  }
  const viewNodes = nodes.filter((n) =>
    n.type === "digest" ? n.state === "active" : !memberToDigest.has(n.id),
  );
  const remap = (id: string) => memberToDigest.get(id) ?? id;
  const seen = new Set<string>();
  const rewired: Edge[] = [];
  const produced = new Set<string>();
  for (const e of edges) {
    if (e.rel === "covers") continue;
    const src = remap(e.src);
    const dst = remap(e.dst);
    if (src === dst) continue;
    const key = `${src} ${e.rel} ${dst}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (e.rel === "yields") produced.add(`${src} ${dst}`);
    rewired.push(src === e.src && dst === e.dst ? e : { ...e, src, dst });
  }
  const viewEdges = rewired.filter(
    (e) => !(e.rel === "derived_from" && produced.has(`${e.dst} ${e.src}`)),
  );
  return { viewNodes, viewEdges };
}

function pushMap(m: Map<string, string[]>, k: string, v: string) {
  const a = m.get(k);
  if (a) a.push(v);
  else m.set(k, [v]);
}

function isPrimaryNode(n: TaskNode): boolean {
  const k = viewKind(n);
  return k === "begin" || k === "goal" || k === "intent" || k === "finding" || k === "digest";
}

function collectLineageSet(
  focusId: string,
  outEdges: Map<string, Edge[]>,
  inEdges: Map<string, Edge[]>,
): { nodes: Set<string>; edges: Set<string> } {
  const nodes = new Set<string>([focusId]);
  const edges = new Set<string>();

  const up = [focusId];
  const seenUp = new Set<string>([focusId]);
  while (up.length > 0) {
    const cur = up.pop()!;
    for (const e of inEdges.get(cur) ?? []) {
      edges.add(`${e.src}|${e.rel}|${e.dst}`);
      nodes.add(e.src);
      if (!seenUp.has(e.src)) {
        seenUp.add(e.src);
        up.push(e.src);
      }
    }
  }

  const down = [focusId];
  const seenDown = new Set<string>([focusId]);
  while (down.length > 0) {
    const cur = down.pop()!;
    for (const e of outEdges.get(cur) ?? []) {
      edges.add(`${e.src}|${e.rel}|${e.dst}`);
      nodes.add(e.dst);
      if (!seenDown.has(e.dst)) {
        seenDown.add(e.dst);
        down.push(e.dst);
      }
    }
  }

  return { nodes, edges };
}

// buildCausalFlowGraph contracts intermediate fact nodes into inline badges &
// direct causal edges between primary reasoning nodes (begin / goal / intent /
// finding / digest) unless showFactNodes is explicitly enabled, eliminating the
// 600-box yellow brick wall while keeping every yielded & upstream fact 1 click away.
function buildCausalFlowGraph(
  baseNodes: TaskNode[],
  baseEdges: Edge[],
  mode: ViewMode,
  showFactNodes: boolean,
  isolatedNodeId: string | null,
  summaryMap: Map<string, string>,
): {
  viewNodes: TaskNode[];
  viewEdges: Edge[];
  orphanHints: TaskNode[];
  yieldedFactsByNode: Map<string, string[]>;
  basisFactsByNode: Map<string, string[]>;
  foldedGroups: Map<string, string[]>;
} {
  const idSet = new Set(baseNodes.map((n) => n.id));
  const cleanEdges = baseEdges.filter((e) => idSet.has(e.src) && idSet.has(e.dst) && e.src !== e.dst);

  const rawOut = new Map<string, Edge[]>();
  const rawIn = new Map<string, Edge[]>();
  for (const e of cleanEdges) {
    const o = rawOut.get(e.src);
    if (o) o.push(e);
    else rawOut.set(e.src, [e]);
    const i = rawIn.get(e.dst);
    if (i) i.push(e);
    else rawIn.set(e.dst, [e]);
  }

  // Track every primary node's yielded facts and upstream basis facts for inline badges & drawer.
  const yieldedFactsByNode = new Map<string, string[]>();
  const basisFactsByNode = new Map<string, string[]>();
  const nodeMap = new Map(baseNodes.map((n) => [n.id, n]));

  for (const n of baseNodes) {
    if (viewKind(n) !== "fact") continue;
    for (const ie of rawIn.get(n.id) ?? []) {
      const srcNode = nodeMap.get(ie.src);
      if (srcNode && isPrimaryNode(srcNode)) {
        pushMap(yieldedFactsByNode, srcNode.id, n.id);
      }
    }
    for (const oe of rawOut.get(n.id) ?? []) {
      const dstNode = nodeMap.get(oe.dst);
      if (dstNode && isPrimaryNode(dstNode)) {
        pushMap(basisFactsByNode, dstNode.id, n.id);
      }
    }
  }

  const orphanHints: TaskNode[] = [];
  for (const n of baseNodes) {
    if (n.type === "hint" && !rawOut.has(n.id) && !rawIn.has(n.id)) {
      orphanHints.push(n);
    }
  }

  const foldedGroups = new Map<string, string[]>();

  // Explicit full/fact mode: render facts too (folding only pure sibling leaf-fact clusters >=2).
  if (showFactNodes || mode === "full") {
    const poolNodes = mode === "full" ? baseNodes : baseNodes.filter((n) => !(n.type === "hint" && !rawOut.has(n.id) && !rawIn.has(n.id)));
    if (mode === "full") {
      return {
        viewNodes: poolNodes,
        viewEdges: cleanEdges,
        orphanHints: [],
        yieldedFactsByNode,
        basisFactsByNode,
        foldedGroups,
      };
    }
    // Fold pure leaf facts (>=2 under 1 parent) when showFactNodes is on
    const leavesByParent = new Map<string, TaskNode[]>();
    for (const n of poolNodes) {
      if (viewKind(n) !== "fact") continue;
      if ((rawOut.get(n.id)?.length ?? 0) === 0 && (rawIn.get(n.id)?.length ?? 0) === 1) {
        const par = rawIn.get(n.id)![0].src;
        const a = leavesByParent.get(par);
        if (a) a.push(n);
        else leavesByParent.set(par, [n]);
      }
    }
    const memberToCluster = new Map<string, string>();
    const synth: TaskNode[] = [];
    for (const [parId, leaves] of leavesByParent) {
      if (leaves.length < 2) continue;
      const cid = `cluster:leaf:${parId}`;
      const mids = leaves.map((l) => l.id);
      foldedGroups.set(cid, mids);
      for (const l of leaves) memberToCluster.set(l.id, cid);
      const preview = leaves
        .slice(0, 2)
        .map((l) => (summaryMap.get(l.id) ?? "").slice(0, 36))
        .filter(Boolean)
        .join("；");
      synth.push({
        id: cid,
        type: "fact",
        state: "confirmed",
        priority: 0,
        origin: "cluster:leaf",
        ts: leaves[leaves.length - 1].ts,
        payload: JSON.stringify({
          summary: `【事实簇·产出 ${leaves.length} 条事实】${preview}`,
          cluster_member_ids: mids,
        }),
      });
    }
    const vNodes = [...poolNodes.filter((n) => !memberToCluster.has(n.id)), ...synth];
    const remap = (id: string) => memberToCluster.get(id) ?? id;
    const seen = new Set<string>();
    const vEdges: Edge[] = [];
    for (const e of cleanEdges) {
      const s = remap(e.src);
      const d = remap(e.dst);
      if (s === d) continue;
      const k = `${s}|${e.rel}|${d}`;
      if (seen.has(k)) continue;
      seen.add(k);
      vEdges.push(s === e.src && d === e.dst ? e : { ...e, src: s, dst: d });
    }
    return {
      viewNodes: vNodes,
      viewEdges: vEdges,
      orphanHints,
      yieldedFactsByNode,
      basisFactsByNode,
      foldedGroups,
    };
  }

  // Primary Causal Chain Contraction:
  // Nodes = primary nodes (begin, goal, intent, finding, digest + connected hints).
  // Any non-origin fact F with upstream primary U and downstream primary D creates a
  // direct causal edge U --(derived_from)--> D!
  let primaryNodes = baseNodes.filter(
    (n) => isPrimaryNode(n) || (n.type === "hint" && (rawOut.has(n.id) || rawIn.has(n.id))),
  );
  const primSet = new Set(primaryNodes.map((n) => n.id));

  const contractedEdgeSeen = new Set<string>();
  const contractedEdges: Edge[] = [];
  const addEdge = (src: string, rel: Edge["rel"], dst: string) => {
    if (src === dst || !primSet.has(src) || !primSet.has(dst)) return;
    const k = `${src}|${dst}`;
    if (contractedEdgeSeen.has(k)) return;
    contractedEdgeSeen.add(k);
    contractedEdges.push({ src, rel, dst });
  };

  for (const e of cleanEdges) {
    if (primSet.has(e.src) && primSet.has(e.dst)) {
      addEdge(e.src, e.rel, e.dst);
    }
  }

  for (const n of baseNodes) {
    if (viewKind(n) !== "fact") continue;
    const ups = (rawIn.get(n.id) ?? []).map((e) => e.src).filter((id) => primSet.has(id));
    const downs = (rawOut.get(n.id) ?? []).map((e) => e.dst).filter((id) => primSet.has(id));
    for (const u of ups) {
      for (const d of downs) {
        const dstNode = nodeMap.get(d);
        const rel: Edge["rel"] = dstNode?.type === "goal" ? "spawns" : dstNode?.type === "finding" ? "yields" : "derived_from";
        addEdge(u, rel, d);
      }
    }
  }

  // Build adjacency on the contracted primary graph for view-mode slicing & sibling dead-end folding.
  const pOut = new Map<string, Edge[]>();
  const pIn = new Map<string, Edge[]>();
  for (const e of contractedEdges) {
    const o = pOut.get(e.src);
    if (o) o.push(e);
    else pOut.set(e.src, [e]);
    const i = pIn.get(e.dst);
    if (i) i.push(e);
    else pIn.set(e.dst, [e]);
  }

  if (isolatedNodeId && primSet.has(isolatedNodeId)) {
    const keep = collectLineageSet(isolatedNodeId, pOut, pIn).nodes;
    primaryNodes = primaryNodes.filter((n) => keep.has(n.id));
  } else if (mode === "valuable") {
    const seeds = new Set<string>();
    for (const n of primaryNodes) {
      const k = viewKind(n);
      if (
        k === "begin" ||
        k === "finding" ||
        k === "goal" ||
        (k === "intent" && (n.state === "running" || n.state === "done" || (n.state === "open" && n.priority >= 7)))
      ) {
        seeds.add(n.id);
      }
    }
    const keep = new Set<string>(seeds);
    const stack = Array.from(seeds);
    while (stack.length > 0) {
      const cur = stack.pop()!;
      for (const e of pIn.get(cur) ?? []) {
        if (!keep.has(e.src)) {
          keep.add(e.src);
          stack.push(e.src);
        }
      }
    }
    primaryNodes = primaryNodes.filter((n) => keep.has(n.id));
  } else if (mode === "frontier") {
    const keep = new Set<string>();
    for (const n of primaryNodes) {
      const k = viewKind(n);
      if (k === "begin" || k === "finding") keep.add(n.id);
      if (k === "intent" && (n.state === "running" || n.state === "open")) {
        keep.add(n.id);
        for (const e of pIn.get(n.id) ?? []) keep.add(e.src);
        for (const e of pOut.get(n.id) ?? []) keep.add(e.dst);
      }
    }
    primaryNodes = primaryNodes.filter((n) => keep.has(n.id));
  }

  // Fold >=3 dead-end sibling intents (blocked/exhausted/stopped with 0 downstream primary edges) sharing the exact same parent set.
  const keptSet = new Set(primaryNodes.map((n) => n.id));
  const keptEdges = contractedEdges.filter((e) => keptSet.has(e.src) && keptSet.has(e.dst));

  const kOut = new Map<string, Edge[]>();
  const kIn = new Map<string, Edge[]>();
  for (const e of keptEdges) {
    const o = kOut.get(e.src);
    if (o) o.push(e);
    else kOut.set(e.src, [e]);
    const i = kIn.get(e.dst);
    if (i) i.push(e);
    else kIn.set(e.dst, [e]);
  }

  const deadByParent = new Map<string, TaskNode[]>();
  for (const n of primaryNodes) {
    if (
      n.type === "intent" &&
      (n.state === "blocked" || n.state === "exhausted" || n.state === "stopped") &&
      (kOut.get(n.id)?.length ?? 0) === 0
    ) {
      const parKey = Array.from(new Set((kIn.get(n.id) ?? []).map((e) => e.src))).sort().join(",");
      if (!parKey) continue;
      const arr = deadByParent.get(parKey);
      if (arr) arr.push(n);
      else deadByParent.set(parKey, [n]);
    }
  }

  const deadMemberToCluster = new Map<string, string>();
  const synthDead: TaskNode[] = [];
  for (const [, deadList] of deadByParent) {
    if (deadList.length < 3) continue;
    const cid = `cluster:dead:${deadList[0].id}`;
    const mids = deadList.map((d) => d.id);
    foldedGroups.set(cid, mids);
    for (const d of deadList) deadMemberToCluster.set(d.id, cid);
    const preview = deadList
      .slice(0, 2)
      .map((d) => `#${d.id} ${(summaryMap.get(d.id) ?? "").slice(0, 24)}`)
      .join("；");
    synthDead.push({
      id: cid,
      type: "intent",
      state: "stopped",
      priority: 0,
      origin: "cluster:dead",
      ts: deadList[deadList.length - 1].ts,
      payload: JSON.stringify({
        summary: `【旁支收敛·${deadList.length} 条已终结探针】${preview}`,
        cluster_member_ids: mids,
      }),
    });
  }

  const finalNodes = [
    ...primaryNodes.filter((n) => !deadMemberToCluster.has(n.id)),
    ...synthDead,
  ];
  const remap = (id: string) => deadMemberToCluster.get(id) ?? id;
  const finalEdgeSeen = new Set<string>();
  const finalEdges: Edge[] = [];
  for (const e of keptEdges) {
    const s = remap(e.src);
    const d = remap(e.dst);
    if (s === d) continue;
    const k = `${s}|${e.rel}|${d}`;
    if (finalEdgeSeen.has(k)) continue;
    finalEdgeSeen.add(k);
    finalEdges.push(s === e.src && d === e.dst ? e : { ...e, src: s, dst: d });
  }

  return {
    viewNodes: finalNodes,
    viewEdges: finalEdges,
    orphanHints,
    yieldedFactsByNode,
    basisFactsByNode,
    foldedGroups,
  };
}

const CARD_W = 264;
const CARD_H = 114;
const COL_GAP = 148;
const ROW_H = 138;

// computeLayout places nodes in clean, airy left-to-right causal stages using
// longest-path layering + 6-pass barycenter crossing minimization.
function computeLayout(
  nodes: TaskNode[],
  edges: Edge[],
): Map<string, { x: number; y: number }> {
  if (nodes.length === 0) return new Map();
  const order = nodes.map((n) => n.id);
  const idset = new Set(order);
  const valid = edges.filter((e) => idset.has(e.src) && idset.has(e.dst));
  const key = (s: string, d: string) => `${s}->${d}`;

  const out = new Map<string, string[]>();
  for (const e of valid) pushMap(out, e.src, e.dst);

  // Break cycles starting from origin / roots first so forward causal direction wins.
  const rootsFirst = [
    ...nodes.filter((n) => viewKind(n) === "begin").map((n) => n.id),
    ...order,
  ];
  const seen = new Map<string, 0 | 1 | 2>();
  const back = new Set<string>();
  for (const root of rootsFirst) {
    if ((seen.get(root) ?? 0) !== 0) continue;
    const stack: Array<{ u: string; i: number }> = [{ u: root, i: 0 }];
    seen.set(root, 1);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const nbrs = out.get(top.u) ?? [];
      if (top.i >= nbrs.length) {
        seen.set(top.u, 2);
        stack.pop();
        continue;
      }
      const v = nbrs[top.i++];
      const s = seen.get(v) ?? 0;
      if (s === 1) back.add(key(top.u, v));
      else if (s === 0) {
        seen.set(v, 1);
        stack.push({ u: v, i: 0 });
      }
    }
  }

  const dagSucc = new Map<string, string[]>();
  const dagPred = new Map<string, string[]>();
  const indeg = new Map<string, number>(order.map((id) => [id, 0]));
  for (const e of valid) {
    if (back.has(key(e.src, e.dst))) continue;
    pushMap(dagSucc, e.src, e.dst);
    pushMap(dagPred, e.dst, e.src);
    indeg.set(e.dst, (indeg.get(e.dst) ?? 0) + 1);
  }

  const layer = new Map<string, number>(order.map((id) => [id, 0]));
  const queue = order.filter((id) => (indeg.get(id) ?? 0) === 0);
  for (let qi = 0; qi < queue.length; qi++) {
    const u = queue[qi];
    for (const v of dagSucc.get(u) ?? []) {
      layer.set(v, Math.max(layer.get(v) ?? 0, (layer.get(u) ?? 0) + 1));
      const d = (indeg.get(v) ?? 0) - 1;
      indeg.set(v, d);
      if (d === 0) queue.push(v);
    }
  }

  // Keep begin at layer 0, push unanchored non-begin nodes to layer 1 so begin stands alone as true root.
  const hasBegin = nodes.some((n) => viewKind(n) === "begin");
  if (hasBegin) {
    for (const n of nodes) {
      if (viewKind(n) !== "begin" && (layer.get(n.id) ?? 0) === 0) {
        layer.set(n.id, 1);
      }
    }
  }

  const maxLayer = Math.max(0, ...layer.values());
  const columns: string[][] = Array.from({ length: maxLayer + 1 }, () => []);
  for (const id of order) columns[layer.get(id) ?? 0].push(id);

  // Remove empty layers so horizontal spacing stays tight and uniform.
  const nonEmptyCols = columns.filter((c) => c.length > 0);
  if (nonEmptyCols.length === 0) return new Map();

  const colIndexOf = new Map<string, number>();
  nonEmptyCols.forEach((ids, c) => ids.forEach((id) => colIndexOf.set(id, c)));
  const neighbors = new Map<string, string[]>();
  for (const e of valid) {
    const cs = colIndexOf.get(e.src);
    const cd = colIndexOf.get(e.dst);
    if (cs === undefined || cd === undefined || cs === cd) continue;
    pushMap(neighbors, e.src, e.dst);
    pushMap(neighbors, e.dst, e.src);
  }

  if (nonEmptyCols.length >= 2) {
    const sortColumnAgainst = (c: number, ref: number) => {
      if (!nonEmptyCols[ref] || nonEmptyCols[ref].length === 0) return;
      const refIndex = new Map(nonEmptyCols[ref].map((id, i) => [id, i]));
      const scored = nonEmptyCols[c].map((id, i) => {
        const ns = (neighbors.get(id) ?? [])
          .map((nid) => refIndex.get(nid))
          .filter((v): v is number => v !== undefined);
        const bary = ns.length ? ns.reduce((a, b) => a + b, 0) / ns.length : i;
        return { id, bary, i };
      });
      scored.sort((a, b) => a.bary - b.bary || a.i - b.i);
      nonEmptyCols[c] = scored.map((s) => s.id);
    };
    for (let iter = 0; iter < 6; iter++) {
      for (let c = 1; c < nonEmptyCols.length; c++) sortColumnAgainst(c, c - 1);
      for (let c = nonEmptyCols.length - 2; c >= 0; c--) sortColumnAgainst(c, c + 1);
    }
  }

  const maxRows = Math.max(1, ...nonEmptyCols.map((c) => c.length));
  const midline = ((maxRows - 1) * ROW_H) / 2;
  const pos = new Map<string, { x: number; y: number }>();

  nonEmptyCols.forEach((ids, c) => {
    const startY = midline - ((ids.length - 1) * ROW_H) / 2;
    const x = c * (CARD_W + COL_GAP);
    ids.forEach((id, r) => {
      pos.set(id, { x, y: startY + r * ROW_H });
    });
  });

  return pos;
}

type ExploreNodeData = {
  node: TaskNode;
  parsed: ParsedHeadline;
  dimmed: boolean;
  highlighted: boolean;
  searchHit: boolean;
  yieldedFactCount: number;
  foldedCount: number;
};

type ExploreRFNode = RFNode<ExploreNodeData, "explore">;

const SEVERITY_BADGE: Record<string, string> = {
  critical: "bg-rose-600 text-white",
  high: "bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-300/60",
  medium: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-300/60",
  low: "bg-slate-500/15 text-slate-600 dark:text-slate-300",
};

const ExploreNode = React.memo(
  function ExploreNodeInner({ data, selected }: NodeProps<ExploreRFNode>) {
    const n = data.node;
    const kind = viewKind(n);
    const meta = typeMeta[kind] ?? typeMeta.intent;
    const isFoldedCluster = n.id.startsWith("cluster:");
    const Icon = isFoldedCluster ? Layers : meta.icon;

    const isBegin = kind === "begin";
    const isFinding = kind === "finding";
    const isGoal = kind === "goal";
    const isLive = !n.inherited && n.type === "intent" && n.state === "running";
    const isDone = n.type === "intent" && n.state === "done";
    const isDead =
      isFoldedCluster ||
      (n.type === "intent" && (n.state === "blocked" || n.state === "exhausted" || n.state === "stopped"));
    const showState = !isFoldedCluster && (n.type === "goal" || n.type === "intent");
    const showPriority = !isFoldedCluster && (n.type === "goal" || n.type === "intent") && n.priority > 0;

    return (
      <div
        className={cn(
          "w-[264px] cursor-pointer rounded-2xl transition-all duration-150",
          selected
            ? "ring-2 ring-indigo-500 ring-offset-2 ring-offset-[#f4f6fa] dark:ring-offset-neutral-950"
            : data.searchHit
              ? "ring-2 ring-amber-500 ring-offset-2"
              : data.highlighted
                ? "ring-1 ring-indigo-400/75"
                : "",
          data.dimmed && !selected ? "opacity-20 saturate-50" : "opacity-100",
        )}
      >
        <div
          className={cn(
            "group relative overflow-hidden rounded-2xl border transition-shadow hover:shadow-lg",
            isBegin
              ? "border-slate-700 bg-gradient-to-br from-slate-900 via-slate-800 to-slate-900 text-white shadow-md"
              : isFinding
                ? "border-rose-300/90 bg-gradient-to-br from-rose-50/90 via-white to-rose-50/40 shadow-md shadow-rose-500/5 dark:border-rose-500/40 dark:from-rose-950/40 dark:via-neutral-900 dark:to-neutral-900"
                : isGoal
                  ? "border-emerald-300/80 bg-gradient-to-br from-emerald-50/60 via-white to-white shadow-sm dark:border-emerald-500/35 dark:from-emerald-950/30 dark:to-neutral-900"
                  : isLive
                    ? "border-blue-400/90 bg-gradient-to-br from-blue-50/70 via-white to-white shadow-md shadow-blue-500/10 dark:border-blue-500/50 dark:from-blue-950/35 dark:to-neutral-900"
                    : isFoldedCluster
                      ? "border-dashed border-slate-300 bg-slate-50/80 shadow-xs dark:border-neutral-700 dark:bg-neutral-900/70"
                      : isDead
                        ? "border-slate-200/80 bg-white/80 shadow-2xs dark:border-neutral-800 dark:bg-neutral-900/75"
                        : "border-slate-200/90 bg-white shadow-sm dark:border-neutral-800 dark:bg-neutral-900",
            isDone && "border-l-[3px] border-l-emerald-500",
          )}
        >
          <Handle
            type="target"
            position={Position.Left}
            className="!size-2 !border-2 !border-slate-300 !bg-white opacity-100 transition-opacity [@media(hover:hover)]:opacity-0 [@media(hover:hover)]:group-hover:opacity-100 dark:!border-neutral-600 dark:!bg-neutral-800"
          />

          {/* Card Header */}
          <div className="flex items-center gap-2 px-3.5 pt-3 pb-1">
            <span
              className={cn(
                "flex size-5 shrink-0 items-center justify-center rounded-md shadow-2xs",
                isBegin ? "bg-white/15" : isFoldedCluster ? "bg-slate-500" : meta.iconBg,
              )}
            >
              <Icon className="size-3 text-white" />
            </span>

            {data.parsed.tag && !isBegin && (
              <span className="shrink-0 rounded bg-slate-100 px-1.5 py-0.5 text-[10px] font-medium text-slate-600 dark:bg-neutral-800 dark:text-neutral-300">
                {data.parsed.tag}
              </span>
            )}

            <span
              className={cn(
                "grow truncate text-[12.5px] font-semibold tracking-tight",
                isBegin
                  ? "text-white"
                  : isDead
                    ? "text-slate-600 dark:text-neutral-300"
                    : "text-slate-800 dark:text-neutral-100",
              )}
              title={data.parsed.headline}
            >
              {data.parsed.headline}
            </span>

            {isLive && (
              <span className="relative flex size-2 shrink-0" title="正在执行">
                <span className="absolute inline-flex size-full animate-ping rounded-full bg-blue-400 opacity-75" />
                <span className="relative inline-flex size-2 rounded-full bg-blue-500" />
              </span>
            )}

            {isFinding && data.parsed.severity && (
              <span
                className={cn(
                  "shrink-0 rounded border px-1.5 py-0.5 text-[9.5px] font-bold uppercase",
                  SEVERITY_BADGE[data.parsed.severity.toLowerCase()] ?? SEVERITY_BADGE.medium,
                )}
              >
                {data.parsed.severity}
              </span>
            )}

            {showPriority && (
              <span
                className={cn(
                  "shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold tabular-nums",
                  toneClasses[prioTone(n.priority)],
                )}
              >
                P{n.priority}
              </span>
            )}
          </div>

          {/* Card Subtitle / Summary */}
          {data.parsed.body ? (
            <div
              className={cn(
                "line-clamp-2 px-3.5 pb-2 text-[11.5px] leading-relaxed",
                isBegin ? "text-slate-300" : "text-slate-500 dark:text-neutral-400",
              )}
            >
              {data.parsed.body}
            </div>
          ) : (
            <div className="h-1.5" />
          )}

          {/* Card Footer: State + Yielded Facts Pill + ID */}
          <div
            className={cn(
              "flex items-center justify-between gap-1.5 border-t px-3.5 py-1.5",
              isBegin
                ? "border-white/10 bg-black/15"
                : "border-slate-100 bg-slate-50/50 dark:border-white/[0.05] dark:bg-white/[0.02]",
            )}
          >
            <div className="flex min-w-0 items-center gap-1.5">
              {n.inherited && n.source_task_id ? (
                <Badge variant="outline" className="max-w-28 truncate text-[10px]">
                  继承 #{n.source_task_id}
                </Badge>
              ) : showState ? (
                <StatusBadge
                  domain={n.type === "goal" ? "goal" : "intent"}
                  value={n.state}
                  dot
                  className="px-1.5 py-0 text-[10px]"
                />
              ) : (
                <span
                  className={cn(
                    "text-[10px] font-medium",
                    isBegin ? "text-slate-300" : "text-slate-400 dark:text-neutral-500",
                  )}
                >
                  {isFoldedCluster ? `已折叠 ${data.foldedCount} 项` : meta.label}
                </span>
              )}

              {data.yieldedFactCount > 0 && (
                <span
                  className="inline-flex items-center gap-1 rounded-full border border-amber-300/60 bg-amber-500/10 px-1.5 py-0 text-[10px] font-medium text-amber-700 tabular-nums dark:border-amber-500/30 dark:text-amber-300"
                  title={`该节点共产生 ${data.yieldedFactCount} 条探索事实（点击卡片查看明细）`}
                >
                  <FlaskConical className="size-2.5" />
                  {data.yieldedFactCount} 事实
                </span>
              )}
            </div>

            {!isFoldedCluster && (
              <span
                className={cn(
                  "shrink-0 font-mono text-[10px]",
                  isBegin ? "text-slate-400" : "text-slate-400 dark:text-neutral-500",
                )}
              >
                #{n.id}
              </span>
            )}
          </div>

          <Handle
            type="source"
            position={Position.Right}
            className="!size-2 !border-2 !border-slate-300 !bg-white opacity-100 transition-opacity [@media(hover:hover)]:opacity-0 [@media(hover:hover)]:group-hover:opacity-100 dark:!border-neutral-600 dark:!bg-neutral-800"
          />
        </div>
      </div>
    );
  },
  (prev, next) =>
    prev.selected === next.selected &&
    prev.data.node === next.data.node &&
    prev.data.parsed === next.data.parsed &&
    prev.data.dimmed === next.data.dimmed &&
    prev.data.highlighted === next.data.highlighted &&
    prev.data.searchHit === next.data.searchHit &&
    prev.data.yieldedFactCount === next.data.yieldedFactCount &&
    prev.data.foldedCount === next.data.foldedCount,
);

const nodeTypes = { explore: ExploreNode };

function DetailRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start gap-3 py-1.5 text-sm">
      <span className="text-muted-foreground w-16 shrink-0 text-xs">{label}</span>
      <span className="text-foreground min-w-0 flex-1 break-words text-xs">{children}</span>
    </div>
  );
}

function NodeMemberList({
  title,
  ids,
  nodesById,
  summaryMap,
  onSelect,
}: {
  title: string;
  ids: string[];
  nodesById: Map<string, TaskNode>;
  summaryMap: Map<string, string>;
  onSelect: (n: TaskNode) => void;
}) {
  const items = ids.map((id) => nodesById.get(id)).filter((m): m is TaskNode => !!m);
  if (items.length === 0) return null;
  return (
    <section className="border-t pt-3">
      <h4 className="text-muted-foreground mb-2 text-xs font-medium">
        {title}（{items.length}）
      </h4>
      <div className="flex max-h-64 flex-col gap-1.5 overflow-y-auto pr-1">
        {items.map((m) => {
          const mMeta = typeMeta[viewKind(m)] ?? typeMeta.fact;
          const MIcon = mMeta.icon;
          const mSum = summaryMap.get(m.id) ?? "";
          return (
            <button
              key={m.id}
              type="button"
              onClick={() => onSelect(m)}
              className="hover:bg-accent/60 flex items-start gap-2 rounded-lg border bg-card/50 p-2 text-left transition-colors"
            >
              <span className={cn("mt-0.5 flex size-5 shrink-0 items-center justify-center rounded", mMeta.iconBg)}>
                <MIcon className="size-3 text-white" />
              </span>
              <span className="min-w-0 flex-1">
                <span className="text-foreground line-clamp-2 text-xs leading-snug">
                  {mSum || mMeta.label}
                </span>
                <span className="text-muted-foreground mt-0.5 block font-mono text-[10px]">
                  {mMeta.label} · #{m.id}
                </span>
              </span>
            </button>
          );
        })}
      </div>
    </section>
  );
}

function NodeDetailSheet({
  taskId,
  node,
  nodesById,
  summaryMap,
  memberIdsMap,
  yieldedFactsByNode,
  basisFactsByNode,
  isolatedNodeId,
  onToggleIsolate,
  onSelect,
  onOpenChange,
}: {
  taskId?: string;
  node: TaskNode | null;
  nodesById: Map<string, TaskNode>;
  summaryMap: Map<string, string>;
  memberIdsMap: Map<string, string[]>;
  yieldedFactsByNode: Map<string, string[]>;
  basisFactsByNode: Map<string, string[]>;
  isolatedNodeId: string | null;
  onToggleIsolate: (id: string) => void;
  onSelect: (n: TaskNode) => void;
  onOpenChange: (open: boolean) => void;
}) {
  const [copied, setCopied] = React.useState(false);
  const [fullNode, setFullNode] = React.useState<TaskNode | null>(null);
  const [loadingFull, setLoadingFull] = React.useState(false);
  const fullCacheRef = React.useRef<Map<string, TaskNode>>(new Map());

  const isCluster = Boolean(node?.id.startsWith("cluster:"));

  React.useEffect(() => {
    setFullNode(null);
    if (!node || isCluster || !node.lite || !taskId) return;
    const cacheKey = `${taskId}:${node.id}:${node.content_version ?? 0}`;
    const hit = fullCacheRef.current.get(cacheKey);
    if (hit) {
      setFullNode(hit);
      return;
    }
    let alive = true;
    setLoadingFull(true);
    api
      .explorationNodeDetail(taskId, node.id)
      .then((detail) => {
        if (!alive || !detail) return;
        fullCacheRef.current.set(cacheKey, detail);
        setFullNode(detail);
      })
      .catch(() => {
        /* fallback to lite node */
      })
      .finally(() => {
        if (alive) setLoadingFull(false);
      });
    return () => {
      alive = false;
    };
  }, [taskId, node, isCluster]);

  const effectiveNode = fullNode ?? node;
  const meta = effectiveNode ? (typeMeta[viewKind(effectiveNode)] ?? typeMeta.intent) : null;
  const Icon = isCluster ? Layers : meta?.icon;
  const raw = effectiveNode ? JSON.stringify(effectiveNode, null, 2) : "";
  const memberIds = node ? (memberIdsMap.get(node.id) ?? []) : [];
  const yieldedIds = node ? (yieldedFactsByNode.get(node.id) ?? []) : [];
  const basisIds = node ? (basisFactsByNode.get(node.id) ?? []) : [];

  const summaryText = fullNode
    ? parseNodeMeta(fullNode).summary
    : node
      ? (summaryMap.get(node.id) ?? parseNodeMeta(node).summary)
      : "";

  const copy = () => {
    void navigator.clipboard?.writeText(raw).then(() => {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    });
  };

  return (
    <Sheet open={node !== null} onOpenChange={onOpenChange}>
      <SheetContent side="right" className="flex w-full flex-col gap-0 p-0 data-[side=right]:sm:max-w-lg">
        {effectiveNode && meta && Icon && (
          <>
            <SheetHeader className="border-b p-4">
              <div className="flex items-center gap-2.5 pr-8">
                <span
                  className={cn(
                    "flex size-8 shrink-0 items-center justify-center rounded-lg shadow-sm",
                    isCluster ? "bg-slate-600" : meta.iconBg,
                  )}
                >
                  <Icon className="size-4 text-white" />
                </span>
                <div className="min-w-0 flex-1">
                  <SheetTitle className="leading-tight">
                    {isCluster ? `聚合节点 (${memberIds.length} 项)` : meta.label}
                  </SheetTitle>
                  <span className="text-muted-foreground font-mono text-xs">
                    {isCluster ? effectiveNode.origin : `#${effectiveNode.id}`}
                  </span>
                </div>
                {!isCluster && isPrimaryNode(effectiveNode) && (
                  <Button
                    size="sm"
                    variant={isolatedNodeId === effectiveNode.id ? "default" : "outline"}
                    className="h-7 shrink-0 gap-1 text-xs"
                    onClick={() => onToggleIsolate(effectiveNode.id)}
                  >
                    <GitBranch className="size-3" />
                    {isolatedNodeId === effectiveNode.id ? "退出单链聚焦" : "仅看此链路"}
                  </Button>
                )}
              </div>
            </SheetHeader>

            <ScrollArea className="min-h-0 flex-1">
              <div className="flex w-full min-w-0 flex-col gap-4 p-4">
                {summaryText && (
                  <section>
                    <h4 className="text-muted-foreground mb-1.5 text-xs font-medium">核心内容</h4>
                    <div className="bg-muted/30 rounded-lg border p-3 text-sm leading-relaxed break-words whitespace-pre-wrap">
                      {summaryText}
                    </div>
                  </section>
                )}

                {!isCluster && (
                  <section className="border-t pt-3">
                    <h4 className="text-muted-foreground mb-1 text-xs font-medium">节点元数据</h4>
                    <DetailRow label="类型">{meta.label}</DetailRow>
                    <DetailRow label="状态">
                      {effectiveNode.type === "goal" || effectiveNode.type === "intent" ? (
                        <StatusBadge
                          domain={effectiveNode.type === "goal" ? "goal" : "intent"}
                          value={effectiveNode.state}
                          dot
                          className="px-1.5 py-0 text-[10px]"
                        />
                      ) : (
                        <span className="font-mono text-xs">{effectiveNode.state}</span>
                      )}
                    </DetailRow>
                    <DetailRow label="优先级">
                      <span className="tabular-nums">P{effectiveNode.priority}</span>
                    </DetailRow>
                    <DetailRow label="来源">
                      <span className="font-mono text-xs">{effectiveNode.origin || "system"}</span>
                    </DetailRow>
                    <DetailRow label="创建时间">{new Date(effectiveNode.ts).toLocaleString("zh-CN")}</DetailRow>
                  </section>
                )}

                {basisIds.length > 0 && (
                  <NodeMemberList
                    title="上游推演依据事实"
                    ids={basisIds}
                    nodesById={nodesById}
                    summaryMap={summaryMap}
                    onSelect={onSelect}
                  />
                )}

                {yieldedIds.length > 0 && (
                  <NodeMemberList
                    title="本节点产出的探索事实"
                    ids={yieldedIds}
                    nodesById={nodesById}
                    summaryMap={summaryMap}
                    onSelect={onSelect}
                  />
                )}

                {(effectiveNode.type === "digest" || isCluster) && memberIds.length > 0 && (
                  <NodeMemberList
                    title="聚合包含成员"
                    ids={memberIds}
                    nodesById={nodesById}
                    summaryMap={summaryMap}
                    onSelect={onSelect}
                  />
                )}

                {!isCluster && (
                  <section className="border-t pt-3">
                    <details className="group">
                      <summary className="text-muted-foreground hover:text-foreground flex cursor-pointer items-center justify-between text-xs font-medium select-none">
                        <span>原始 JSON 载荷 {loadingFull ? "（加载完整数据中…）" : ""}</span>
                        <span className="text-[11px] underline opacity-75 group-open:hidden">展开查看</span>
                      </summary>
                      <div className="mt-2">
                        <div className="mb-1.5 flex justify-end">
                          <button
                            type="button"
                            onClick={copy}
                            className="text-muted-foreground hover:text-foreground text-xs transition-colors"
                          >
                            {copied ? "已复制" : "复制 JSON"}
                          </button>
                        </div>
                        <pre className="bg-muted/50 text-foreground max-h-80 max-w-full overflow-y-auto rounded-md border p-3 font-mono text-[11px] leading-relaxed break-all whitespace-pre-wrap">
                          {raw}
                        </pre>
                      </div>
                    </details>
                  </section>
                )}
              </div>
            </ScrollArea>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

function ExplorationGraphInner({
  taskId,
  nodes,
  edges,
  emptyHint = "暂无探索数据",
}: {
  taskId?: string;
  nodes: TaskNode[];
  edges: Edge[];
  emptyHint?: string;
}) {
  const rf = useReactFlow();
  const rfRef = React.useRef(rf);
  rfRef.current = rf;
  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<ExploreRFNode>([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<RFEdge>([]);

  const isLargeGraph = nodes.length > 25;
  const [viewMode, setViewMode] = React.useState<ViewMode>("backbone");
  const [wireStyle, setWireStyle] = React.useState<WireStyle>("default");
  const [showFactNodes, setShowFactNodes] = React.useState(false);
  const [focusId, setFocusId] = React.useState<string | null>(null);
  const [drawerNode, setDrawerNode] = React.useState<TaskNode | null>(null);
  const [isolatedNodeId, setIsolatedNodeId] = React.useState<string | null>(null);
  const [showMiniMap, setShowMiniMap] = React.useState(false);
  const [showHints, setShowHints] = React.useState(false);
  const [toolbarCollapsed, setToolbarCollapsed] = React.useState(false);
  React.useEffect(() => {
    if (typeof window !== "undefined" && window.innerWidth < 768) {
      setToolbarCollapsed(true);
    }
  }, []);
  const [searchQuery, setSearchQuery] = React.useState("");
  const [searchCursor, setSearchCursor] = React.useState(0);

  const parseCacheRef = React.useRef<
    Map<string, { sig: string; summary: string; headline: ParsedHeadline; memberIds: string[] }>
  >(new Map());

  const { nodesById, summaryMap, headlineMap, memberIdsMap } = React.useMemo(() => {
    const byId = new Map<string, TaskNode>();
    const sMap = new Map<string, string>();
    const hMap = new Map<string, ParsedHeadline>();
    const mMap = new Map<string, string[]>();
    const cache = parseCacheRef.current;

    for (const n of nodes) {
      byId.set(n.id, n);
      const sig = `${n.content_version ?? 0}:${(n.payload ?? "").length}:${(n.payload ?? "").slice(0, 48)}`;
      let entry = cache.get(n.id);
      if (!entry || entry.sig !== sig) {
        const parsed = parseNodeMeta(n);
        entry = {
          sig,
          summary: parsed.summary,
          headline: parsed.headline,
          memberIds: parsed.memberIds,
        };
        cache.set(n.id, entry);
      }
      sMap.set(n.id, entry.summary);
      hMap.set(n.id, entry.headline);
      if (entry.memberIds.length > 0) mMap.set(n.id, entry.memberIds);
    }
    return { nodesById: byId, summaryMap: sMap, headlineMap: hMap, memberIdsMap: mMap };
  }, [nodes]);

  const digestCollapsed = React.useMemo(() => collapseDigestGraph(nodes, edges), [nodes, edges]);
  const effectiveMode: ViewMode = isLargeGraph ? viewMode : "full";

  const {
    viewNodes,
    viewEdges,
    orphanHints,
    yieldedFactsByNode,
    basisFactsByNode,
    foldedGroups,
  } = React.useMemo(
    () =>
      buildCausalFlowGraph(
        digestCollapsed.viewNodes,
        digestCollapsed.viewEdges,
        effectiveMode,
        !isLargeGraph || showFactNodes,
        isolatedNodeId,
        summaryMap,
      ),
    [digestCollapsed, effectiveMode, isLargeGraph, showFactNodes, isolatedNodeId, summaryMap],
  );

  const combinedLookup = React.useMemo(() => {
    const byId = new Map(nodesById);
    const sMap = new Map(summaryMap);
    const hMap = new Map(headlineMap);
    const mMap = new Map(memberIdsMap);
    for (const vn of viewNodes) {
      if (!byId.has(vn.id)) {
        byId.set(vn.id, vn);
        const parsed = parseNodeMeta(vn);
        sMap.set(vn.id, parsed.summary);
        hMap.set(vn.id, parsed.headline);
        if (parsed.memberIds.length > 0) mMap.set(vn.id, parsed.memberIds);
      }
    }
    return { byId, sMap, hMap, mMap };
  }, [nodesById, summaryMap, headlineMap, memberIdsMap, viewNodes]);

  const { outAdj, inAdj } = React.useMemo(() => {
    const o = new Map<string, Edge[]>();
    const i = new Map<string, Edge[]>();
    for (const e of viewEdges) {
      const oa = o.get(e.src);
      if (oa) oa.push(e);
      else o.set(e.src, [e]);
      const ia = i.get(e.dst);
      if (ia) ia.push(e);
      else i.set(e.dst, [e]);
    }
    return { outAdj: o, inAdj: i };
  }, [viewEdges]);

  const lineage = React.useMemo(() => {
    if (!focusId) return null;
    const viewIdSet = new Set(viewNodes.map((n) => n.id));
    if (!viewIdSet.has(focusId)) return null;
    return collectLineageSet(focusId, outAdj, inAdj);
  }, [focusId, viewNodes, outAdj, inAdj]);

  const searchMatches = React.useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return [] as string[];
    const exactId = q.startsWith("#") ? q.slice(1) : "";
    const hits: string[] = [];
    for (const n of viewNodes) {
      if (exactId) {
        if (n.id === exactId) hits.push(n.id);
        continue;
      }
      const s = (combinedLookup.sMap.get(n.id) ?? "").toLowerCase();
      if (n.id === q || s.includes(q) || n.origin.toLowerCase().includes(q)) {
        hits.push(n.id);
      }
    }
    return hits;
  }, [searchQuery, viewNodes, combinedLookup.sMap]);

  const searchHitSet = React.useMemo(() => new Set(searchMatches), [searchMatches]);

  const handleToggleIsolate = React.useCallback((id: string) => {
    setIsolatedNodeId((prev) => (prev === id ? null : id));
    setFocusId(id);
  }, []);

  const layoutSig = React.useMemo(
    () =>
      `${effectiveMode}|${showFactNodes}|${isolatedNodeId ?? ""}|` +
      viewNodes.map((n) => n.id).join(",") +
      "#" +
      viewEdges.map((e) => `${e.src}>${e.dst}`).join(","),
    [effectiveMode, showFactNodes, isolatedNodeId, viewNodes, viewEdges],
  );

  const layoutMap = React.useMemo(() => computeLayout(viewNodes, viewEdges), [layoutSig]);
  const prevLayoutSigRef = React.useRef("");
  const cameraInitKeyRef = React.useRef("");

  React.useEffect(() => {
    const layoutChanged = prevLayoutSigRef.current !== layoutSig;
    prevLayoutSigRef.current = layoutSig;

    setDrawerNode((cur) => (cur ? (combinedLookup.byId.get(cur.id) ?? cur) : cur));

    const liveTargets = new Set(
      viewNodes.filter((n) => !n.inherited && n.type === "intent" && n.state === "running").map((n) => n.id),
    );

    const fallbackHeadline: ParsedHeadline = { headline: "节点", body: "" };

    setRfNodes((prev) => {
      const prevPos = layoutChanged ? null : new Map(prev.map((p) => [p.id, p.position]));
      return viewNodes.map((n) => {
        const inLineage = lineage ? lineage.nodes.has(n.id) : false;
        const dimmed = Boolean(lineage && !inLineage);
        const yCount = yieldedFactsByNode.get(n.id)?.length ?? 0;
        const fCount = foldedGroups.get(n.id)?.length ?? 0;
        return {
          id: n.id,
          type: "explore" as const,
          position: prevPos?.get(n.id) ?? layoutMap.get(n.id) ?? { x: 0, y: 0 },
          initialWidth: CARD_W,
          initialHeight: CARD_H,
          data: {
            node: n,
            parsed: combinedLookup.hMap.get(n.id) ?? fallbackHeadline,
            dimmed,
            highlighted: inLineage,
            searchHit: searchHitSet.has(n.id),
            yieldedFactCount: !showFactNodes ? yCount : 0,
            foldedCount: fCount,
          },
          sourcePosition: Position.Right,
          targetPosition: Position.Left,
        };
      });
    });

    const showAllEdgeLabels = viewEdges.length <= 36;
    setRfEdges(
      viewEdges.map((e, i) => {
        const color = relColor[e.rel] ?? "#6366f1";
        const edgeKey = `${e.src}|${e.rel}|${e.dst}`;
        const onSpotlight = lineage ? lineage.edges.has(edgeKey) : false;
        const dimmed = Boolean(lineage && !onSpotlight);
        const animated = liveTargets.has(e.dst) || (Boolean(focusId) && onSpotlight);
        const showLabel = showAllEdgeLabels || (Boolean(focusId) && onSpotlight);
        return {
          id: `e${i}-${e.src}-${e.dst}`,
          source: e.src,
          target: e.dst,
          label: showLabel ? (relLabel[e.rel] ?? e.rel) : undefined,
          type: wireStyle,
          animated,
          labelShowBg: false,
          labelStyle: showLabel ? { fontSize: 10, fontWeight: 600, fill: color } : undefined,
          style: {
            stroke: onSpotlight ? color : "#94a3b8",
            strokeWidth: onSpotlight ? 2.5 : 1.5,
            strokeOpacity: dimmed ? 0.08 : onSpotlight ? 0.92 : animated ? 0.8 : 0.36,
          },
          markerEnd: {
            type: MarkerType.ArrowClosed,
            color: onSpotlight ? color : "#94a3b8",
            width: 12,
            height: 12,
          },
        } satisfies RFEdge;
      }),
    );
  }, [
    layoutSig,
    layoutMap,
    viewNodes,
    viewEdges,
    yieldedFactsByNode,
    foldedGroups,
    showFactNodes,
    lineage,
    focusId,
    searchHitSet,
    wireStyle,
    combinedLookup,
    setRfNodes,
    setRfEdges,
  ]);

  const focusCameraOn = React.useCallback(
    (targetIds: string[], duration = 260) => {
      if (targetIds.length === 0) return;
      const pts = targetIds.map((id) => layoutMap.get(id)).filter((p): p is { x: number; y: number } => !!p);
      if (pts.length === 0) return;
      let minX = Infinity;
      let minY = Infinity;
      let maxX = -Infinity;
      let maxY = -Infinity;
      for (const p of pts) {
        if (p.x < minX) minX = p.x;
        if (p.y < minY) minY = p.y;
        if (p.x + CARD_W > maxX) maxX = p.x + CARD_W;
        if (p.y + CARD_H > maxY) maxY = p.y + CARD_H;
      }
      void rfRef.current.fitBounds(
        { x: minX - 50, y: minY - 50, width: maxX - minX + 100, height: maxY - minY + 100 },
        { padding: 0.12, duration },
      );
    },
    [layoutMap],
  );

  React.useEffect(() => {
    if (viewNodes.length === 0) return;
    const camKey = `${taskId ?? "sub"}:${effectiveMode}:${showFactNodes}:${isolatedNodeId ?? ""}`;
    if (cameraInitKeyRef.current === camKey) return;
    cameraInitKeyRef.current = camKey;

    const timer = window.setTimeout(() => {
      if (viewNodes.length <= 32) {
        void rfRef.current.fitView({ padding: 0.18, maxZoom: 0.98, duration: 220 });
        return;
      }
      // Frame origin + first 2 causal stages at a comfortable readable zoom (~0.75-0.9)
      const originNode = viewNodes.find((n) => viewKind(n) === "begin") ?? viewNodes[0];
      const originPos = layoutMap.get(originNode.id);
      if (originPos) {
        const stageWindow = viewNodes
          .filter((n) => {
            const p = layoutMap.get(n.id);
            return p && p.x <= originPos.x + 2.4 * (CARD_W + COL_GAP) && Math.abs(p.y - originPos.y) <= 3.6 * ROW_H;
          })
          .slice(0, 14)
          .map((n) => n.id);
        focusCameraOn(stageWindow.length > 0 ? stageWindow : [originNode.id], 220);
      }
    }, 50);

    return () => window.clearTimeout(timer);
  }, [taskId, effectiveMode, showFactNodes, isolatedNodeId, viewNodes, layoutMap, focusCameraOn]);

  const jumpToMatch = React.useCallback(
    (idx: number) => {
      if (searchMatches.length === 0) return;
      const safeIdx = ((idx % searchMatches.length) + searchMatches.length) % searchMatches.length;
      setSearchCursor(safeIdx);
      const id = searchMatches[safeIdx];
      setFocusId(id);
      const p = layoutMap.get(id);
      if (p) {
        void rfRef.current.setCenter(p.x + CARD_W / 2, p.y + CARD_H / 2, { zoom: 0.92, duration: 260 });
      }
    },
    [searchMatches, layoutMap],
  );

  const jumpToOrigin = React.useCallback(() => {
    const originNode = viewNodes.find((n) => viewKind(n) === "begin") ?? viewNodes[0];
    if (!originNode) return;
    const p = layoutMap.get(originNode.id);
    if (p) {
      void rfRef.current.setCenter(p.x + CARD_W / 2, p.y + CARD_H / 2, { zoom: 0.88, duration: 260 });
    }
  }, [viewNodes, layoutMap]);

  const jumpToFrontier = React.useCallback(() => {
    const active = viewNodes
      .filter((n) => viewKind(n) === "finding" || (n.type === "intent" && (n.state === "running" || n.state === "open")))
      .slice(0, 10)
      .map((n) => n.id);
    if (active.length > 0) {
      focusCameraOn(active, 260);
    } else {
      jumpToOrigin();
    }
  }, [viewNodes, focusCameraOn, jumpToOrigin]);

  const isEmpty = viewNodes.length === 0;
  const totalFactCount = React.useMemo(
    () => nodes.filter((n) => viewKind(n) === "fact").length,
    [nodes],
  );

  return (
    <>
      <ReactFlow
        nodes={rfNodes}
        edges={rfEdges}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onNodeClick={(_, rfNode) => {
          setFocusId(rfNode.id);
          setDrawerNode(rfNode.data.node);
        }}
        onPaneClick={() => {
          setFocusId(null);
        }}
        nodeTypes={nodeTypes}
        proOptions={{ hideAttribution: true }}
        onlyRenderVisibleElements
        minZoom={0.12}
        maxZoom={1.5}
        className="!bg-[#f5f7fb] dark:!bg-neutral-950"
      >
        <Background
          variant={BackgroundVariant.Dots}
          gap={20}
          size={1.1}
          className="text-slate-300/70 dark:text-neutral-800"
        />
        <Controls
          showInteractive={false}
          className="!rounded-xl !border !shadow-sm [&>button]:!border-border [&>button]:!bg-card [&>button:hover]:!bg-accent [&_svg]:!fill-foreground"
        />
        {(showMiniMap || (!isLargeGraph && viewNodes.length > 0)) && viewNodes.length <= 500 && (
          <MiniMap
            pannable
            zoomable
            className="!bg-card/95 !hidden !rounded-xl !border !shadow-sm backdrop-blur md:!block"
            maskColor="rgb(148 163 184 / 0.16)"
            nodeColor={(node) => {
              const data = node.data as ExploreNodeData | undefined;
              const k = data?.node ? viewKind(data.node) : "intent";
              return typeMeta[k]?.hex ?? "#94a3b8";
            }}
            nodeStrokeWidth={0}
            nodeBorderRadius={6}
          />
        )}

        <Panel position="top-left" className="!m-3 max-w-[calc(100%-24px)]">
          <div className="bg-background/90 flex flex-col gap-2 rounded-2xl border border-slate-200/80 p-2.5 text-xs shadow-md backdrop-blur-md dark:border-neutral-800">
            <div className="flex flex-wrap items-center gap-1.5">
              {isLargeGraph && (
                <div className="bg-muted/80 inline-flex items-center rounded-xl p-0.5">
                  {(
                    [
                      { id: "backbone", label: "主干推演" },
                      { id: "valuable", label: "核心价值链" },
                      { id: "frontier", label: "活跃前沿" },
                      { id: "full", label: "全量节点" },
                    ] as Array<{ id: ViewMode; label: string }>
                  ).map((m) => (
                    <button
                      key={m.id}
                      type="button"
                      onClick={() => {
                        setViewMode(m.id);
                        setIsolatedNodeId(null);
                      }}
                      className={cn(
                        "rounded-lg px-2.5 py-1 text-[11px] font-medium transition-all",
                        viewMode === m.id && !isolatedNodeId
                          ? "bg-background text-foreground shadow-xs"
                          : "text-muted-foreground hover:text-foreground",
                      )}
                    >
                      {m.label}
                    </button>
                  ))}
                </div>
              )}

              <span className="text-muted-foreground px-1.5 text-[11px] tabular-nums">
                {viewNodes.length} 主干节点 · {viewEdges.length} 链路
                {!showFactNodes && totalFactCount > 0 ? `（${totalFactCount} 条事实已内嵌至意图徽章）` : ""}
              </span>

              {isolatedNodeId && (
                <Badge variant="secondary" className="gap-1 bg-indigo-500/15 text-indigo-700 dark:text-indigo-300">
                  单链聚焦 #{isolatedNodeId}
                  <button
                    type="button"
                    onClick={() => setIsolatedNodeId(null)}
                    className="ml-0.5 rounded-full hover:opacity-75"
                  >
                    <X className="size-3" />
                  </button>
                </Badge>
              )}

              {focusId && !isolatedNodeId && (
                <Badge variant="outline" className="gap-1 text-[11px]">
                  锁定高亮 #{focusId.replace(/^cluster:[^:]+:/, "组")}
                  <button
                    type="button"
                    onClick={() => setFocusId(null)}
                    className="ml-0.5 hover:opacity-75"
                  >
                    <X className="size-3" />
                  </button>
                </Badge>
              )}

              <button
                type="button"
                onClick={() => setToolbarCollapsed((v) => !v)}
                className="text-muted-foreground hover:text-foreground ml-auto inline-flex items-center gap-0.5 rounded-lg px-1.5 py-0.5 text-[11px]"
                title={toolbarCollapsed ? "展开控制栏" : "收起控制栏"}
              >
                {toolbarCollapsed ? <ChevronDown className="size-3.5" /> : <ChevronUp className="size-3.5" />}
              </button>
            </div>

            {!toolbarCollapsed && (
              <>
                {isLargeGraph && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    <div className="relative flex items-center">
                      <Search className="text-muted-foreground pointer-events-none absolute left-2.5 size-3" />
                      <Input
                        value={searchQuery}
                        onChange={(e) => {
                          setSearchQuery(e.target.value);
                          setSearchCursor(0);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") {
                            e.preventDefault();
                            jumpToMatch(searchCursor + (e.shiftKey ? -1 : 0));
                            setSearchCursor((c) => c + 1);
                          }
                        }}
                        placeholder="搜索 #ID / 关键词回车定位…"
                        className="h-7 w-full rounded-lg pl-7 pr-2 text-base sm:w-48 md:text-[11px]"
                      />
                    </div>
                    {searchQuery.trim() !== "" && (
                      <button
                        type="button"
                        onClick={() => jumpToMatch(searchCursor + 1)}
                        className="bg-amber-500/15 text-amber-700 dark:text-amber-300 rounded-md px-2 py-0.5 text-[11px] font-medium tabular-nums"
                      >
                        {searchMatches.length > 0 ? `命中 ${searchMatches.length} · 下一个` : "无匹配"}
                      </button>
                    )}

                    <Button size="sm" variant="outline" className="h-7 gap-1 rounded-lg px-2 text-[11px]" onClick={jumpToOrigin}>
                      <Flag className="size-3" />
                      起点
                    </Button>
                    <Button size="sm" variant="outline" className="h-7 gap-1 rounded-lg px-2 text-[11px]" onClick={jumpToFrontier}>
                      <Crosshair className="size-3" />
                      前沿/发现
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 gap-1 rounded-lg px-2 text-[11px]"
                      onClick={() => void rfRef.current.fitView({ padding: 0.14, duration: 260 })}
                    >
                      <Maximize2 className="size-3" />
                      全览
                    </Button>

                    {effectiveMode !== "full" && (
                      <Button
                        size="sm"
                        variant={showFactNodes ? "secondary" : "ghost"}
                        className="h-7 gap-1 rounded-lg px-2 text-[11px]"
                        onClick={() => setShowFactNodes((v) => !v)}
                        title="切换是否在画布上独立展开中间事实卡片"
                      >
                        <Sparkles className="size-3 text-amber-500" />
                        {showFactNodes ? "隐藏独立事实卡" : "展开事实节点"}
                      </Button>
                    )}

                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-7 rounded-lg px-2 text-[11px]"
                      onClick={() => setWireStyle((w) => (w === "default" ? "smoothstep" : "default"))}
                    >
                      {wireStyle === "default" ? "流线曲率" : "直角折线"}
                    </Button>

                    {viewNodes.length <= 500 && (
                      <Button
                        size="sm"
                        variant={showMiniMap ? "secondary" : "ghost"}
                        className="h-7 gap-1 rounded-lg px-2 text-[11px]"
                        onClick={() => setShowMiniMap((v) => !v)}
                      >
                        <MapIcon className="size-3" />
                        缩略图
                      </Button>
                    )}

                    {orphanHints.length > 0 && (
                      <Button
                        size="sm"
                        variant={showHints ? "secondary" : "outline"}
                        className="h-7 gap-1 rounded-lg px-2 text-[11px]"
                        onClick={() => setShowHints((v) => !v)}
                      >
                        <Lightbulb className="size-3 text-violet-500" />
                        战略提示 ({orphanHints.length})
                      </Button>
                    )}
                  </div>
                )}

                {showHints && orphanHints.length > 0 && (
                  <div className="bg-muted/40 flex max-h-28 flex-wrap gap-1.5 overflow-y-auto rounded-xl border p-2">
                    {orphanHints.map((h) => (
                      <button
                        key={h.id}
                        type="button"
                        onClick={() => setDrawerNode(h)}
                        className="hover:bg-accent inline-flex max-w-64 items-center gap-1 truncate rounded-lg border bg-white px-2 py-0.5 text-[11px] dark:bg-neutral-900"
                        title={summaryMap.get(h.id) ?? ""}
                      >
                        <Lightbulb className="size-3 shrink-0 text-violet-500" />
                        <span className="truncate">#{h.id} {summaryMap.get(h.id) || "提示"}</span>
                      </button>
                    ))}
                  </div>
                )}

                {isEmpty && <span className="text-muted-foreground">{emptyHint}</span>}

                <div className="border-border/50 flex flex-wrap items-center gap-x-3 gap-y-1 border-t pt-1.5">
                  {(["begin", "goal", "intent", "finding", "digest"] as ExploreKind[]).map((k) => {
                    const m = typeMeta[k];
                    const Icon = m.icon;
                    return (
                      <span key={k} className="text-foreground inline-flex items-center gap-1">
                        <span className={cn("flex size-3.5 items-center justify-center rounded", m.iconBg)}>
                          <Icon className="size-2 text-white" />
                        </span>
                        <span className="text-[11px]">{m.label}</span>
                      </span>
                    );
                  })}
                  <span className="text-border">|</span>
                  {Object.entries(relLabel).map(([k, v]) => (
                    <span key={k} className="text-muted-foreground inline-flex items-center gap-1 text-[11px]">
                      <span className="h-0.5 w-3.5 rounded-full" style={{ backgroundColor: relColor[k] }} />
                      {v}
                    </span>
                  ))}
                </div>
              </>
            )}
          </div>
        </Panel>
      </ReactFlow>

      <NodeDetailSheet
        taskId={taskId}
        node={drawerNode}
        nodesById={combinedLookup.byId}
        summaryMap={combinedLookup.sMap}
        memberIdsMap={combinedLookup.mMap}
        yieldedFactsByNode={yieldedFactsByNode}
        basisFactsByNode={basisFactsByNode}
        isolatedNodeId={isolatedNodeId}
        onToggleIsolate={handleToggleIsolate}
        onSelect={setDrawerNode}
        onOpenChange={(o) => !o && setDrawerNode(null)}
      />
    </>
  );
}

export function ExplorationGraph({
  taskId,
  nodes,
  edges,
  className,
  emptyHint,
}: {
  taskId?: string;
  nodes: TaskNode[];
  edges: Edge[];
  className?: string;
  emptyHint?: string;
}) {
  return (
    <div className={cn("relative isolate w-full overflow-hidden rounded-xl", className)}>
      <ReactFlowProvider>
        <ExplorationGraphInner taskId={taskId} nodes={nodes} edges={edges} emptyHint={emptyHint} />
      </ReactFlowProvider>
    </div>
  );
}
