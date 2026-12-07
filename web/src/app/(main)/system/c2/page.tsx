"use client";

import { type FormEvent, useState } from "react";

import { ChevronRight, Radio, Save } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";

import { AuditEmpty, AuditHeader, AuditPanel, type AuditStatus, AuditStatusLabel } from "../_components/audit-layout";

const sources = [
  { id: "gateway", title: "办公网关", category: "网关日志", lastSeen: "12-06 10:18" },
  { id: "endpoint", title: "终端检测", category: "终端日志", lastSeen: "12-06 09:54" },
  { id: "archive", title: "历史复核", category: "事件归档", lastSeen: "12-05 15:42" },
];

const severityLabels = { high: "高", medium: "中", low: "低" };

type NetworkAlert = {
  id: string;
  source: string;
  title: string;
  scope: string;
  time: string;
  severity: keyof typeof severityLabels;
  status: AuditStatus;
  summary: string;
  note: string;
};

const sampleAlerts: NetworkAlert[] = [
  {
    id: "NET-001",
    source: "gateway",
    title: "异常周期性外联",
    scope: "办公终端组",
    time: "12-06 10:18",
    severity: "high",
    status: "pending",
    summary: "网关观察到办公终端在固定时间间隔内发起短连接，偏离该终端组的常态流量。",
    note: "",
  },
  {
    id: "NET-002",
    source: "endpoint",
    title: "外联告警与终端日志关联",
    scope: "运维终端组",
    time: "12-06 09:54",
    severity: "medium",
    status: "reviewing",
    summary: "终端日志与网关告警在时间上吻合，正在核对同一时间段内的软件更新记录。",
    note: "已保留终端与网关两侧的时间线。",
  },
  {
    id: "NET-003",
    source: "archive",
    title: "已归档的更新服务告警",
    scope: "测试终端组",
    time: "12-05 15:42",
    severity: "low",
    status: "closed",
    summary: "定时更新产生的外联流量触发了网络告警。",
    note: "应用签名、更新计划与网关日志一致，按正常业务流量结案。",
  },
];

const severityFilters = [
  { id: "all", label: "全部级别" },
  { id: "medium", label: "中及以上" },
  { id: "high", label: "仅高风险" },
];

export default function C2Page() {
  const [alerts, setAlerts] = useState(sampleAlerts);
  const [sourceId, setSourceId] = useState("all");
  const [selectedId, setSelectedId] = useState(sampleAlerts[0].id);
  const [severity, setSeverity] = useState("all");
  const [draftSeverity, setDraftSeverity] = useState("all");
  const [savedNote, setSavedNote] = useState("");
  const visible = alerts.filter(
    (alert) =>
      severity === "all" || alert.severity === "high" || (severity === "medium" && alert.severity === "medium"),
  );
  const sourceAlerts = visible.filter((alert) => sourceId === "all" || alert.source === sourceId);
  const selected = sourceAlerts.find((alert) => alert.id === selectedId) ?? sourceAlerts[0];

  function selectAlert(alert: NetworkAlert) {
    if (sourceId !== "all") setSourceId(alert.source);
    setSelectedId(alert.id);
  }

  function saveReview(event: FormEvent<HTMLFormElement>, alert: NetworkAlert) {
    event.preventDefault();
    const note = String(new FormData(event.currentTarget).get("note") ?? "").trim();
    if (!note) return;
    setAlerts((current) =>
      current.map((item) =>
        item.id === alert.id ? { ...item, note, status: item.status === "pending" ? "reviewing" : item.status } : item,
      ),
    );
    setSavedNote(alert.id);
  }

  return (
    <div className="min-w-0 space-y-4">
      <AuditHeader title="监听器 / C2" icon={<Radio />} />

      <AuditPanel
        title="C2 检测源"
        action={
          <Button size="sm" variant="outline" onClick={() => setSourceId("all")} aria-pressed={sourceId === "all"}>
            全部检测源
          </Button>
        }
      >
        <Table>
          <TableHeader className="bg-muted/30">
            <TableRow>
              <TableHead className="pl-4">名称</TableHead>
              <TableHead className="hidden sm:table-cell">来源</TableHead>
              <TableHead>告警数</TableHead>
              <TableHead className="hidden md:table-cell">最近更新</TableHead>
              <TableHead className="pr-4 text-right">操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {sources.map((source) => (
              <TableRow key={source.id} data-state={sourceId === source.id ? "selected" : undefined}>
                <TableCell className="pl-4 font-medium">{source.title}</TableCell>
                <TableCell className="hidden text-muted-foreground sm:table-cell">{source.category}</TableCell>
                <TableCell className="tabular-nums">
                  {visible.filter((alert) => alert.source === source.id).length}
                </TableCell>
                <TableCell className="hidden text-muted-foreground md:table-cell">{source.lastSeen}</TableCell>
                <TableCell className="pr-4 text-right">
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-label={`筛选${source.title}`}
                    aria-pressed={sourceId === source.id}
                    onClick={() => setSourceId(source.id)}
                  >
                    筛选 <ChevronRight aria-hidden="true" />
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>

        <div className="grid min-w-0 divide-y border-t md:grid-cols-2 md:divide-x md:divide-y-0">
          <section aria-label="关联告警" className="min-w-0 px-4 py-3">
            <div className="mb-2 flex items-center justify-between gap-2">
              <h3 className="font-medium">关联告警</h3>
              <span className="text-muted-foreground text-xs tabular-nums">{sourceAlerts.length} 条</span>
            </div>
            {sourceAlerts.length ? (
              <ul className="divide-y">
                {sourceAlerts.map((alert) => (
                  <li key={alert.id}>
                    <button
                      type="button"
                      aria-pressed={selected?.id === alert.id}
                      onClick={() => selectAlert(alert)}
                      className="flex w-full items-center justify-between gap-2 rounded-md px-2 py-2 text-left text-sm hover:bg-muted focus-visible:outline focus-visible:outline-ring aria-pressed:bg-muted"
                    >
                      <span className="wrap-break-word min-w-0">{alert.title}</span>
                      <AuditStatusLabel status={alert.status} />
                    </button>
                  </li>
                ))}
              </ul>
            ) : (
              <AuditEmpty>当前筛选下没有告警</AuditEmpty>
            )}
          </section>

          <section aria-label="告警复核" className="min-w-0 px-4 py-3">
            <h3 id="c2-review-title" className="mb-2 font-medium">
              告警复核
            </h3>
            {selected ? (
              <form key={selected.id} onSubmit={(event) => saveReview(event, selected)} className="space-y-2">
                <div className="flex flex-wrap items-center gap-2">
                  <p className="font-medium text-sm">{selected.title}</p>
                  <Badge variant="outline">{selected.id}</Badge>
                </div>
                <p className="text-muted-foreground text-sm">{selected.summary}</p>
                <Label htmlFor="c2-review-note">复核备注</Label>
                <Textarea id="c2-review-note" name="note" defaultValue={selected.note} maxLength={500} required />
                <div className="flex flex-wrap items-center gap-2">
                  <Button size="sm" variant="outline" type="submit">
                    <Save aria-hidden="true" /> 保存复核
                  </Button>
                  {savedNote === selected.id && (
                    <span role="status" className="text-muted-foreground text-xs">
                      复核已保存
                    </span>
                  )}
                </div>
              </form>
            ) : (
              <AuditEmpty>没有可复核的告警</AuditEmpty>
            )}
          </section>
        </div>
      </AuditPanel>

      <AuditPanel title="告警显示设置">
        <div className="flex flex-wrap items-end gap-3 p-4">
          <div className="grid gap-1.5">
            <Label htmlFor="c2-level">风险级别</Label>
            <Select value={draftSeverity} onValueChange={setDraftSeverity}>
              <SelectTrigger id="c2-level" className="w-36">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {severityFilters.map((filter) => (
                  <SelectItem key={filter.id} value={filter.id}>
                    {filter.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <Button disabled={severity === draftSeverity} onClick={() => setSeverity(draftSeverity)}>
            应用筛选
          </Button>
          <span role="status" className="self-end pb-1.5 text-muted-foreground text-xs">
            当前显示：{severityFilters.find((filter) => filter.id === severity)?.label}
          </span>
        </div>
      </AuditPanel>

      <AuditPanel title="回连告警" action={<span className="text-muted-foreground text-xs">{visible.length} 条</span>}>
        <Table>
          <TableHeader className="bg-muted/30">
            <TableRow>
              <TableHead className="pl-4">事件</TableHead>
              <TableHead className="hidden sm:table-cell">终端范围</TableHead>
              <TableHead>风险</TableHead>
              <TableHead className="hidden md:table-cell">检测时间</TableHead>
              <TableHead className="pr-4 text-right">操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {visible.map((alert) => (
              <TableRow key={alert.id}>
                <TableCell className="whitespace-normal pl-4">{alert.title}</TableCell>
                <TableCell className="hidden sm:table-cell">{alert.scope}</TableCell>
                <TableCell>{severityLabels[alert.severity]}</TableCell>
                <TableCell className="hidden text-muted-foreground md:table-cell">{alert.time}</TableCell>
                <TableCell className="pr-4 text-right">
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-label={`复核${alert.title}`}
                    onClick={() => {
                      selectAlert(alert);
                      document.getElementById("c2-review-title")?.scrollIntoView({ block: "nearest" });
                    }}
                  >
                    查看 <ChevronRight aria-hidden="true" />
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </AuditPanel>
    </div>
  );
}
