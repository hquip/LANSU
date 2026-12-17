"use client";

import { type FormEvent, useState } from "react";

import { ChevronRight, Plus, Search, Terminal } from "lucide-react";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";

import {
  AuditEmpty,
  AuditHeader,
  type AuditStatus,
  AuditStatusLabel,
  auditStatuses,
} from "../_components/audit-layout";

type EvidenceRecord = {
  id: string;
  title: string;
  asset: string;
  file: string;
  task: string;
  source: string;
  status: AuditStatus;
  note: string;
};

const initialRecords: EvidenceRecord[] = [
  {
    id: "WEB-001",
    title: "站点目录出现未知文件",
    asset: "门户应用",
    file: "/srv/portal/public/cache/untracked.txt",
    task: "IR-104",
    source: "文件完整性监测",
    status: "pending",
    note: "等待核对文件指纹和最近一次发布清单。",
  },
  {
    id: "WEB-002",
    title: "可疑文件隔离复核",
    asset: "文件管理应用",
    file: "/srv/files/incoming/unknown.dat",
    task: "IR-103",
    source: "事件处置",
    status: "reviewing",
    note: "已保留隔离记录。正在补齐文件出现前后的访问日志。",
  },
  {
    id: "WEB-003",
    title: "发布模板变更复核",
    asset: "帮助中心",
    file: "/srv/help/templates/index.html",
    task: "IR-102",
    source: "人工复核",
    status: "closed",
    note: "发布记录与存档文件指纹一致。",
  },
];

const sourceOptions = ["文件完整性监测", "事件处置", "人工复核"];

function RegisterEvidence({ onAdd }: { onAdd: (record: Omit<EvidenceRecord, "id" | "status">) => void }) {
  const [open, setOpen] = useState(false);
  const [error, setError] = useState("");

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const title = String(data.get("title") ?? "").trim();
    const task = String(data.get("task") ?? "").trim();
    const file = String(data.get("file") ?? "").trim();
    if (!title || !task || !file) {
      setError("请填写事件名称、任务 ID 和观测文件路径。");
      return;
    }
    onAdd({
      title,
      task,
      file,
      asset: String(data.get("asset") ?? "").trim(),
      source: String(data.get("source") ?? sourceOptions[0]),
      note: String(data.get("note") ?? "").trim(),
    });
    setOpen(false);
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setError("");
        setOpen(next);
      }}
    >
      <DialogTrigger asChild>
        <Button>
          <Plus aria-hidden="true" /> 登记证据
        </Button>
      </DialogTrigger>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle className="pr-8">登记 WebShell 事件证据</DialogTitle>
          <DialogDescription>本次登记保存在当前页面会话。</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit} className="space-y-4">
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="evidence-task">任务 ID</Label>
              <Input id="evidence-task" name="task" placeholder="例如 IR-105" maxLength={48} required />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="evidence-asset">资产（可选）</Label>
              <Input id="evidence-asset" name="asset" placeholder="应用名或资产 ID" maxLength={64} />
            </div>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="evidence-title">事件名称</Label>
            <Input id="evidence-title" name="title" maxLength={96} required />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="evidence-file">观测文件路径</Label>
            <Input id="evidence-file" name="file" maxLength={240} required />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="evidence-source">发现来源</Label>
            <Select name="source" defaultValue={sourceOptions[0]}>
              <SelectTrigger id="evidence-source" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {sourceOptions.map((source) => (
                  <SelectItem key={source} value={source}>
                    {source}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="evidence-note">备注（可选）</Label>
            <Textarea id="evidence-note" name="note" maxLength={500} />
          </div>
          {error && (
            <p role="alert" className="text-destructive text-sm">
              {error}
            </p>
          )}
          <DialogFooter>
            <DialogClose asChild>
              <Button type="button" variant="outline">
                取消
              </Button>
            </DialogClose>
            <Button type="submit">保存</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function EvidenceRow({ record }: { record: EvidenceRecord }) {
  const fields = [
    ["记录编号", record.id],
    ["任务 ID", record.task],
    ["资产", record.asset || "—"],
    ["来源", record.source],
  ];

  return (
    <Sheet>
      <TableRow>
        <TableCell className="hidden pl-4 font-mono text-muted-foreground text-xs sm:table-cell">{record.id}</TableCell>
        <TableCell className="whitespace-normal pl-4 sm:pl-2">
          <div className="wrap-break-word font-medium">{record.title}</div>
          <div className="font-mono text-muted-foreground text-xs sm:hidden">{record.id}</div>
        </TableCell>
        <TableCell className="wrap-break-word hidden max-w-36 whitespace-normal md:table-cell">
          {record.asset || "—"}
        </TableCell>
        <TableCell className="wrap-break-word hidden max-w-64 whitespace-normal font-mono text-muted-foreground text-xs xl:table-cell">
          {record.file}
        </TableCell>
        <TableCell className="hidden md:table-cell">
          <div className="wrap-break-word max-w-30 whitespace-normal">{record.task}</div>
          <div className="text-muted-foreground text-xs">{record.source}</div>
        </TableCell>
        <TableCell>
          <AuditStatusLabel status={record.status} />
        </TableCell>
        <TableCell className="pr-3 text-right">
          <SheetTrigger asChild>
            <Button size="icon-sm" variant="ghost" title="查看详情" aria-label={`查看详情：${record.title}`}>
              <ChevronRight aria-hidden="true" />
            </Button>
          </SheetTrigger>
        </TableCell>
      </TableRow>
      <SheetContent className="w-full overflow-y-auto data-[side=right]:w-full data-[side=right]:sm:max-w-md">
        <SheetHeader className="gap-2 border-b p-5">
          <AuditStatusLabel status={record.status} />
          <SheetTitle className="wrap-break-word pr-8 text-lg">{record.title}</SheetTitle>
          <SheetDescription>事件证据详情</SheetDescription>
        </SheetHeader>
        <dl className="grid grid-cols-1 gap-4 px-5 sm:grid-cols-2">
          {fields.map(([label, value]) => (
            <div key={label} className="min-w-0 space-y-1">
              <dt className="text-muted-foreground text-xs">{label}</dt>
              <dd className="wrap-break-word">{value}</dd>
            </div>
          ))}
          <div className="col-span-2 min-w-0 space-y-1">
            <dt className="text-muted-foreground text-xs">观测文件路径</dt>
            <dd className="wrap-break-word font-mono text-xs">{record.file}</dd>
          </div>
        </dl>
        <div className="mx-5 space-y-1 border-t pt-3 pb-5">
          <h3 className="font-medium">备注</h3>
          <p className="wrap-break-word whitespace-pre-wrap text-muted-foreground">{record.note || "暂无备注"}</p>
        </div>
      </SheetContent>
    </Sheet>
  );
}

export default function WebShellsPage() {
  const [records, setRecords] = useState(initialRecords);
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState("all");
  const keyword = query.trim().toLowerCase();
  const visible = records.filter(
    (record) =>
      (status === "all" || record.status === status) &&
      [record.id, record.title, record.asset, record.file, record.task, record.source, record.note].some((value) =>
        value.toLowerCase().includes(keyword),
      ),
  );

  function addEvidence(record: Omit<EvidenceRecord, "id" | "status">) {
    setRecords((current) => [
      { ...record, id: `WEB-${String(current.length + 1).padStart(3, "0")}`, status: "pending" },
      ...current,
    ]);
    setQuery("");
    setStatus("all");
  }

  return (
    <div className="min-w-0 space-y-4">
      <AuditHeader title="WebShell 台账" icon={<Terminal />}>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <ul aria-label="复核状态统计" className="flex flex-wrap items-center gap-3 text-muted-foreground">
            {auditStatuses.map((key) => (
              <li key={key} className="flex items-center gap-1.5">
                <AuditStatusLabel status={key} />
                <span className="text-foreground text-xs tabular-nums">
                  {records.filter((record) => record.status === key).length}
                </span>
              </li>
            ))}
          </ul>
          <RegisterEvidence onAdd={addEvidence} />
        </div>
      </AuditHeader>

      <section aria-label="事件证据列表" className="min-w-0 rounded-lg border bg-card">
        <div className="flex flex-wrap items-center gap-2 border-b p-3">
          <div className="relative min-w-40 flex-1">
            <Search
              aria-hidden="true"
              className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground"
            />
            <Input
              type="search"
              aria-label="搜索事件证据"
              placeholder="搜索名称、文件路径、资产或备注"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              className="pl-8"
            />
          </div>
          <Select value={status} onValueChange={setStatus}>
            <SelectTrigger aria-label="复核状态" className="w-31">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">全部状态</SelectItem>
              {auditStatuses.map((key) => (
                <SelectItem value={key} key={key}>
                  <AuditStatusLabel status={key} />
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <span role="status" className="ml-auto shrink-0 text-muted-foreground text-xs tabular-nums">
            {visible.length} 条
          </span>
        </div>
        <Table>
          <TableHeader className="bg-muted/30">
            <TableRow>
              <TableHead className="hidden pl-4 sm:table-cell">ID</TableHead>
              <TableHead className="pl-4 sm:pl-2">事件名称</TableHead>
              <TableHead className="hidden md:table-cell">资产</TableHead>
              <TableHead className="hidden xl:table-cell">观测文件</TableHead>
              <TableHead className="hidden md:table-cell">任务 / 来源</TableHead>
              <TableHead>复核状态</TableHead>
              <TableHead className="pr-4 text-right">操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {visible.map((record) => (
              <EvidenceRow key={record.id} record={record} />
            ))}
            {visible.length === 0 && (
              <TableRow>
                <TableCell colSpan={7} className="p-0">
                  <AuditEmpty>没有符合筛选条件的记录</AuditEmpty>
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </section>
    </div>
  );
}
