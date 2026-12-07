"use client";

import { type FormEvent, useState } from "react";

import { Eye, FileCheck, Package } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

import { AuditEmpty, AuditHeader, AuditPanel } from "../_components/audit-layout";

const templates = [
  {
    id: "text",
    label: "纯文本对照",
    format: "TXT",
    content: "LANSU audit fixture\nClassification: benign sample\nPurpose: verify text handling\n",
  },
  {
    id: "json",
    label: "结构化扫描记录",
    format: "JSON",
    content: JSON.stringify(
      { schema: "lansu.audit-fixture/v1", kind: "scan-record", classification: "benign", result: "clean" },
      null,
      2,
    ),
  },
  {
    id: "csv",
    label: "文件清单样本",
    format: "CSV",
    content: "name,classification,bytes\nreadme.txt,benign,128\nindex.json,benign,64\n",
  },
];

type Sample = {
  id: string;
  name: string;
  task: string;
  template: (typeof templates)[number];
  hash: string;
  size: number;
};

export default function PayloadLabPage() {
  const [templateId, setTemplateId] = useState(templates[0].id);
  const [history, setHistory] = useState<Sample[]>([]);
  const [selectedId, setSelectedId] = useState("");
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");
  const selected = history.find((sample) => sample.id === selectedId);

  async function createSample(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const template = templates.find((item) => item.id === templateId);
    if (!template || working) return;
    const form = new FormData(event.currentTarget);
    const name = String(form.get("name") ?? "").trim() || template.label;
    const task = String(form.get("task") ?? "").trim();
    const bytes = new TextEncoder().encode(template.content);
    setError("");
    setWorking(true);
    try {
      const digest = await crypto.subtle.digest("SHA-256", bytes);
      const hash = Array.from(new Uint8Array(digest), (value) => value.toString(16).padStart(2, "0")).join("");
      const id = `LAB-${String(history.length + 1).padStart(3, "0")}`;
      setHistory((current) => [{ id, name, task, template, hash, size: bytes.length }, ...current]);
      setSelectedId(id);
    } catch {
      setError("无法计算样本指纹，请通过本地预览或 HTTPS 打开本页。");
    } finally {
      setWorking(false);
    }
  }

  return (
    <div className="min-w-0 space-y-4">
      <AuditHeader title="载荷实验室" icon={<Package />} />

      <AuditPanel title="样本模板">
        <div className="grid min-w-0 divide-y lg:grid-cols-2 lg:divide-x lg:divide-y-0">
          <form onSubmit={createSample} className="min-w-0 space-y-4 p-4">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div className="min-w-0 space-y-1.5">
                <Label htmlFor="sample-template">模板</Label>
                <Select value={templateId} onValueChange={setTemplateId}>
                  <SelectTrigger id="sample-template" className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {templates.map((template) => (
                      <SelectItem key={template.id} value={template.id}>
                        {template.label} ({template.format})
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="min-w-0 space-y-1.5">
                <Label htmlFor="sample-task">任务 ID（可选）</Label>
                <Input id="sample-task" name="task" maxLength={48} />
              </div>
              <div className="min-w-0 space-y-1.5 sm:col-span-2">
                <Label htmlFor="sample-name">样本名称（可选）</Label>
                <Input id="sample-name" name="name" maxLength={64} />
              </div>
            </div>
            <Button type="submit" disabled={working}>
              <FileCheck aria-hidden="true" /> {working ? "计算指纹中…" : "生成演示样本"}
            </Button>
            {error && (
              <p role="alert" className="text-destructive text-sm">
                {error}
              </p>
            )}
          </form>

          <section aria-labelledby="sample-preview-title" className="min-w-0 space-y-2 p-4">
            <div className="flex items-center justify-between gap-2">
              <h3 id="sample-preview-title" className="font-medium text-sm">
                样本预览
              </h3>
              {selected && (
                <span className="font-mono text-muted-foreground text-xs">
                  {selected.id} · {selected.template.format}
                </span>
              )}
            </div>
            <div className="min-h-28 min-w-0 rounded-md border bg-muted/25">
              {selected ? (
                <pre className="wrap-break-word whitespace-pre-wrap px-3 py-2.5 font-mono text-xs leading-relaxed">
                  {selected.template.content}
                </pre>
              ) : (
                <AuditEmpty>尚未生成样本</AuditEmpty>
              )}
            </div>
            {selected && (
              <dl className="space-y-1 rounded-md border px-3 py-2">
                <dt className="text-muted-foreground text-xs">SHA-256</dt>
                <dd className="break-all font-mono text-xs">{selected.hash}</dd>
              </dl>
            )}
          </section>
        </div>
      </AuditPanel>

      <AuditPanel
        title="构建历史"
        action={
          <span role="status" className="text-muted-foreground text-xs">
            {history.length} 条
          </span>
        }
      >
        <Table>
          <TableHeader className="bg-muted/30">
            <TableRow>
              <TableHead className="pl-4">样本</TableHead>
              <TableHead className="hidden sm:table-cell">模板</TableHead>
              <TableHead>格式</TableHead>
              <TableHead className="hidden lg:table-cell">SHA-256</TableHead>
              <TableHead className="hidden md:table-cell">大小</TableHead>
              <TableHead className="hidden md:table-cell">任务</TableHead>
              <TableHead className="pr-4 text-right">操作</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {history.map((sample) => (
              <TableRow key={sample.id} data-state={sample.id === selectedId ? "selected" : undefined}>
                <TableCell className="whitespace-normal pl-4">
                  <div className="wrap-break-word font-medium">{sample.name}</div>
                  <div className="font-mono text-muted-foreground text-xs">{sample.id}</div>
                </TableCell>
                <TableCell className="hidden sm:table-cell">{sample.template.label}</TableCell>
                <TableCell>{sample.template.format}</TableCell>
                <TableCell className="hidden font-mono text-muted-foreground text-xs lg:table-cell">
                  {sample.hash.slice(0, 14)}…
                </TableCell>
                <TableCell className="hidden tabular-nums md:table-cell">{sample.size} B</TableCell>
                <TableCell className="wrap-break-word hidden max-w-40 whitespace-normal md:table-cell">
                  {sample.task || "—"}
                </TableCell>
                <TableCell className="pr-4 text-right">
                  <Button
                    size="sm"
                    variant="ghost"
                    aria-label={`预览${sample.id}`}
                    aria-pressed={sample.id === selectedId}
                    onClick={() => {
                      setSelectedId(sample.id);
                      document.getElementById("sample-preview-title")?.scrollIntoView({ block: "nearest" });
                    }}
                  >
                    <Eye aria-hidden="true" /> 预览
                  </Button>
                </TableCell>
              </TableRow>
            ))}
            {history.length === 0 && (
              <TableRow>
                <TableCell colSpan={7} className="p-0">
                  <AuditEmpty>还没有构建记录</AuditEmpty>
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </AuditPanel>
    </div>
  );
}
