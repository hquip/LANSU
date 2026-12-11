"use client";

import type { FormEvent } from "react";
import { ChevronRightIcon, FolderIcon, FolderOpenIcon, MoreHorizontalIcon, PencilIcon, PlusIcon, Trash2Icon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Spinner } from "@/components/ui/spinner";
import type { ConversationProject } from "@/lib/types";
import { cn } from "@/lib/utils";

export function ConversationFolderHeader({
  project,
  count,
  runningCount,
  expanded,
  hasActive,
  onToggle,
  onNew,
  onRename,
  onDelete,
}: {
  project: ConversationProject | null;
  count: number;
  runningCount: number;
  expanded: boolean;
  hasActive: boolean;
  onToggle: () => void;
  onNew: (project: ConversationProject) => void;
  onRename: (project: ConversationProject) => void;
  onDelete: (project: ConversationProject) => void;
}) {
  const name = project?.name ?? "未分类";
  const Folder = expanded ? FolderOpenIcon : FolderIcon;
  return (
    <div className={cn("flex min-w-0 items-center rounded-md", hasActive && !expanded && "bg-accent")}>
      <button
        type="button"
        aria-expanded={expanded}
        aria-label={`${name}，${count} 个对话`}
        title={name}
        className="flex min-w-0 flex-1 items-center gap-1.5 rounded-md px-2 py-2 text-left text-xs font-medium hover:bg-accent/60"
        onClick={onToggle}
      >
        <ChevronRightIcon className={cn("size-3 shrink-0 transition-transform", expanded && "rotate-90")} />
        <Folder className={cn("size-3.5 shrink-0", project ? "text-primary" : "text-muted-foreground")} />
        <span className="min-w-0 flex-1 truncate">{name}</span>
        {runningCount > 0 && <Spinner className="size-3 shrink-0" aria-label={`${runningCount} 个对话运行中`} />}
        <span className="text-muted-foreground tabular-nums">{count}</span>
      </button>
      {project && (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon-sm" className="text-muted-foreground shrink-0" aria-label={`管理项目「${name}」`}>
              <MoreHorizontalIcon />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="end" className="min-w-40">
            <DropdownMenuItem onSelect={() => onNew(project)}><PlusIcon />在项目中新建对话</DropdownMenuItem>
            <DropdownMenuItem onSelect={() => onRename(project)}><PencilIcon />重命名项目</DropdownMenuItem>
            <DropdownMenuSeparator />
            <DropdownMenuItem variant="destructive" onSelect={() => onDelete(project)}><Trash2Icon />删除项目文件夹</DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      )}
    </div>
  );
}

export function ConversationProjectNameDialog({
  editing,
  name,
  saving,
  onChange,
  onClose,
  onSubmit,
}: {
  editing: boolean;
  name: string | null;
  saving: boolean;
  onChange: (name: string) => void;
  onClose: () => void;
  onSubmit: () => void;
}) {
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!saving && name?.trim()) onSubmit();
  }
  return (
    <Dialog open={name !== null} onOpenChange={(open) => { if (!open && !saving) onClose(); }}>
      <DialogContent showCloseButton={false}>
        <DialogHeader>
          <DialogTitle>{editing ? "重命名项目" : "新建项目文件夹"}</DialogTitle>
          <DialogDescription>项目名称</DialogDescription>
        </DialogHeader>
        <form className="grid gap-4" onSubmit={submit}>
          <Input aria-label="项目名称" placeholder="输入项目名称" value={name ?? ""} onChange={(event) => onChange(event.target.value)} disabled={saving} />
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose} disabled={saving}>取消</Button>
            <Button type="submit" disabled={saving || !name?.trim() || Array.from(name.trim()).length > 80}>
              {saving && <Spinner />}
              {editing ? "保存" : "创建"}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
