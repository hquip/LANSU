"use client";

import * as React from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Textarea } from "@/components/ui/textarea";

export function ConversationTaskContext({ value, disabled, onSave }: {
  value: string;
  disabled?: boolean;
  onSave: (value: string) => Promise<void> | void;
}) {
  const [open, setOpen] = React.useState(false);
  const [draft, setDraft] = React.useState(value);
  const [saving, setSaving] = React.useState(false);
  const id = React.useId();
  async function save() {
    setSaving(true);
    try {
      await onSave(draft);
      setOpen(false);
    } catch (error) {
      toast.error((error as Error).message);
    } finally {
      setSaving(false);
    }
  }
  return <Popover open={open} onOpenChange={(next) => { if (next) setDraft(value); setOpen(next); }}>
    <PopoverTrigger asChild>
      <Button variant="outline" size="sm" disabled={disabled} title={value || "保存本次授权说明和目标范围"}>
        {value ? "任务背景 · 已保存" : "任务背景与范围"}
      </Button>
    </PopoverTrigger>
    <PopoverContent className="w-[min(30rem,calc(100vw-2rem))] space-y-3" align="start">
      <Label htmlFor={id}>本次任务背景</Label>
      <Textarea id={id} rows={6} value={draft} onChange={(event) => setDraft(event.target.value)} disabled={saving}
        placeholder="填写本次目标、已取得的测试授权、范围和排除项。" />
      <p className="text-xs text-muted-foreground">保存后随本会话的后续消息发送给 Agent。这里的内容请勿填写密码或 Token。</p>
      <Button onClick={() => void save()} disabled={saving || new TextEncoder().encode(draft).length > 16000}>
        {saving ? "保存中…" : "保存背景"}
      </Button>
    </PopoverContent>
  </Popover>;
}
