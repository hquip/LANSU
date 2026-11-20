"use client";

import * as React from "react";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

export function AgentCoordinationSettings() {
  const [value, setValue] = React.useState<{
    global_limit: number;
    per_controller_limit: number;
    active: number;
    queued: number;
  } | null>(null);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");
  React.useEffect(() => {
    api
      .coordinationSettings()
      .then(setValue)
      .catch(() => setError("无法读取协作配置，请刷新重试"));
  }, []);
  async function save() {
    if (!value) return;
    setSaving(true);
    try {
      setValue(await api.saveCoordinationSettings(value));
      toast.success("协作并发已保存，新的执行名额按此配置分配");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setSaving(false);
    }
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle>协作并发</CardTitle>
        <CardDescription>
          分别限制全部助手和单个主控会话的并发，避免一个会话占满名额。调整不会打断已运行的助手。
        </CardDescription>
      </CardHeader>
      <CardContent>
        {error ? (
          <p role="alert" className="text-destructive text-sm">
            {error}
          </p>
        ) : value ? (
          <div className="flex flex-wrap items-end gap-4">
            <div className="space-y-2">
              <Label htmlFor="coord-global">全局助手并发</Label>
              <Input
                id="coord-global"
                className="w-36"
                type="number"
                min={1}
                max={16}
                value={value.global_limit}
                onChange={(e) => setValue({ ...value, global_limit: Number(e.target.value) })}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="coord-owner">单会话助手并发</Label>
              <Input
                id="coord-owner"
                className="w-36"
                type="number"
                min={1}
                max={8}
                value={value.per_controller_limit}
                onChange={(e) => setValue({ ...value, per_controller_limit: Number(e.target.value) })}
              />
            </div>
            <Button
              onClick={save}
              disabled={
                saving ||
                !Number.isInteger(value.global_limit) ||
                !Number.isInteger(value.per_controller_limit) ||
                value.global_limit < 1 ||
                value.global_limit > 16 ||
                value.per_controller_limit < 1 ||
                value.per_controller_limit > 8 ||
                value.per_controller_limit > value.global_limit
              }
            >
              {saving ? "保存中…" : "保存并发"}
            </Button>
          </div>
        ) : (
          <p className="text-muted-foreground text-sm">正在读取协作配置…</p>
        )}
      </CardContent>
    </Card>
  );
}
