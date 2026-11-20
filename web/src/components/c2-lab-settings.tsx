"use client";

import * as React from "react";
import { toast } from "sonner";
import { api, type C2LabSettingsValue } from "@/lib/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";

export function C2LabSettings({ onSaved }: { onSaved: () => void }) {
  const [value, setValue] = React.useState<C2LabSettingsValue | null>(null);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");
  React.useEffect(() => {
    api
      .c2LabSettings()
      .then(setValue)
      .catch(() => setError("无法读取 C2 联调配置，请刷新重试"));
  }, []);
  async function save() {
    if (!value) return;
    setBusy(true);
    try {
      setValue(await api.saveC2LabSettings(value));
      onSaved();
      toast.success(value.enabled ? "C2 本地联调已开启" : "C2 已关闭，后续不会分派");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  async function probe() {
    setBusy(true);
    try {
      await api.probeC2Lab();
      toast.success("本地模拟服务连接正常");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Card>
      <CardHeader>
        <div className="flex items-center gap-2">
          <CardTitle>C2 Agent</CardTitle>
          <Badge variant="outline">本地仿真</Badge>
        </div>
        <CardDescription>
          默认关闭。开启后可由 Auto 分派模拟 WebShell 会话观测，核对上线、心跳和任务回执。实际项目尚待对接。
        </CardDescription>
      </CardHeader>
      <CardContent>
        {error ? (
          <p role="alert" className="text-destructive text-sm">
            {error}
          </p>
        ) : value ? (
          <div className="space-y-4">
            <div className="flex items-center gap-3">
              <Switch
                id="c2-lab-enabled"
                checked={value.enabled}
                disabled={busy}
                onCheckedChange={(enabled) => setValue({ ...value, enabled })}
              />
              <Label htmlFor="c2-lab-enabled">允许分派 C2 Agent</Label>
            </div>
            <div className="space-y-2">
              <Label htmlFor="c2-lab-endpoint">本地模拟服务地址</Label>
              <Input
                id="c2-lab-endpoint"
                placeholder="http://127.0.0.1:18881"
                value={value.endpoint}
                disabled={busy}
                onChange={(e) => setValue({ ...value, endpoint: e.target.value })}
              />
            </div>
            <div className="flex flex-wrap gap-2">
              <Button onClick={save} disabled={busy || (value.enabled && !value.endpoint.trim())}>
                {busy ? "处理中…" : "保存 C2 配置"}
              </Button>
              <Button variant="outline" onClick={probe} disabled={busy || !value.enabled}>
                检测已保存连接
              </Button>
            </div>
          </div>
        ) : (
          <p className="text-muted-foreground text-sm">正在读取 C2 配置…</p>
        )}
      </CardContent>
    </Card>
  );
}
