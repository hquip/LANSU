"use client";

import * as React from "react";

import { CheckIcon, Link2Icon, Loader2Icon, RefreshCwIcon, SparklesIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { http } from "@/lib/api";

type SyncSourceItem = {
  task_id: number;
  task_name: string;
  profile_id: string;
  label: string;
  origin: string;
  state: string;
  subject?: string;
  role?: string;
  cookie_count: number;
  keepalive_enabled: boolean;
  interval_minutes: number;
  same_type: boolean;
  already_synced: boolean;
};

type TaskGroup = {
  taskId: number;
  taskName: string;
  sameType: boolean;
  items: SyncSourceItem[];
};

export function CrossTaskSyncCard({
  taskId,
  onSynced,
}: {
  taskId: string;
  onSynced: () => Promise<void>;
}) {
  const [items, setItems] = React.useState<SyncSourceItem[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [syncingKey, setSyncingKey] = React.useState<string>("");
  const [targetOrigin, setTargetOrigin] = React.useState("");

  const load = React.useCallback(async () => {
    if (!taskId) {
      setItems([]);
      return;
    }
    setLoading(true);
    try {
      const res = await http<{ items: SyncSourceItem[] }>(`/tasks/${taskId}/auth/identities/sync-sources`);
      setItems(res.items ?? []);
    } catch {
      setItems([]);
    } finally {
      setLoading(false);
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const groups = React.useMemo<TaskGroup[]>(() => {
    const map = new Map<number, TaskGroup>();
    for (const item of items) {
      let g = map.get(item.task_id);
      if (!g) {
        g = {
          taskId: item.task_id,
          taskName: item.task_name || `任务 #${item.task_id}`,
          sameType: item.same_type,
          items: [],
        };
        map.set(item.task_id, g);
      }
      if (item.same_type) g.sameType = true;
      g.items.push(item);
    }
    return Array.from(map.values());
  }, [items]);

  const doSync = async (sourceTaskId: number, profileIds: string[], key: string) => {
    if (!taskId || syncingKey) return;
    setSyncingKey(key);
    try {
      const res = await http<{ count: number; errors?: string[] }>(`/tasks/${taskId}/auth/identities/sync`, {
        method: "POST",
        body: JSON.stringify({
          source_task_id: sourceTaskId,
          profile_ids: profileIds,
          target_origin: targetOrigin.trim(),
          sync_to_loot: true,
        }),
      });
      toast.success(
        `已同步 ${res.count} 个身份自任务 #${sourceTaskId}，并绑定跟随自动联动保活（无需重复登录）`,
      );
      await onSynced();
      await load();
    } catch (e) {
      toast.error(`同步失败：${(e as Error).message}`);
    } finally {
      setSyncingKey("");
    }
  };

  if (!taskId || (!loading && groups.length === 0)) {
    return null;
  }

  return (
    <section className="space-y-3 rounded-xl border border-emerald-500/30 bg-card p-5">
      <div className="flex items-center justify-between gap-2">
        <div>
          <h2 className="flex items-center gap-1.5 font-semibold text-sm">
            <Link2Icon className="size-4 text-emerald-600" />
            一键跨任务同步身份
          </h2>
          <p className="mt-0.5 text-[11px] text-muted-foreground">
            直接复用其他任务已登录并保活的账号，源任务每次自动续期会联动刷新本任务，无需重复 2FA。
          </p>
        </div>
        <Button variant="ghost" size="sm" disabled={loading || !!syncingKey} onClick={() => void load()}>
          <RefreshCwIcon className={`size-3.5 ${loading ? "animate-spin" : ""}`} />
        </Button>
      </div>

      <div className="space-y-2.5">
        {groups.map((g) => {
          const allBusy = syncingKey === `all-${g.taskId}`;
          const allSynced = g.items.every((x) => x.already_synced);
          return (
            <div key={g.taskId} className="space-y-2 rounded-lg border bg-muted/20 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className="truncate font-medium text-xs">
                      任务 #{g.taskId} · {g.taskName}
                    </span>
                    {g.sameType && (
                      <Badge variant="default" className="h-4 px-1.5 text-[10px]">
                        同类型推荐
                      </Badge>
                    )}
                  </div>
                </div>
                <Button
                  size="sm"
                  variant={allSynced ? "outline" : "default"}
                  className="h-7 px-2.5 text-xs"
                  disabled={!!syncingKey}
                  onClick={() =>
                    void doSync(
                      g.taskId,
                      g.items.map((x) => x.profile_id),
                      `all-${g.taskId}`,
                    )
                  }
                >
                  {allBusy ? (
                    <Loader2Icon className="mr-1 size-3 animate-spin" />
                  ) : (
                    <SparklesIcon className="mr-1 size-3" />
                  )}
                  {allSynced ? `重新同步全部 (${g.items.length})` : `一键同步全部 (${g.items.length})`}
                </Button>
              </div>

              <div className="space-y-1.5">
                {g.items.map((item) => {
                  const rowBusy = syncingKey === item.profile_id;
                  return (
                    <div
                      key={item.profile_id}
                      className="flex items-center justify-between gap-2 rounded-md border bg-background px-2.5 py-1.5 text-xs"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="truncate font-medium">{item.label}</span>
                          {item.state === "verified" && (
                            <Badge variant="secondary" className="h-4 px-1 text-[10px] text-emerald-700">
                              已核对
                            </Badge>
                          )}
                          {item.keepalive_enabled && (
                            <span className="text-[10px] text-emerald-600">● {item.interval_minutes}m 保活</span>
                          )}
                          {item.already_synced && (
                            <span className="flex items-center gap-0.5 text-[10px] text-muted-foreground">
                              <CheckIcon className="size-3" />
                              已同步
                            </span>
                          )}
                        </div>
                        <p className="truncate text-[11px] text-muted-foreground">
                          {item.subject ? `${item.subject} · ` : ""}
                          {item.origin}（{item.cookie_count} Cookie）
                        </p>
                      </div>
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-6 shrink-0 px-2 text-[11px]"
                        disabled={!!syncingKey}
                        onClick={() => void doSync(g.taskId, [item.profile_id], item.profile_id)}
                      >
                        {rowBusy ? <Loader2Icon className="size-3 animate-spin" /> : item.already_synced ? "拉取" : "同步"}
                      </Button>
                    </div>
                  );
                })}
              </div>
            </div>
          );
        })}
      </div>

      <details className="rounded-lg border px-3 py-2 text-xs">
        <summary className="cursor-pointer text-muted-foreground">
          高级：同步时切换同根域目标源（如复用 .google.com 到其他子域，默认留空）
        </summary>
        <div className="mt-2 space-y-1">
          <Input
            className="h-8 text-xs font-mono"
            placeholder="留空保持原目标源；或填如 https://cloud.google.com"
            value={targetOrigin}
            onChange={(e) => setTargetOrigin(e.target.value)}
          />
          <p className="text-[11px] text-muted-foreground">
            共享根域（如 <code>.google.com</code>）的 <code>SID / SAPISID / __Secure-1PSIDTS</code> 会自动适配新子域并随源任务联动保活。
          </p>
        </div>
      </details>
    </section>
  );
}
