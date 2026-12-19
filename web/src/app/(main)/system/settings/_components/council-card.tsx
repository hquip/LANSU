"use client";

import * as React from "react";

import { CheckIcon, Loader2Icon, SparklesIcon, UsersIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { CouncilConfig, CouncilProfileChoice } from "@/lib/types";
import { cn } from "@/lib/utils";

const AUTO_VALUE = "0";
const MAX_TABLE_MODELS = 4;

export function CouncilCard() {
  const [cfg, setCfg] = React.useState<CouncilConfig | null>(null);
  const [profiles, setProfiles] = React.useState<CouncilProfileChoice[]>([]);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");

  const load = React.useCallback(async () => {
    try {
      const res = await api.councilConfig();
      setCfg(res.config);
      setProfiles(res.profiles);
      setError("");
    } catch (e) {
      setError((e as Error).message || "加载多模型合议配置失败");
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  const persist = async (next: CouncilConfig, successMsg?: string) => {
    setSaving(true);
    try {
      const saved = await api.saveCouncilConfig(next);
      setCfg(saved);
      setError("");
      toast.success(successMsg ?? "多模型合议与升阶配置已保存，立即生效");
    } catch (e) {
      const msg = (e as Error).message || "保存失败";
      setError(msg);
      toast.error(`保存失败：${msg}`);
    } finally {
      setSaving(false);
    }
  };

  const toggleParticipant = (profileId: number) => {
    if (!cfg) return;
    const exists = cfg.council_profile_ids.includes(profileId);
    if (exists) {
      setCfg({ ...cfg, council_profile_ids: cfg.council_profile_ids.filter((id) => id !== profileId) });
      return;
    }
    if (cfg.council_profile_ids.length >= MAX_TABLE_MODELS) {
      toast.warning(`最多同时选择 ${MAX_TABLE_MODELS} 个上桌合议模型`);
      return;
    }
    setCfg({ ...cfg, council_profile_ids: [...cfg.council_profile_ids, profileId] });
  };

  const usableProfiles = profiles.filter((p) => p.has_key);

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <UsersIcon className="size-4 text-primary" />
          多模型合议与高低模型协同
        </CardTitle>
        <CardDescription>
          把「卡死/被打回时多模型集体会诊」和「难题由高级模型出方案、低模型落地执行」直接接入规划闭环，结论自动交给规划者（Planner）。
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        {error && (
          <p role="alert" className="text-destructive text-sm break-all">
            {error}
          </p>
        )}

        {!cfg ? (
          !error && <p className="text-muted-foreground text-sm">加载合议配置…</p>
        ) : (
          <>
            {/* 1. 任务卡住时自动提请合议 */}
            <div className="space-y-3">
              <div className="flex items-start justify-between gap-4">
                <div className="space-y-1">
                  <Label htmlFor="auto-council-switch" className="text-sm font-semibold">
                    任务卡住时自动提请合议
                  </Label>
                  <p className="text-muted-foreground text-xs leading-relaxed">
                    任务干烧、同一条路线第二次被打回、刚确认高危/严重漏洞——这几个时点上桌的模型一起拿主意，结论自动交给规划者。
                  </p>
                </div>
                <Switch
                  id="auto-council-switch"
                  checked={cfg.auto_council_enabled}
                  disabled={saving}
                  onCheckedChange={(checked) => {
                    const next = { ...cfg, auto_council_enabled: checked };
                    setCfg(next);
                    void persist(next, checked ? "已开启自动多模型合议" : "已关闭自动多模型合议");
                  }}
                />
              </div>

              <div className="space-y-2 rounded-lg border bg-muted/20 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Label className="text-xs font-medium">
                    上桌参与合议的模型（最多 {MAX_TABLE_MODELS} 个，留空则自动选用全部已配 Key 模型）
                  </Label>
                  <Badge variant="outline" className="text-xs">
                    {cfg.council_profile_ids.length > 0
                      ? `已选 ${cfg.council_profile_ids.length} 个`
                      : `自动 (${Math.min(usableProfiles.length, MAX_TABLE_MODELS)} 个可用)`}
                  </Badge>
                </div>
                {profiles.length === 0 ? (
                  <p className="text-muted-foreground text-xs">
                    尚未配置任何 LLM 模型，请先在「系统 → LLM 配置」添加至少 2 个模型。
                  </p>
                ) : (
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {profiles.map((p) => {
                      const selected = cfg.council_profile_ids.includes(p.id);
                      return (
                        <button
                          key={p.id}
                          type="button"
                          disabled={!p.has_key}
                          onClick={() => toggleParticipant(p.id)}
                          className={cn(
                            "flex items-center justify-between gap-2 rounded-md border px-2.5 py-2 text-left text-xs transition-colors",
                            selected
                              ? "border-primary bg-primary/10 text-foreground"
                              : "border-border bg-background hover:border-foreground/30",
                            !p.has_key && "cursor-not-allowed opacity-50",
                          )}
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5">
                              <span className="truncate font-medium">{p.name}</span>
                              {!p.has_key && (
                                <span className="shrink-0 text-[10px] text-muted-foreground">未配 Key</span>
                              )}
                            </div>
                            <code className="block truncate font-mono text-[11px] text-muted-foreground">{p.model}</code>
                          </div>
                          <span
                            className={cn(
                              "flex size-4 shrink-0 items-center justify-center rounded border",
                              selected ? "border-primary bg-primary text-primary-foreground" : "border-muted-foreground/40",
                            )}
                          >
                            {selected && <CheckIcon className="size-3" />}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                )}

                <div className="grid grid-cols-1 gap-3 pt-2 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <Label htmlFor="council-chair" className="text-xs">
                      首席裁决高级模型（汇总定案）
                    </Label>
                    <Select
                      value={cfg.chair_profile_id > 0 ? String(cfg.chair_profile_id) : AUTO_VALUE}
                      onValueChange={(v) => setCfg({ ...cfg, chair_profile_id: Number(v) || 0 })}
                    >
                      <SelectTrigger id="council-chair" className="h-8 text-xs">
                        <SelectValue placeholder="跟随当前默认激活模型" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value={AUTO_VALUE}>跟随全局默认激活模型</SelectItem>
                        {usableProfiles.map((p) => (
                          <SelectItem key={p.id} value={String(p.id)}>
                            {p.name} ({p.model})
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="space-y-1.5">
                    <Label htmlFor="council-cooldown" className="text-xs">
                      同任务自动合议冷却（分钟）
                    </Label>
                    <Input
                      id="council-cooldown"
                      type="number"
                      min={1}
                      max={180}
                      className="h-8 text-xs"
                      value={cfg.cooldown_minutes}
                      onChange={(e) => setCfg({ ...cfg, cooldown_minutes: Number(e.target.value) || 15 })}
                    />
                  </div>
                </div>
              </div>
            </div>

            <Separator />

            {/* 2. 高级模型出方案 · 低模型实现 */}
            <div className="space-y-3">
              <div className="flex items-start justify-between gap-4">
                <div className="space-y-1">
                  <Label htmlFor="expert-escalate-switch" className="flex items-center gap-1.5 text-sm font-semibold">
                    <SparklesIcon className="size-3.5 text-amber-500" />
                    遇难自动升阶（高级模型出方案 · 低模型实现）
                  </Label>
                  <p className="text-muted-foreground text-xs leading-relaxed">
                    当快模型/低成本 Worker 执行意图受阻（blocked / exhausted）且未发现漏洞时，自动把失败轨迹交给高阶专家模型诊断并输出精确 SOP，规划者再派快模型照做，兼顾深度与成本。
                  </p>
                </div>
                <Switch
                  id="expert-escalate-switch"
                  checked={cfg.expert_escalation_enabled}
                  disabled={saving}
                  onCheckedChange={(checked) => {
                    const next = { ...cfg, expert_escalation_enabled: checked };
                    setCfg(next);
                    void persist(next, checked ? "已开启高级模型出方案自动升阶" : "已关闭高级模型自动升阶");
                  }}
                />
              </div>

              <div className="space-y-1.5 rounded-lg border bg-muted/20 p-3">
                <Label htmlFor="expert-model" className="text-xs">
                  高阶方案模型（负责诊断受阻意图并输出执行 SOP）
                </Label>
                <Select
                  value={cfg.expert_profile_id > 0 ? String(cfg.expert_profile_id) : AUTO_VALUE}
                  onValueChange={(v) => setCfg({ ...cfg, expert_profile_id: Number(v) || 0 })}
                >
                  <SelectTrigger id="expert-model" className="h-8 text-xs">
                    <SelectValue placeholder="跟随首席裁决模型" />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={AUTO_VALUE}>跟随首席裁决模型 / 全局默认模型</SelectItem>
                    {usableProfiles.map((p) => (
                      <SelectItem key={p.id} value={String(p.id)}>
                        {p.name} ({p.model})
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
              <p className="text-muted-foreground text-xs">
                建议把高阶模型（如 <code>gpt-6.3-astra</code>）的思考强度设为「智能分配（auto）」：日常探测自动 low、专家出方案自动 medium、卡死/高危首席裁决自动 high 且超时自动降档。
              </p>
              <Button size="sm" disabled={saving} onClick={() => void persist(cfg)}>
                {saving && <Loader2Icon className="mr-1.5 size-3.5 animate-spin" />}
                保存配置
              </Button>
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
