"use client";

import * as React from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { AgentRuntimeSettings, LLMProfile, NativeAgentSession } from "@/lib/types";

const fields = [
  ["max_agents", "同时执行的 Agent", 64],
  ["max_models", "同时请求模型数", 64],
  ["per_endpoint", "同一模型端点并发", 32],
  ["max_parallel", "单批并行子任务", 8],
  ["max_depth", "子任务嵌套深度", 4],
  ["child_max_turns", "每个子任务最大轮数", 64],
] as const;

const states: Record<string, string> = {
  queued: "等待名额",
  running: "运行中",
  cancelling: "取消中",
  cancelled: "已取消",
  completed: "验收通过",
  finished_unverified: "已结束，未验收",
  failed: "失败",
  needs_review: "待复核",
};

const PRESET_NETWORKS = ["none", "lansu-sandbox-net", "bridge", "container"];

function parseCIDRText(raw: string): string[] {
  return raw
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function AgentRuntimeCard() {
  const [value, setValue] = React.useState<AgentRuntimeSettings | null>(null);
  const [profiles, setProfiles] = React.useState<LLMProfile[]>([]);
  const [cidrsText, setCidrsText] = React.useState("");
  const [sessions, setSessions] = React.useState<NativeAgentSession[]>([]);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");

  const refresh = React.useCallback(async () => {
    try {
      setSessions(await api.nativeAgentSessions());
    } catch (e) {
      setError(String(e));
    }
  }, []);

  React.useEffect(() => {
    api
      .agentRuntimeSettings()
      .then((cfg) => {
        setValue(cfg);
        setCidrsText((cfg.sandbox.allow_cidrs ?? []).join(", "));
      })
      .catch((e) => setError(String(e)));
    api
      .llmProfiles()
      .then((list) => setProfiles(list))
      .catch(() => {});
    void refresh();
    const timer = setInterval(() => {
      void refresh();
    }, 3000);
    return () => clearInterval(timer);
  }, [refresh]);

  const updateSandbox = (patch: Partial<AgentRuntimeSettings["sandbox"]>) => {
    setValue((prev) => (prev ? { ...prev, sandbox: { ...prev.sandbox, ...patch } } : prev));
  };

  const applyProfile = (profile: string) => {
    if (!value) return;
    if (profile === "host") {
      updateSandbox({ profile: "host", backend: "disabled" });
      return;
    }
    const nextBackend = value.sandbox.backend === "disabled" || !value.sandbox.backend ? "docker" : value.sandbox.backend;
    if (profile === "workstation") {
      updateSandbox({
        profile: "workstation",
        backend: nextBackend,
        memory_mb: Math.max(value.sandbox.memory_mb || 0, 2048),
        cpus: value.sandbox.cpus && value.sandbox.cpus >= 4 ? value.sandbox.cpus : 4,
        tmpfs_mb: value.sandbox.tmpfs_mb && value.sandbox.tmpfs_mb >= 1024 ? value.sandbox.tmpfs_mb : 1024,
        idle_ttl_seconds: value.sandbox.idle_ttl_seconds && value.sandbox.idle_ttl_seconds >= 1800 ? value.sandbox.idle_ttl_seconds : 1800,
      });
    } else {
      updateSandbox({
        profile: "strict",
        backend: nextBackend,
      });
    }
  };

  const save = async () => {
    if (!value) return;
    setSaving(true);
    try {
      const payload: AgentRuntimeSettings = {
        ...value,
        sandbox: {
          ...value.sandbox,
          allow_cidrs: parseCIDRText(cidrsText),
        },
      };
      const saved = await api.saveAgentRuntimeSettings(payload);
      setValue(saved);
      setCidrsText((saved.sandbox.allow_cidrs ?? []).join(", "));
      setError("");
      toast.success("运行与沙箱设置已保存并校验生效（防火墙 CIDR 白名单已同步）");
    } catch (e) {
      setError(String(e));
      toast.error(String(e));
    } finally {
      setSaving(false);
    }
  };

  const cancel = async (session: NativeAgentSession) => {
    try {
      await api.cancelNativeAgentSession(session.id, session.generation);
      await refresh();
    } catch (e) {
      toast.error(String(e));
    }
  };

  const activeProfile = value?.sandbox.profile || "strict";
  const isHostMode = activeProfile === "host";
  const isDocker = (value?.sandbox.backend || "").includes("docker");
  const networkSelectValue = value && PRESET_NETWORKS.includes(value.sandbox.network) ? value.sandbox.network : "custom";

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle>Agent 运行与沙箱工作站</CardTitle>
        <CardDescription>管理子任务并发、执行隔离档位、容器工具链网络能力与活跃会话。</CardDescription>
      </CardHeader>
      <CardContent className="space-y-5">
        {error && (
          <p role="alert" className="text-destructive text-sm break-all">
            {error}
          </p>
        )}
        {value ? (
          <>
            <div className="flex items-center justify-between gap-3 rounded-md border border-emerald-500/30 bg-emerald-500/5 p-3">
              <div>
                <Label htmlFor="lean-mode">精简高效模式（Lean Mode · 推荐）</Label>
                <p className="text-muted-foreground text-xs mt-0.5">
                  砍掉强制进度表单（get/save_investigation_progress、TodoWrite、research_*）、取消 SearchExtraTools 二级跳转、压缩 Worker 提示词 80%+、放宽单意图深挖步数，并关闭后台自动进化/Harness² 旁路抢占 LLM 额度。
                </p>
              </div>
              <Switch
                id="lean-mode"
                checked={Boolean(value.lean_mode)}
                onCheckedChange={(lean_mode) => setValue({ ...value, lean_mode })}
              />
            </div>

            <div className="space-y-3 rounded-md border border-blue-500/30 bg-blue-500/5 p-3">
              <div className="flex items-center justify-between gap-3">
                <div>
                  <Label htmlFor="finding-judge">漏洞价值裁判 Agent（Finding Value Judge · 推荐）</Label>
                  <p className="text-muted-foreground text-xs mt-0.5">
                    在 report_finding 入库前启动单轮零工具语义裁判，自动识别并拦截垃圾/低价值洞（如前端 .js.map、空 WAF 401、静态壳 XSS、未验证登录的注释蜜罐、公开文档）及偏离目标的外围洞，并自动纠偏虚高评级；超时自动放行不丢真洞。
                  </p>
                </div>
                <Switch
                  id="finding-judge"
                  checked={value.finding_judge !== false}
                  onCheckedChange={(finding_judge) => setValue({ ...value, finding_judge })}
                />
              </div>
              {value.finding_judge !== false && (
                <div className="space-y-1">
                  <Label className="text-xs">裁判专用模型（可选）</Label>
                  <Select
                    value={String(value.finding_judge_profile_id || 0)}
                    onValueChange={(v) =>
                      setValue({ ...value, finding_judge_profile_id: Number(v) || 0 })
                    }
                  >
                    <SelectTrigger className="h-8 text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="0">自动选择（优先辅助快模型，否则跟随任务主模型）</SelectItem>
                      {profiles.map((p) => (
                        <SelectItem key={p.id} value={String(p.id)}>
                          #{p.id} {p.name || p.model} ({p.model})
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}
            </div>

            <div className="flex items-center justify-between gap-3">
              <Label htmlFor="native-children">允许 Agent 委派子任务</Label>
              <Switch
                id="native-children"
                checked={value.subagents}
                onCheckedChange={(subagents) => setValue({ ...value, subagents })}
              />
            </div>
            <p className="text-muted-foreground text-xs">
              子任务使用独立会话，共享当前工作目录并继承父会话权限；审计、研究和复核角色只能读取。验收通过与模型自行声称完成分别显示。
            </p>
            <div className="grid grid-cols-2 gap-3">
              {fields.map(([key, label, max]) => (
                <div className="space-y-1" key={key}>
                  <Label htmlFor={`runtime-${key}`}>{label}</Label>
                  <Input
                    id={`runtime-${key}`}
                    type="number"
                    min={1}
                    max={max}
                    value={value[key]}
                    onChange={(e) => setValue({ ...value, [key]: Number(e.target.value) })}
                  />
                </div>
              ))}
            </div>

            <div className="space-y-2">
              <Label>执行档位（Profile）</Label>
              <Select value={activeProfile} onValueChange={applyProfile}>
                <SelectTrigger>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="workstation">实战工作站（推荐 · 可写容器 + 完整工具链 + 持久化 pip/npm/Go + 30m 长驻）</SelectItem>
                  <SelectItem value="strict">严格只读沙箱（只读根盘 + nobody 65534 + 最小权限）</SelectItem>
                  <SelectItem value="host">宿主机直跑（关闭沙箱 · 仅限单人可信环境或一次性容器内使用）</SelectItem>
                </SelectContent>
              </Select>
            </div>

            {isHostMode ? (
              <div className="rounded-md border border-amber-500/40 bg-amber-500/5 p-3 text-xs text-muted-foreground">
                当前为 <strong>host 直跑模式</strong>：Bash 与交互式 Shell 将直接在当前主机/容器内执行，不再启动独立沙箱容器。仅建议在单人独立靶机或用完即毁的隔离容器中使用。
              </div>
            ) : (
              <>
                <div className="space-y-2">
                  <Label>隔离后端</Label>
                  <Select
                    value={value.sandbox.backend || "disabled"}
                    onValueChange={(backend) =>
                      updateSandbox({
                        backend,
                        network:
                          backend === "chroot"
                            ? "container"
                            : value.sandbox.network === "container"
                              ? "lansu-sandbox-net"
                              : value.sandbox.network,
                      })
                    }
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="docker">Docker（推荐）</SelectItem>
                      <SelectItem value="wsl-docker">Windows · WSL + Docker</SelectItem>
                      <SelectItem value="bwrap">Linux · Bubblewrap</SelectItem>
                      <SelectItem value="wsl-bwrap">Windows · WSL + Bubblewrap</SelectItem>
                      <SelectItem value="chroot">Linux 托管容器 · chroot</SelectItem>
                      <SelectItem value="disabled">禁用（禁止执行 Bash/Shell）</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                {value.sandbox.backend !== "disabled" && (
                  <div className="space-y-3 rounded-md border p-3">
                    <p className="text-muted-foreground text-xs">
                      Bash、文件工具、后台任务（run_in_background / TaskOutput / TaskStop）与交互式 Linux PTY（shell_open / shell_send / shell_read）均在常驻容器内执行，支持前台实时流式进度；存在运行中后台任务或 PTY 时不会触发空闲回收。
                    </p>
                    <div className="space-y-1">
                      <Label htmlFor="sandbox-worker">Linux Worker 文件完整路径</Label>
                      <Input
                        id="sandbox-worker"
                        value={value.sandbox.worker}
                        onChange={(e) => updateSandbox({ worker: e.target.value })}
                      />
                    </div>
                    {isDocker && (
                      <div className="space-y-1">
                        <Label htmlFor="sandbox-image">沙箱容器镜像</Label>
                        <Input
                          id="sandbox-image"
                          placeholder="lansu-sandbox:latest"
                          value={value.sandbox.image}
                          onChange={(e) => updateSandbox({ image: e.target.value })}
                        />
                      </div>
                    )}
                    <div className="space-y-2">
                      <Label>容器网络</Label>
                      <Select
                        value={networkSelectValue}
                        onValueChange={(net) => {
                          if (net !== "custom") updateSandbox({ network: net });
                        }}
                      >
                        <SelectTrigger>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {value.sandbox.backend !== "chroot" && <SelectItem value="none">无网络（仅走记录代理）</SelectItem>}
                          {isDocker && <SelectItem value="lansu-sandbox-net">隔离桥接 lansu-sandbox-net（支持全协议 TCP/UDP + 出口防火墙）</SelectItem>}
                          {isDocker && <SelectItem value="bridge">默认 Docker bridge</SelectItem>}
                          {value.sandbox.backend === "chroot" && <SelectItem value="container">使用当前托管容器网络</SelectItem>}
                          {networkSelectValue === "custom" && <SelectItem value="custom">自定义隔离桥（{value.sandbox.network}）</SelectItem>}
                        </SelectContent>
                      </Select>
                    </div>

                    <div className="grid grid-cols-2 gap-3">
                      <div className="space-y-1">
                        <Label htmlFor="sandbox-memory">内存上限 MB</Label>
                        <Input
                          id="sandbox-memory"
                          type="number"
                          min={64}
                          max={32768}
                          value={value.sandbox.memory_mb}
                          onChange={(e) => updateSandbox({ memory_mb: Number(e.target.value) })}
                        />
                      </div>
                      <div className="space-y-1">
                        <Label htmlFor="sandbox-cpus">CPU 核数</Label>
                        <Input
                          id="sandbox-cpus"
                          type="number"
                          step="0.5"
                          min={0.5}
                          max={32}
                          value={value.sandbox.cpus ?? (activeProfile === "workstation" ? 4 : 2)}
                          onChange={(e) => updateSandbox({ cpus: Number(e.target.value) })}
                        />
                      </div>
                      <div className="space-y-1">
                        <Label htmlFor="sandbox-tmpfs">/tmp 空间 MB</Label>
                        <Input
                          id="sandbox-tmpfs"
                          type="number"
                          min={64}
                          max={16384}
                          value={value.sandbox.tmpfs_mb ?? (activeProfile === "workstation" ? 1024 : 512)}
                          onChange={(e) => updateSandbox({ tmpfs_mb: Number(e.target.value) })}
                        />
                      </div>
                      <div className="space-y-1">
                        <Label htmlFor="sandbox-idle-ttl">空闲回收 秒</Label>
                        <Input
                          id="sandbox-idle-ttl"
                          type="number"
                          min={30}
                          max={86400}
                          value={value.sandbox.idle_ttl_seconds ?? (activeProfile === "workstation" ? 1800 : 300)}
                          onChange={(e) => updateSandbox({ idle_ttl_seconds: Number(e.target.value) })}
                        />
                      </div>
                      <div className="space-y-1">
                        <Label htmlFor="sandbox-timeout">单次工具超时 秒</Label>
                        <Input
                          id="sandbox-timeout"
                          type="number"
                          min={1}
                          max={600}
                          value={value.sandbox.timeout_seconds}
                          onChange={(e) => updateSandbox({ timeout_seconds: Number(e.target.value) })}
                        />
                      </div>
                      <div className="space-y-1">
                        <Label htmlFor="sandbox-cb-ports">回调监听端口池（可选）</Label>
                        <Input
                          id="sandbox-cb-ports"
                          placeholder="如 40000-40019"
                          value={value.sandbox.callback_ports ?? ""}
                          onChange={(e) => updateSandbox({ callback_ports: e.target.value })}
                        />
                      </div>
                    </div>

                    {isDocker && (
                      <>
                        <div className="flex items-center justify-between gap-3 pt-1">
                          <div>
                            <Label htmlFor="sandbox-net-raw">允许原始套接字（NET_RAW）</Label>
                            <p className="text-muted-foreground text-xs">解锁 nmap -sS、ping、scapy 原始发包（不开启其他特权）。</p>
                          </div>
                          <Switch
                            id="sandbox-net-raw"
                            checked={Boolean(value.sandbox.allow_net_raw)}
                            onCheckedChange={(allow_net_raw) => updateSandbox({ allow_net_raw })}
                          />
                        </div>
                        <div className="space-y-1">
                          <Label htmlFor="sandbox-allow-cidrs">允许访问的内网 / 靶场 CIDR 白名单（逗号分隔）</Label>
                          <Input
                            id="sandbox-allow-cidrs"
                            placeholder="如 10.10.0.0/16, 192.168.50.0/24（宿主机与 169.254 IMDS 始终封禁）"
                            value={cidrsText}
                            onChange={(e) => setCidrsText(e.target.value)}
                          />
                        </div>
                      </>
                    )}
                  </div>
                )}
              </>
            )}

            <Button disabled={saving} onClick={save}>
              {saving ? "验证并保存中…" : "保存运行设置"}
            </Button>
          </>
        ) : (
          !error && <p className="text-sm text-muted-foreground">加载运行设置…</p>
        )}

        <div className="border-t pt-4 space-y-3">
          <div className="flex items-center justify-between">
            <Label>最近会话与子任务</Label>
            <Button variant="ghost" size="sm" onClick={refresh}>
              刷新
            </Button>
          </div>
          {sessions.length === 0 && (
            <p className="text-muted-foreground text-xs">当前进程尚未记录会话。任务启动或聊天运行后会出现在这里。</p>
          )}
          <div className="max-h-96 overflow-y-auto space-y-2">
            {sessions.map((session) => (
              <div key={`${session.id}:${session.generation}`} className="rounded-md border p-2 text-xs space-y-1">
                <div className="flex justify-between gap-2">
                  <span className="font-medium break-all">{session.name || session.id}</span>
                  <span className="shrink-0">{states[session.state] || session.state}</span>
                </div>
                <p className="text-muted-foreground break-all">
                  {session.parent_id ? `父会话 ${session.parent_id} · ` : ""}
                  {session.role || "主会话"} · {session.phase}
                  {session.last_tool ? ` · ${session.last_tool}` : ""}
                </p>
                {session.error && <p className="text-destructive break-all">{session.error}</p>}
                {["queued", "running", "cancelling"].includes(session.state) && (
                  <Button variant="outline" size="sm" onClick={() => cancel(session)}>
                    取消本次会话
                  </Button>
                )}
              </div>
            ))}
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
