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
import type { AgentRuntimeSettings, NativeAgentSession } from "@/lib/types";

const fields = [
 ["max_agents", "同时执行的 Agent", 64], ["max_models", "同时请求模型数", 64],
 ["per_endpoint", "同一模型端点并发", 32], ["max_parallel", "单批并行子任务", 8],
 ["max_depth", "子任务嵌套深度", 4], ["child_max_turns", "每个子任务最大轮数", 64],
] as const;
const active = (state: string) => ["queued", "running", "cancelling"].includes(state);
const states: Record<string, string> = {queued: "等待名额", running: "运行中", cancelling: "取消中", cancelled: "已取消", completed: "验收通过", finished_unverified: "已结束，未验收", failed: "失败", needs_review: "待复核"};
export function AgentRuntimeCard() {
 const [value, setValue] = React.useState<AgentRuntimeSettings | null>(null);
 const [sessions, setSessions] = React.useState<NativeAgentSession[]>([]);
 const [saving, setSaving] = React.useState(false);
 const [error, setError] = React.useState("");
 const refresh = React.useCallback(async () => { try {setSessions(await api.nativeAgentSessions());} catch (e) {setError(String(e));} }, []);
 React.useEffect(() => {
  api.agentRuntimeSettings().then(setValue).catch(e => setError(String(e)));
  void refresh(); const timer = setInterval(() => {void refresh();}, 3000); return () => clearInterval(timer);
 }, [refresh]);
 const save = async () => {if (!value) return; setSaving(true); try {setValue(await api.saveAgentRuntimeSettings(value)); setError(""); toast.success("运行设置已保存，新会话生效；任务共享并发限额在下次任务启动时生效");} catch(e) {setError(String(e));toast.error(String(e));} finally {setSaving(false);}};
 const cancel = async (session: NativeAgentSession) => {try {await api.cancelNativeAgentSession(session.id,session.generation);await refresh();} catch(e) {toast.error(String(e));}};
 return <Card className="mb-4 break-inside-avoid md:mb-6">
  <CardHeader><CardTitle>Agent 运行与隔离</CardTitle><CardDescription>管理子任务并发、工作目录隔离和正在执行的会话。</CardDescription></CardHeader>
  <CardContent className="space-y-5">
   {error && <p role="alert" className="text-destructive text-sm break-all">{error}</p>}
   {value ? <>
    <div className="flex items-center justify-between gap-3"><Label htmlFor="native-children">允许 Agent 委派子任务</Label><Switch id="native-children" checked={value.subagents} onCheckedChange={subagents => setValue({...value,subagents})}/></div>
    <p className="text-muted-foreground text-xs">子任务使用独立会话，共享当前工作目录并继承父会话权限；审计、研究和复核角色只能读取。验收通过与模型自行声称完成分别显示。</p>
    <div className="grid grid-cols-2 gap-3">{fields.map(([key,label,max]) => <div className="space-y-1" key={key}><Label htmlFor={`runtime-${key}`}>{label}</Label><Input id={`runtime-${key}`} type="number" min={1} max={max} value={value[key]} onChange={e => setValue({...value,[key]:Number(e.target.value)})}/></div>)}</div>
    <div className="space-y-2"><Label>本地 Shell / 文件工具隔离</Label><Select value={value.sandbox.backend || "disabled"} onValueChange={backend => setValue({...value,sandbox:{...value.sandbox,backend,network:backend==="chroot"?"container":value.sandbox.network==="container"?"none":value.sandbox.network}})}><SelectTrigger><SelectValue/></SelectTrigger><SelectContent>
     <SelectItem value="disabled">关闭</SelectItem><SelectItem value="wsl-docker">Windows · WSL + Docker</SelectItem><SelectItem value="docker">Docker</SelectItem><SelectItem value="bwrap">Linux · Bubblewrap</SelectItem><SelectItem value="wsl-bwrap">Windows · WSL + Bubblewrap</SelectItem><SelectItem value="chroot">Linux 托管容器 · 隔离工作目录</SelectItem>
    </SelectContent></Select></div>
    {value.sandbox.backend !== "disabled" && <div className="space-y-3 rounded-md border p-3">
     <p className="text-muted-foreground text-xs">Bash、Read、Write、Edit、MultiEdit、LS、Glob、Grep 在隔离环境执行。数据库和 MCP 工具仍由平台处理；容器不继承宿主环境变量。交互式 Shell 与后台命令关闭。启动失败会停止本次会话。保存时会验证隔离环境。</p>
     <Label htmlFor="sandbox-worker">Linux Worker 文件完整路径</Label><Input id="sandbox-worker" value={value.sandbox.worker} onChange={e => setValue({...value,sandbox:{...value.sandbox,worker:e.target.value}})}/>
     {value.sandbox.backend.includes("docker") && <><Label htmlFor="sandbox-image">本机已有的容器镜像</Label><Input id="sandbox-image" placeholder="例如已构建的 xbai-sandbox:local" value={value.sandbox.image} onChange={e => setValue({...value,sandbox:{...value.sandbox,image:e.target.value}})}/></>}
     <Label>容器网络</Label><Select value={value.sandbox.network} onValueChange={network => setValue({...value,sandbox:{...value.sandbox,network}})}><SelectTrigger><SelectValue/></SelectTrigger><SelectContent>{value.sandbox.backend!=="chroot" && <SelectItem value="none">无网络</SelectItem>}{value.sandbox.backend.includes("docker") && <SelectItem value="bridge">允许容器网络（独立出口）</SelectItem>}{value.sandbox.backend==="chroot" && <SelectItem value="container">使用当前托管容器网络</SelectItem>}</SelectContent></Select>
     <div className="grid grid-cols-2 gap-3"><div><Label htmlFor="sandbox-memory">内存上限 MB</Label><Input id="sandbox-memory" type="number" min={64} max={32768} value={value.sandbox.memory_mb} onChange={e => setValue({...value,sandbox:{...value.sandbox,memory_mb:Number(e.target.value)}})}/></div><div><Label htmlFor="sandbox-timeout">单次工具超时 秒</Label><Input id="sandbox-timeout" type="number" min={1} max={600} value={value.sandbox.timeout_seconds} onChange={e => setValue({...value,sandbox:{...value.sandbox,timeout_seconds:Number(e.target.value)}})}/></div></div>
    </div>}
    <Button disabled={saving} onClick={save}>{saving ? "验证并保存中…" : "保存运行设置"}</Button>
   </> : !error && <p className="text-sm text-muted-foreground">加载运行设置…</p>}
   <div className="border-t pt-4 space-y-3"><div className="flex items-center justify-between"><Label>最近会话与子任务</Label><Button variant="ghost" size="sm" onClick={refresh}>刷新</Button></div>
    {sessions.length === 0 && <p className="text-muted-foreground text-xs">当前进程尚未记录会话。任务启动或聊天运行后会出现在这里。</p>}
    <div className="max-h-96 overflow-y-auto space-y-2">{sessions.map(session => <div key={`${session.id}:${session.generation}`} className="rounded-md border p-2 text-xs space-y-1">
     <div className="flex justify-between gap-2"><span className="font-medium break-all">{session.name || session.id}</span><span className="shrink-0">{states[session.state] || session.state}</span></div>
     <p className="text-muted-foreground break-all">{session.parent_id ? `父会话 ${session.parent_id} · ` : ""}{session.role || "主会话"} · {session.phase}{session.last_tool ? ` · ${session.last_tool}` : ""}</p>
     {session.error && <p className="text-destructive break-all">{session.error}</p>}
     {active(session.state) && <Button variant="outline" size="sm" onClick={() => cancel(session)}>取消本次会话</Button>}
    </div>)}</div>
   </div>
  </CardContent>
 </Card>;
}
