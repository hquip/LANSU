"use client";

import * as React from "react";
import Link from "next/link";
import { KeyRound, RefreshCw, ShieldCheck } from "lucide-react";
import { toast } from "sonner";
import { http } from "@/lib/api";
import { openDesktopCookieSyncDialog } from "@/components/desktop-toolbar";
import { isTauriDesktop } from "@/lib/server-endpoint";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";

type AuthRequest = {
  id: number;
  task_id: string;
  profile_id: string;
  profile_version: number;
  agent_key: string;
  kind: "captcha" | "qr" | "otp" | "mfa" | "login_confirmation";
  state: "pending" | "verified" | "cancelled" | "expired" | "interrupted";
  label: string;
  origin: string;
  task_name: string;
  task_paused: boolean;
  task_status: string;
  expires_at: string;
  resumed_at?: string;
};
type Scope = { taskId?: string; conversationId?: number };
const kinds: Record<AuthRequest["kind"], string> = {captcha:"图片或滑块验证码",qr:"扫码认证",otp:"短信或一次性验证码",mfa:"多因素认证",login_confirmation:"登录确认"};
const field = "w-full rounded-md border bg-background px-3 py-2 text-base md:text-sm";

function useAuthenticationRequests(scope: Scope, resolved = false) {
  const [requests, setRequests] = React.useState<AuthRequest[]>([]);
  const query = new URLSearchParams();
  if (scope.taskId) query.set("task_id", scope.taskId);
  if (scope.conversationId) query.set("conversation_id", String(scope.conversationId));
  if (resolved) query.set("include_resolved", "1");
  const queryText = query.toString();
  React.useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let controller: AbortController | null = null;
    let signature = "";
    setRequests([]);
    function schedule() {
      if (!active || document.hidden) return;
      clearTimeout(timer);
      timer = setTimeout(() => void refresh(), 5000);
    }
    async function refresh() {
      if (!active || document.hidden) return;
      controller?.abort();
      controller = new AbortController();
      try {
        const data = await http<{requests:AuthRequest[]}>(`/auth/requests?${queryText}`, {signal:controller.signal});
        if (!active) return;
        const next = data.requests ?? [];
        const nextSig = next.length === 0 ? "[]" : JSON.stringify(next);
        if (nextSig !== signature) {
          signature = nextSig;
          setRequests(next);
        }
      } catch { /* A transient poll failure must not remove a waiting execution. */ }
      finally { schedule(); }
    }
    const onVisibility = () => {
      if (document.hidden) {
        clearTimeout(timer);
        controller?.abort();
      } else {
        void refresh();
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    void refresh();
    return () => {
      active = false;
      document.removeEventListener("visibilitychange", onVisibility);
      controller?.abort();
      clearTimeout(timer);
    };
  }, [queryText]);
  return requests;
}

function AuthenticationCard({request,onNavigate}:{request:AuthRequest;onNavigate?:()=>void}) {
  const [busy,setBusy] = React.useState(false);
  const [error,setError] = React.useState("");
  const [notice,setNotice] = React.useState("");
  const [image,setImage] = React.useState("");
  const [code,setCode] = React.useState("");
  const [codeSelector,setCodeSelector] = React.useState('input[autocomplete="one-time-code"],input[name="otp"],input[name="code"]');
  const [submitSelector,setSubmitSelector] = React.useState('button[type="submit"],input[type="submit"]');
  const [storageKey,setStorageKey] = React.useState("");
  const pointer = React.useRef<{x:number;y:number}|null>(null);
  const mounted = React.useRef(true);
  React.useEffect(()=>{mounted.current=true;return()=>{mounted.current=false;};},[]);
  const pending = request.state === "pending";
  const executable = pending && !request.task_paused && !["done","failed","timeout"].includes(request.task_status);
  React.useEffect(()=>{if(!pending){setImage("");setCode("");}},[pending]);
  const href=`/function/identities?task=${encodeURIComponent(request.task_id)}&profile=${encodeURIComponent(request.profile_id)}&auth_request=${request.id}`;
  const identityAction = (action:string, extra:Record<string,unknown>={}) => http<Record<string,unknown>>(`/tasks/${request.task_id}/auth/identities/${encodeURIComponent(request.profile_id)}`,{method:"POST",body:JSON.stringify({action:"browser",version:request.profile_version,browser:{action,...extra}})});
  async function operate(action:()=>Promise<void>) {
    setBusy(true);setError("");setNotice("");
    try {await action();} catch(e) {if(mounted.current)setError((e as Error).message);}
    finally {if(mounted.current)setBusy(false);}
  }
  async function screenshot() {
    const result=await identityAction("screenshot");
    if(mounted.current&&typeof result.png==="string")setImage("data:image/png;base64,"+result.png);
  }
  async function verify() {
    const result=await http<{verified:boolean;reason?:string}>(`/auth/requests/${request.id}/verify`,{method:"POST",body:JSON.stringify({capture:true,token_storage_key:storageKey})});
    if(mounted.current)setNotice(result.verified?"实际账号已核对，认证结果已交回原 Agent。":result.reason||"尚未确认登录成功，请完成页面认证后再次核对。");
  }
  function point(event:React.PointerEvent<HTMLImageElement>) {
    const bounds=event.currentTarget.getBoundingClientRect();
    return {x:Math.max(0,Math.min(1280,Math.round((event.clientX-bounds.left)*1280/bounds.width))),y:Math.max(0,Math.min(800,Math.round((event.clientY-bounds.top)*800/bounds.height)))};
  }
  const status=request.state==="verified"?(request.resumed_at?"已交回原执行":"身份已核对，等待原执行接回"):request.state==="cancelled"?"认证等待已取消":request.state==="expired"?"认证等待已过期":request.state==="interrupted"?"认证等待已中断，请检查原任务":"等待你完成认证";
  return <section className="space-y-3 rounded-xl border border-amber-500/30 bg-background p-4" aria-label={`认证请求 ${request.id}`}>
    <div className="flex items-start gap-3"><KeyRound className="mt-0.5 size-5 shrink-0 text-amber-600"/><div className="min-w-0 flex-1"><p className="font-medium text-sm">{status} · {request.label}</p><p className="mt-1 break-words text-xs text-muted-foreground">任务 #{request.task_id} · {request.task_name}</p><p className="mt-1 break-all text-xs text-muted-foreground">{request.origin} · {kinds[request.kind]}</p></div></div>
    {pending?<>
      <p className="text-xs leading-5 text-muted-foreground">完成扫码或验证码后核对登录，原 Agent 会从等待处继续。短信和认证器代码由你自己的设备提供。</p>
      {request.task_paused?<p className="text-xs text-amber-700">原任务已暂停；认证不会自动恢复手动暂停的任务。</p>:null}
      <div className="flex flex-wrap gap-2"><Button size="sm" variant="outline" asChild><Link href={href} onClick={onNavigate}>打开认证页面</Link></Button>{isTauriDesktop()?<Button size="sm" variant="secondary" onClick={()=>{onNavigate?.();openDesktopCookieSyncDialog({taskId:request.task_id,profileId:request.profile_id,origin:request.origin,loginUrl:request.origin});}}>内置登录窗一键同步 Cookie</Button>:null}<Button size="sm" variant="outline" disabled={busy||!executable} onClick={()=>void operate(screenshot)}><RefreshCw className="size-3"/>查看／更新二维码和验证码</Button></div>
      {image?<div className="space-y-1"><p className="text-xs text-muted-foreground">扫码后刷新确认；图片支持点击，滑块支持拖动。</p><img src={image} alt="当前身份的隔离登录页面" draggable={false} className={`h-auto w-full touch-none rounded-lg border ${busy?"pointer-events-none opacity-60":"cursor-crosshair"}`} onPointerDown={event=>{event.preventDefault();pointer.current=point(event);event.currentTarget.setPointerCapture(event.pointerId);}} onPointerUp={event=>{const start=pointer.current;pointer.current=null;if(!start||busy||!executable)return;const end=point(event);void operate(async()=>{if(Math.hypot(end.x-start.x,end.y-start.y)>5)await identityAction("drag",{...start,x2:end.x,y2:end.y});else await identityAction("click",end);await screenshot();});}}/></div>:null}
      <div className="flex gap-2"><input className={field} type="password" autoComplete="one-time-code" maxLength={256} aria-label="验证码或一次性码" placeholder="图片验证码／短信码／MFA码" value={code} onChange={e=>setCode(e.target.value)}/><Button size="sm" variant="outline" disabled={busy||!executable||!code} onClick={()=>void operate(async()=>{const value=code;setCode("");await identityAction("fill",{selector:codeSelector,value});await identityAction("submit",{selector:submitSelector});await verify();})}>提交验证码</Button></div>
      <details className="text-xs"><summary className="cursor-pointer text-muted-foreground">高级表单定位与 Token 配置</summary><div className="mt-2 space-y-2"><input className={field} aria-label="认证码输入框选择器" value={codeSelector} onChange={e=>setCodeSelector(e.target.value)}/><input className={field} aria-label="认证提交按钮选择器" value={submitSelector} onChange={e=>setSubmitSelector(e.target.value)}/><input className={field} aria-label="Token存储键" placeholder="使用 localStorage Token 的网站填写确切键名，Cookie 网站留空" value={storageKey} onChange={e=>setStorageKey(e.target.value)}/></div></details>
      <div className="flex flex-wrap gap-2"><Button size="sm" disabled={busy||!executable} onClick={()=>void operate(verify)}><ShieldCheck className="size-4"/>我已完成，校验并继续</Button><Button size="sm" variant="ghost" disabled={busy} onClick={()=>void operate(async()=>{await http(`/auth/requests/${request.id}/cancel`,{method:"POST",body:"{}"});setImage("");setCode("");setNotice("已取消认证并暂停原任务；后续需要你明确恢复。");})}>取消认证并暂停任务</Button></div>
      <p className="text-xs text-muted-foreground">等待期限：{new Date(request.expires_at).toLocaleString()}。密码、Cookie、Token 和一次性码不会作为聊天消息转发。</p>
    </>:null}
    {notice?<p role="status" className="text-xs text-emerald-700 dark:text-emerald-400">{notice}</p>:null}
    {error?<p role="alert" className="break-words text-xs text-destructive">{error}。可打开认证页面检查登录进度。</p>:null}
  </section>;
}

export function AuthenticationRequestsPanel(scope:Scope) {
  const requests=useAuthenticationRequests(scope,true);
  if(!requests.length)return null;
  const pending=requests.some(r=>r.state==="pending");
  return <details className="shrink-0 border-b bg-amber-500/5 px-4 py-2.5" open={pending||undefined}><summary className="cursor-pointer text-sm font-medium">登录认证 · {requests.filter(r=>r.state==="pending").length} 项待处理</summary><div className="mt-3 grid max-h-[42dvh] gap-3 overflow-auto md:max-h-[75dvh]">{requests.map(request=><AuthenticationCard key={request.id} request={request}/>)}</div></details>;
}

export function AuthenticationAttention() {
  const requests=useAuthenticationRequests({});
  const [open,setOpen]=React.useState(false);
  const seen=React.useRef(new Set<number>());
  React.useEffect(()=>{for(const request of requests){if(seen.current.has(request.id))continue;seen.current.add(request.id);toast.info("Agent 正在等待你完成登录认证",{id:`authentication-${request.id}`,description:`任务 #${request.task_id} · ${request.label}`,duration:20000,action:{label:"处理认证",onClick:()=>setOpen(true)}});}},[requests]);
  if(!requests.length&&!open)return null;
  return <>
    {requests.length?<div className="fixed inset-x-3 top-16 z-50 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-500/30 bg-background/95 px-3.5 py-2.5 shadow-lg backdrop-blur sm:inset-x-auto sm:right-4 sm:max-w-[calc(100vw-2rem)] md:top-20" role="status"><span className="flex items-center gap-2 text-sm"><KeyRound className="size-4 shrink-0 text-amber-600"/>{requests.length} 项登录认证等待你处理</span><Button size="sm" variant="outline" onClick={()=>setOpen(true)}>处理认证</Button></div>:null}
    <Dialog open={open} onOpenChange={setOpen}><DialogContent className="max-h-[90dvh] overflow-auto sm:max-w-2xl"><DialogHeader><DialogTitle>完成登录认证</DialogTitle><DialogDescription>在隔离页面完成认证后校验实际账号，结果会交回仍在等待的原执行。</DialogDescription></DialogHeader><div className="space-y-3">{requests.length?requests.map(request=><AuthenticationCard key={request.id} request={request} onNavigate={()=>setOpen(false)}/>):<p className="text-sm text-muted-foreground">当前没有待处理认证。已完成的认证结果会由原 Agent 接回。</p>}</div></DialogContent></Dialog>
  </>;
}
