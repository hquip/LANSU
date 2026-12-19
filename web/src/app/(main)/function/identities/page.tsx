"use client";
import {Suspense,useCallback,useEffect,useRef,useState} from "react";
import {useSearchParams} from "next/navigation";
import {api,http} from "@/lib/api";
import {openDesktopCookieSyncDialog} from "@/components/desktop-toolbar";
import {isTauriDesktop} from "@/lib/server-endpoint";
import {Button} from "@/components/ui/button";
import {KeyRound,RefreshCw,ShieldCheck,Camera,Copy,Trash2,ShieldAlert,Play} from "lucide-react";
import {CloudKeeperPanel,type IdentityKeepaliveInfo} from "./_components/cloud-keeper-panel";
import {CrossTaskSyncCard} from "./_components/cross-task-sync-card";
type Profile={id:string;task_id:number;label:string;origin:string;state:string;subject?:string;role?:string;reason?:string;verified_at?:string;valid_until?:string;version:number;has_password:boolean;cookie_count:number;header_count:number;login:{url?:string};probe:{url:string;subject_path:string;expected_subject:string;role_path?:string;expected_role?:string};keepalive?:IdentityKeepaliveInfo};
type AuthDiffCell={identity_id:string;label:string;subject?:string;role?:string;status:number;length:number;similarity:number;error?:string;is_error_body?:boolean};
type AuthDiffItem={url:string;verdict:string;severity:string;reason:string;suspect_identities?:string[];baseline?:AuthDiffCell;anonymous?:AuthDiffCell;compares?:AuthDiffCell[];fact_id?:number};
type AuthDiffReport={origin:string;total_candidates:number;tested_count:number;anomalies_count:number;signature_skipped:number;facts_written?:number[];results:AuthDiffItem[];note:string};
const verdictLabels:Record<string,{text:string;cls:string}>={
 idor_suspected:{text:"疑似水平越权 (IDOR)",cls:"bg-red-100 text-red-800 border-red-200"},
 unauth_access:{text:"疑似未授权访问",cls:"bg-red-100 text-red-800 border-red-200"},
 privilege_leak_suspected:{text:"疑似垂直越权 (BFLA)",cls:"bg-red-100 text-red-800 border-red-200"},
 partial_leak_suspected:{text:"疑似部分字段泄露",cls:"bg-amber-100 text-amber-800 border-amber-200"},
 signature_required:{text:"需签名已跳过",cls:"bg-slate-100 text-slate-700 border-slate-200"},
 public_or_identical:{text:"疑似公开接口",cls:"bg-blue-50 text-blue-700 border-blue-200"},
 properly_blocked:{text:"权限正常拦截",cls:"bg-emerald-50 text-emerald-700 border-emerald-200"},
 baseline_failed:{text:"基准未返回2xx",cls:"bg-muted text-muted-foreground border-border"},
 skipped:{text:"安全规则跳过",cls:"bg-muted text-muted-foreground border-border"},
};
const states:Record<string,string>={unverified:"待验证",verified:"身份已核对",expired:"需重新核对",needs_login:"需要登录",needs_recheck:"需要复核",needs_human:"需要人工认证",identity_mismatch:"账号不匹配",role_mismatch:"角色不匹配"};
const field="w-full rounded-lg border bg-background px-3 py-2 text-base md:text-sm";
function IdentitiesWorkspace(){
 const search=useSearchParams();const desiredTask=search.get("task")||"";const desiredProfile=search.get("profile")||"";
 const [tasks,setTasks]=useState<{id:string;name?:string;description:string}[]>([]);const [task,setTask]=useState("");const [profiles,setProfiles]=useState<Profile[]>([]);const [selected,setSelected]=useState<Profile|null>(null);
 const [busy,setBusy]=useState(false);const [error,setError]=useState("");const [notice,setNotice]=useState("");const generation=useRef(0);
 const [label,setLabel]=useState("");const [origin,setOrigin]=useState("");const [probeURL,setProbeURL]=useState("");const [subjectPath,setSubjectPath]=useState("user.id");const [subject,setSubject]=useState("");const [rolePath,setRolePath]=useState("user.role");const [role,setRole]=useState("");
 const [username,setUsername]=useState("");const [password,setPassword]=useState("");const [cookie,setCookie]=useState("");const [token,setToken]=useState("");const [loginURL,setLoginURL]=useState("");const [tokenPath,setTokenPath]=useState("");const [browserOrigins,setBrowserOrigins]=useState("");
 const [storage,setStorage]=useState<{cookies?:unknown[];origins?:{origin:string;localStorage?:{name:string;value:string}[]}[]}|null>(null);
 const [pageURL,setPageURL]=useState("");const [userSelector,setUserSelector]=useState('input[name="username"],input[type="email"]');const [passwordSelector,setPasswordSelector]=useState('input[type="password"]');const [submitSelector,setSubmitSelector]=useState('button[type="submit"],input[type="submit"]');
 const [otpSelector,setOtpSelector]=useState('input[name="otp"]');const [otp,setOtp]=useState("");const [storageKey,setStorageKey]=useState("");const [image,setImage]=useState("");const [snapshot,setSnapshot]=useState("");
 const [diffBaseline,setDiffBaseline]=useState("");const [diffCompares,setDiffCompares]=useState<string[]>([]);const [diffAnon,setDiffAnon]=useState(true);const [diffWriteFacts,setDiffWriteFacts]=useState(true);const [diffPrefix,setDiffPrefix]=useState("");const [diffURLs,setDiffURLs]=useState("");const [diffRunning,setDiffRunning]=useState(false);const [diffReport,setDiffReport]=useState<AuthDiffReport|null>(null);
 useEffect(()=>{api.tasks().then(r=>setTasks(r.tasks)).catch(e=>setError(String(e)))},[]);
 useEffect(()=>{if(desiredTask)setTask(desiredTask)},[desiredTask]);
 const refresh=useCallback(async()=>{if(!task){setProfiles([]);return}const captured=generation.current;try{const r=await http<{identities:Profile[]}>(`/tasks/${task}/auth/identities`);if(captured!==generation.current)return;setProfiles(r.identities);setSelected(previous=>r.identities.find(p=>p.id===(previous?.id||desiredProfile))??null)}catch(e){if(captured===generation.current)setError(String(e))}},[task,desiredProfile]);
 useEffect(()=>{generation.current++;setSelected(null);setImage("");setSnapshot("");setError("");setNotice("");setDiffReport(null);setDiffBaseline("");setDiffCompares([]);void refresh()},[refresh]);
 useEffect(()=>{if(selected)setPageURL(selected.origin)},[selected?.id,selected?.origin]);
 function choose(profile:Profile){generation.current++;setSelected(profile);setPageURL(profile.origin);setImage("");setSnapshot("");setError("");setNotice("")}
 async function create(){
  const effectiveSubject=subject.trim()||username.trim();
  if(!effectiveSubject){setError("请填写「预期用户标识」（例如 Google 邮箱）或在下方填写账号");return}
  setBusy(true);setError("");setNotice("");const captured=generation.current;
  try{
   const cookies=storage?.cookies??cookie.split(";").map(part=>{const i=part.indexOf("=");return i>0?{name:part.slice(0,i).trim(),value:part.slice(i+1).trim(),path:"/"}:null}).filter(Boolean);
   let local:Record<string,string>={};for(const entry of storage?.origins??[]){if(entry.origin===origin.replace(/\/$/,"")){local=Object.fromEntries((entry.localStorage??[]).map(p=>[p.name,p.value]))}}
   const profile=await http<Profile>(`/tasks/${task}/auth/identities`,{method:"POST",body:JSON.stringify({label:label.trim(),origin:origin.trim(),probe:{url:probeURL.trim(),subject_path:subjectPath.trim()||"html:contains",expected_subject:effectiveSubject,role_path:role?rolePath:"",expected_role:role},login:{url:loginURL.trim(),token_path:tokenPath.trim()},credentials:{username:username.trim(),password,cookies,headers:token?{Authorization:token.startsWith("Bearer ")?token:"Bearer "+token}:{},local_storage:local},browser_origins:browserOrigins.split(/[\n,]/).map(s=>s.trim()).filter(Boolean)})});
   if(captured!==generation.current)return;setUsername("");setPassword("");setCookie("");setToken("");setStorage(null);setSelected(profile);setPageURL(profile.origin);setNotice("身份已保存！请直接点右侧「打开云端登录浏览器」完成首次登录并开启自动保活。");await refresh()
  }catch(e){if(captured===generation.current)setError(String(e))}finally{setBusy(false)}
 }
 async function action(name:string,browser?:Record<string,unknown>){
  if(!task||!selected)return;const captured=generation.current;setBusy(true);setError("");setNotice("");
  try{
   const result=await http<Record<string,unknown>>(`/tasks/${task}/auth/identities/${selected.id}`,{method:"POST",body:JSON.stringify({action:name,version:selected.version,...(browser?{browser}:{})})});
   if(captured!==generation.current)return;
   if(name==="revoke"){setSelected(null);setImage("");setNotice("身份引用已撤销。")}
   else if(browser?.action==="screenshot"&&typeof result.png==="string"){setImage("data:image/png;base64,"+result.png)}
   else if(browser?.action==="snapshot"){setSnapshot(JSON.stringify(result,null,2))}
   else if(browser?.action==="capture"){const identity=result.identity as Profile|undefined;setNotice(identity?.state==="verified"?"实际账号已核对，结果已交回仍在等待的原 Agent；手动暂停或停止的任务不会自动恢复。":"登录态已保存，但实际账号尚未核对成功，请检查登录进度或身份校验配置。")}
   else if(name==="verify"||name==="login"){setNotice(String(result.reason??"身份操作已完成"))}
   else{setNotice("浏览器操作已完成；点击截图可继续人工认证。")}
   await refresh()
  }catch(e){if(captured===generation.current)setError(String(e))}finally{setBusy(false)}
 }
 async function runDiff(){
  if(!task||!diffBaseline){setError("请先选择一个已核对的基准身份");return}
  setDiffRunning(true);setError("");setNotice("");
  try{
   const urls=diffURLs.split(/\r?\n/).map(s=>s.trim()).filter(Boolean);
   const r=await http<AuthDiffReport>(`/tasks/${task}/auth/diff`,{method:"POST",body:JSON.stringify({baseline_profile_id:diffBaseline,compare_profile_ids:diffCompares,include_anonymous:diffAnon,path_prefix:diffPrefix.trim(),urls,write_facts:diffWriteFacts})});
   setDiffReport(r);
   setNotice(`只读差分完成：测试 ${r.tested_count} 个 GET 接口，发现 ${r.anomalies_count} 条可疑越权/未授权异常（签名跳过 ${r.signature_skipped} 个）${r.facts_written?.length?`，已写入黑板事实 ${r.facts_written.length} 条`:""}。`);
  }catch(e){setError(String(e))}finally{setDiffRunning(false)}
 }
 const browser=(name:string,extra:Record<string,unknown>={})=>action("browser",{action:name,...extra});
 async function fileChange(file:File|undefined){if(!file)return;try{if(file.size>262144)throw new Error("登录态文件超过256 KiB");setStorage(JSON.parse(await file.text()));setNotice("登录态文件已读取，提交后按目标源导入。")}catch(e){setError(String(e))}}
 const currentVerified=selected?.state==="verified"&&Date.parse(selected.valid_until??"")>Date.now();
 const verifiedProfiles=profiles.filter(p=>p.state==="verified"&&Date.parse(p.valid_until??"")>Date.now());
 return <div className="mx-auto w-full max-w-[1600px] space-y-5">
  <header className="flex flex-wrap items-center justify-between gap-3"><div><p className="mb-1 flex items-center gap-2 text-xs tracking-[0.18em] text-emerald-700"><KeyRound size={15}/> LANSU / IDENTITIES</p><h1 className="text-2xl font-semibold">登录身份</h1><p className="mt-1 text-sm text-muted-foreground">任务内按账号隔离，验证实际身份后以引用交给子 Agent。匿名、A、B 的登录态分别管理。</p></div><select aria-label="身份所属任务" className={field+" max-w-sm"} disabled={busy} value={task} onChange={e=>setTask(e.target.value)}><option value="">选择任务</option>{tasks.map(t=><option key={t.id} value={t.id}>#{t.id} · {t.name||t.description}</option>)}</select></header>
  {error&&<p role="alert" className="rounded-xl border border-red-200 bg-red-50 p-3 text-sm text-red-800">{error}</p>}
  {notice&&<p role="status" className="rounded-xl border border-emerald-200 bg-emerald-50 p-3 text-sm text-emerald-900">{notice}</p>}
  <div className="grid gap-5 xl:grid-cols-[360px_minmax(0,1fr)]">
   <aside className="min-w-0 space-y-4">
    <section className="space-y-3 rounded-xl border bg-card p-5"><div className="flex items-center justify-between"><h2 className="font-semibold">任务身份</h2><Button variant="outline" size="sm" disabled={!task||busy} onClick={()=>void refresh()}><RefreshCw size={14}/>刷新</Button></div>{!profiles.length&&<p className="py-4 text-sm text-muted-foreground">{task?"暂无身份，可直接从下方「一键跨任务同步」复用，或新建 A / B 引用。":"选择任务后查看身份。"}</p>}{profiles.map(p=><button key={p.id} disabled={busy} onClick={()=>choose(p)} className={"w-full rounded-lg border p-3 text-left text-sm hover:bg-muted "+(selected?.id===p.id?"border-emerald-600":"")}><div className="flex justify-between gap-2"><strong>{p.label}</strong><span className="text-xs text-muted-foreground">{states[p.state]||p.state}</span></div><p className="mt-1 break-all text-xs text-muted-foreground">{p.origin}</p>{p.subject&&<p className="mt-2 text-xs">实际账号：{p.subject}{p.role?" · "+p.role:""}</p>}{p.keepalive?.enabled&&<p className="mt-1 text-[11px] text-emerald-600">● 云端自动保活中（每 {p.keepalive.interval_minutes||8} 分钟）</p>}{p.keepalive?.mirror_from_task_id?<p className="mt-1 text-[11px] text-emerald-600">🔗 跟随任务 #{p.keepalive.mirror_from_task_id} 联动保活</p>:null}</button>)}</section>
    <CrossTaskSyncCard taskId={task} onSynced={refresh} />
    <section className="space-y-3 rounded-xl border bg-card p-5"><div className="flex flex-wrap items-center justify-between gap-2"><h2 className="font-semibold">创建 / 导入身份</h2><Button type="button" size="sm" variant="outline" onClick={()=>{if(!label)setLabel("Google 账号 A");setOrigin("https://console.cloud.google.com");setProbeURL("https://console.cloud.google.com/?hl=en&authuser=0");setSubjectPath("html:contains");setBrowserOrigins("https://accounts.google.com\nhttps://myaccount.google.com\nhttps://cloud.google.com");setNotice("已填入 Google Cloud 预设：只需填写你的 Google 邮箱作为「预期用户标识」，保存后点右侧「打开云端登录浏览器」登录一次并开启自动保活即可。")}}>Google 预设</Button></div>
     <input className={field} aria-label="身份名称" placeholder="名称，例如账号 A / 普通用户" value={label} onChange={e=>setLabel(e.target.value)}/>
     <input className={field} aria-label="目标源" placeholder="https://app.example.com" value={origin} onChange={e=>setOrigin(e.target.value)}/>
     <input className={field} aria-label="身份探针URL" placeholder="只读用户信息接口完整URL，例如 /api/me" value={probeURL} onChange={e=>setProbeURL(e.target.value)}/>
     <div className="grid grid-cols-1 gap-2 sm:grid-cols-2"><input className={field} aria-label="用户标识字段" placeholder="JSON路径 或 html:contains" value={subjectPath} onChange={e=>setSubjectPath(e.target.value)}/><input className={field+(!(subject.trim()||username.trim())?" border-amber-500/70":"")} aria-label="预期用户标识" placeholder="必填：预期用户ID 或 Google 邮箱" value={subject} onChange={e=>setSubject(e.target.value)}/></div>
     <div className="grid grid-cols-1 gap-2 sm:grid-cols-2"><input className={field} aria-label="角色字段" placeholder="角色字段路径" value={rolePath} onChange={e=>setRolePath(e.target.value)}/><input className={field} aria-label="预期角色" placeholder="预期角色，可选" value={role} onChange={e=>setRole(e.target.value)}/></div>
     <details className="rounded-lg border p-3 text-sm"><summary className="cursor-pointer">已有 Cookie / Token / 浏览器登录态</summary><div className="mt-3 space-y-2"><textarea className={field} aria-label="Cookie" placeholder="Cookie: sid=…; csrf=…（不回显）" value={cookie} onChange={e=>setCookie(e.target.value.replace(/^Cookie:\s*/i,""))}/><input className={field} type="password" autoComplete="off" aria-label="Token" placeholder="Bearer Token，可选" value={token} onChange={e=>setToken(e.target.value)}/><label className="block text-xs">导入 Playwright storage state JSON<input className="mt-1 block w-full text-xs" type="file" accept=".json" onChange={e=>void fileChange(e.target.files?.[0])}/></label></div></details>
     <details className="rounded-lg border p-3 text-sm"><summary className="cursor-pointer">账号密码 / 登录接口</summary><div className="mt-3 space-y-2"><input className={field} autoComplete="off" aria-label="账号" placeholder="账号（如 Google 邮箱），可选" value={username} onChange={e=>{const v=e.target.value;setUsername(v);if(!subject.trim()&&v.includes("@"))setSubject(v)}}/><input className={field} type="password" autoComplete="new-password" aria-label="密码" placeholder="密码，不回显" value={password} onChange={e=>setPassword(e.target.value)}/><input className={field} aria-label="登录接口URL" placeholder="同源登录接口URL，可选；一次JSON登录尝试" value={loginURL} onChange={e=>setLoginURL(e.target.value)}/><input className={field} aria-label="登录Token字段" placeholder="响应Token路径，例如 data.token" value={tokenPath} onChange={e=>setTokenPath(e.target.value)}/></div></details>
     <details className="rounded-lg border p-3 text-sm"><summary className="cursor-pointer">SSO / 浏览器附加源</summary><textarea className={field+" mt-2"} aria-label="浏览器允许源" placeholder="明确允许的SSO/CDN源，每行一项；凭据API仍只发给目标源" value={browserOrigins} onChange={e=>setBrowserOrigins(e.target.value)}/></details>
     <Button className="w-full" disabled={!task||busy||!label.trim()||!origin.trim()||!probeURL.trim()||!(subject.trim()||username.trim())} onClick={()=>void create()}>加密保存身份</Button>
     {(!task||!label.trim()||!origin.trim()||!probeURL.trim()||!(subject.trim()||username.trim()))&&<p className="text-xs text-amber-600">保存前需补全：{[ !task&&"右上角先选任务", !label.trim()&&"身份名称", !origin.trim()&&"目标源", !probeURL.trim()&&"身份探针URL", !(subject.trim()||username.trim())&&"预期用户标识（Google 邮箱）" ].filter(Boolean).join(" / ")}</p>}
     <p className="text-xs leading-5 text-muted-foreground">保存后在右侧点「打开云端登录浏览器」即可直接登录并开启每 8 分钟自动保活。</p>
    </section>
   </aside>
   <main className="min-w-0 space-y-4">
    {!selected?<section className="flex min-h-56 flex-col items-center justify-center gap-3 rounded-xl border bg-card p-6 text-muted-foreground"><ShieldCheck size={34}/><p className="text-sm">选择一个身份，验证账号或进入后台登录流程。</p></section>:<>
     <section className="space-y-3 rounded-xl border bg-card p-5"><div className="flex flex-wrap items-start justify-between gap-3"><div><h2 className="text-lg font-semibold">{selected.label}</h2><p className="mt-1 text-sm text-muted-foreground">{states[selected.state]||selected.state} · {selected.origin}</p></div><Button size="sm" variant="outline" disabled={busy} onClick={()=>void action("revoke")}><Trash2 size={14}/>撤销引用</Button></div>
      <div className="flex items-center gap-2 rounded-lg bg-muted p-3"><code className="min-w-0 flex-1 break-all text-xs">{selected.id}</code><Button aria-label="复制身份引用" variant="ghost" size="sm" onClick={()=>void navigator.clipboard.writeText(selected.id)}><Copy size={14}/></Button></div>
      <p className="text-sm">{selected.reason}</p><p className="text-xs text-muted-foreground">实际账号：{selected.subject||"尚未确认"} · 角色：{selected.role||"未声明"} · Cookie {selected.cookie_count} 项 / 认证头 {selected.header_count} 项</p>
      <div className="flex flex-wrap gap-2"><Button disabled={busy} onClick={()=>void action("verify")}><ShieldCheck size={15}/>校验实际身份与匿名对照</Button><Button variant="outline" disabled={busy||!selected.has_password||!selected.login.url} onClick={()=>void action("login")}>登录接口尝试一次</Button>{isTauriDesktop()&&<Button variant="secondary" disabled={busy} onClick={()=>openDesktopCookieSyncDialog({taskId:task,profileId:selected.id,origin:selected.origin,loginUrl:selected.origin})}><KeyRound size={15}/>内置登录窗一键续期 Cookie</Button>}</div>
      <p className="text-xs leading-5 text-muted-foreground">{currentVerified?"可在 auth_request、auth_diff_readonly、APITest httpRaw 或身份矩阵中使用此引用；不同账号须使用不同引用。":"验证前不向业务接口注入登录态；过期或账号不匹配会要求复核。"} 请求不自动跟跳或重试，业务401需要检查身份，403也可能是正常权限拒绝。</p>
     </section>
     <CloudKeeperPanel taskId={task} profile={selected} onUpdated={refresh} />
     <details className="rounded-xl border bg-card p-5"><summary className="cursor-pointer font-semibold">传统隔离浏览器登录（Playwright MCP，一次性不持久）</summary><div className="mt-3 space-y-3"><p className="text-xs leading-5 text-muted-foreground">后台浏览器按任务和身份独立。可通过截图扫码、点击及一次性码完成认证，随后导入登录态；不会接管当前 Chrome。</p>
      <div className="flex gap-2"><input className={field} aria-label="登录页面地址" value={pageURL} onChange={e=>setPageURL(e.target.value)} placeholder="允许源内的实际登录页面URL"/><Button variant="outline" disabled={busy} onClick={()=>void browser("open",{url:pageURL})}>打开</Button></div>
      <details className="rounded-lg border p-3 text-sm"><summary className="cursor-pointer">表单定位与人工认证</summary><div className="mt-3 grid gap-2 md:grid-cols-2"><input className={field} aria-label="账号选择器" value={userSelector} onChange={e=>setUserSelector(e.target.value)}/><input className={field} aria-label="密码选择器" value={passwordSelector} onChange={e=>setPasswordSelector(e.target.value)}/><Button variant="outline" disabled={busy||!selected.has_password} onClick={()=>void browser("fill_login",{username_selector:userSelector,password_selector:passwordSelector})}>填入保存的账号密码</Button><input className={field} aria-label="提交选择器" value={submitSelector} onChange={e=>setSubmitSelector(e.target.value)}/><Button variant="outline" disabled={busy} onClick={()=>void browser("submit",{selector:submitSelector})}>提交一次登录表单</Button><input className={field} aria-label="一次性码选择器" value={otpSelector} onChange={e=>setOtpSelector(e.target.value)}/><input className={field} type="password" autoComplete="one-time-code" aria-label="一次性码" placeholder="验证码 / 一次性码" value={otp} onChange={e=>setOtp(e.target.value)}/><Button variant="outline" disabled={busy||!otp} onClick={()=>{void browser("fill",{selector:otpSelector,value:otp});setOtp("")}}>填入一次性码</Button></div></details>
      <div className="flex flex-wrap gap-2"><Button variant="outline" disabled={busy} onClick={()=>void browser("snapshot")}>检查表单结构</Button><Button variant="outline" disabled={busy} onClick={()=>void browser("screenshot")}><Camera size={14}/>查看 / 更新登录截图</Button><Button variant="outline" disabled={busy} onClick={()=>{void browser("close");setImage("")}}>关闭此身份浏览器</Button></div>
      {snapshot&&<pre className="max-h-56 overflow-auto whitespace-pre-wrap rounded-lg bg-muted p-3 text-xs">{snapshot}</pre>}
      {image&&<div className="space-y-1"><p className="text-xs text-muted-foreground">点击截图会在此登录浏览器点击对应位置；扫码后更新截图确认。</p><img alt="当前身份的隔离登录浏览器" src={image} className={"w-full rounded-lg border "+(busy?"pointer-events-none opacity-60":"cursor-crosshair")} onClick={e=>{const box=e.currentTarget.getBoundingClientRect();void browser("click",{x:Math.round((e.clientX-box.left)*1280/box.width),y:Math.round((e.clientY-box.top)*800/box.height)})}}/></div>}
      <input className={field} aria-label="浏览器Token存储键" placeholder="若接口使用localStorage Token，填写确切键名；Cookie网站留空" value={storageKey} onChange={e=>setStorageKey(e.target.value)}/>
      <Button disabled={busy} onClick={()=>void browser("capture",{token_storage_key:storageKey})}>登录完成，导入并核对实际账号</Button><p className="text-xs leading-5 text-muted-foreground">需要回到目标站点后导入。浏览器资料会加密保存，其他 Worker 只需同任务内的身份引用。</p>
     </div></details>
    </>}
    {task&&<section className="space-y-3 rounded-xl border bg-card p-5">
     <div className="flex flex-wrap items-center justify-between gap-2">
      <div><h2 className="flex items-center gap-2 font-semibold"><ShieldAlert size={16} className="text-amber-600"/>Capx + Identity 只读多身份自动差分引擎</h2><p className="mt-0.5 text-xs text-muted-foreground">零 Token 纯 Go 确定性重放抓包 GET 接口，自动清洗动态噪声并计算 JSON 结构 Diff；自动跳过写路径与动态签名接口，高可疑异常直接写成黑板 Fact。</p></div>
      <Button size="sm" disabled={diffRunning||!diffBaseline} onClick={()=>void runDiff()}><Play size={14}/>{diffRunning?"差分运行中…":"一键运行只读差分"}</Button>
     </div>
     <div className="grid gap-3 md:grid-cols-2">
      <div>
       <label className="mb-1 block text-xs font-medium">基准身份（如账号 A / 高权，仅可选已核对身份）</label>
       <select className={field} value={diffBaseline} onChange={e=>{setDiffBaseline(e.target.value);setDiffCompares(prev=>prev.filter(id=>id!==e.target.value))}}>
        <option value="">选择基准身份（当前已核对 {verifiedProfiles.length} 个）</option>
        {verifiedProfiles.map(p=><option key={p.id} value={p.id}>{p.label} · {p.subject}{p.role?` (${p.role})`:""} · {p.origin}</option>)}
       </select>
      </div>
      <div>
       <label className="mb-1 block text-xs font-medium">抓包路径前缀过滤（可选，如 /api/）</label>
       <input className={field} placeholder="留空则采集该源全部安全 GET 接口" value={diffPrefix} onChange={e=>setDiffPrefix(e.target.value)}/>
      </div>
     </div>
     {verifiedProfiles.filter(p=>p.id!==diffBaseline).length>0&&<div className="space-y-1">
      <p className="text-xs font-medium">对比身份（多选不同账号，如账号 B / 低权）</p>
      <div className="flex flex-wrap gap-2">
       {verifiedProfiles.filter(p=>p.id!==diffBaseline).map(p=>{
        const checked=diffCompares.includes(p.id);
        return <label key={p.id} className="flex cursor-pointer items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs">
         <input type="checkbox" checked={checked} onChange={e=>setDiffCompares(prev=>e.target.checked?[...prev,p.id]:prev.filter(x=>x!==p.id))}/>
         <span>{p.label} ({p.subject})</span>
        </label>;
       })}
      </div>
     </div>}
     <div className="flex flex-wrap gap-4 text-xs">
      <label className="flex cursor-pointer items-center gap-1.5"><input type="checkbox" checked={diffAnon} onChange={e=>setDiffAnon(e.target.checked)}/>包含空凭据匿名对照</label>
      <label className="flex cursor-pointer items-center gap-1.5"><input type="checkbox" checked={diffWriteFacts} onChange={e=>setDiffWriteFacts(e.target.checked)}/>将高可疑异常自动写入任务黑板 Fact（唤醒 Planner）</label>
     </div>
     <details className="rounded-lg border p-3 text-xs"><summary className="cursor-pointer font-medium">可选：手工指定同源 GET URL（留空则自动从 Capx 抓包采集）</summary><textarea className={field+" mt-2 font-mono text-base md:text-xs"} rows={3} placeholder={"每行一条完整 GET URL，例如：\nhttps://app.example.com/api/orders/10042"} value={diffURLs} onChange={e=>setDiffURLs(e.target.value)}/></details>
     {diffReport&&<div className="space-y-2 pt-1">
      <div className="flex flex-wrap gap-2 text-xs">
       <span className="rounded bg-muted px-2 py-1">候选 {diffReport.total_candidates}</span>
       <span className="rounded bg-muted px-2 py-1">实测 {diffReport.tested_count}</span>
       <span className="rounded bg-red-100 px-2 py-1 font-medium text-red-800">可疑异常 {diffReport.anomalies_count}</span>
       <span className="rounded bg-slate-100 px-2 py-1 text-slate-700">签名跳过 {diffReport.signature_skipped}</span>
       {diffReport.facts_written&&diffReport.facts_written.length>0&&<span className="rounded bg-emerald-100 px-2 py-1 text-emerald-800">写入 Fact: {diffReport.facts_written.map(id=>`#${id}`).join(", ")}</span>}
      </div>
      <div className="max-h-80 space-y-2 overflow-y-auto pr-1">
       {diffReport.results.map((item,i)=>{
        const badge=verdictLabels[item.verdict]??{text:item.verdict,cls:"bg-muted text-muted-foreground border-border"};
        return <div key={i} className="rounded-lg border p-3 text-xs">
         <div className="flex flex-wrap items-center justify-between gap-2">
          <code className="break-all font-medium">{item.url}</code>
          <span className={"shrink-0 rounded border px-2 py-0.5 text-[11px] font-medium "+badge.cls}>{badge.text}{item.fact_id?` · Fact #${item.fact_id}`:""}</span>
         </div>
         <p className="mt-1 text-muted-foreground">{item.reason}</p>
         <div className="mt-1.5 flex flex-wrap gap-2 text-[11px] text-muted-foreground">
          {item.baseline&&<span>基准[{item.baseline.label}]: {item.baseline.status} ({item.baseline.length}B)</span>}
          {item.anonymous&&<span>匿名: {item.anonymous.status} (相似度 {(item.anonymous.similarity*100).toFixed(0)}%)</span>}
          {item.compares?.map(c=><span key={c.identity_id}>{c.label}: {c.status} (相似度 {(c.similarity*100).toFixed(0)}%)</span>)}
         </div>
        </div>;
       })}
      </div>
     </div>}
    </section>}
   </main>
  </div>
 </div>
}
export default function IdentitiesPage(){return <Suspense fallback={<div className="p-6 text-sm text-muted-foreground">正在加载登录身份…</div>}><IdentitiesWorkspace/></Suspense>}
