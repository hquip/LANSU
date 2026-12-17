"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { FileCode2, Upload, Play, Square, Download, Search, ArrowRight, AlertTriangle } from "lucide-react";
import { api, http } from "@/lib/api";
import { Button } from "@/components/ui/button";

type Request = {action:string;path:string;query?:string;class?:string;kind?:string;offset?:number;limit?:number;all?:boolean};
type Report = {id:string;status:string;input:string;input_sha256:string;engine_version:string;report_file:string;source_file?:string;error?:string;request:Request;artifacts?:{path:string;sha256:string;bytes:number}[];result:{package?:string;manifest?:string;permissions?:string[];components?:{kind:string;name:string;exported:string}[];total:number;classes?:{name:string;dex:string}[];references?:{class:string;method:string;matched:string[]}[];source?:string;output?:string;warnings?:string[];fallback_methods?:number;methods?:number}};
type Job = {id:string;state:string;created_at:string;request:Request;error?:string;progress:{phase:string;done:number;total:number};report?:Report};
const labels:Record<string,string>={queued:"排队中",snapshot:"准备输入",analyzing:"分析中",exporting:"导出中",running:"运行中",complete:"完成",partial:"部分成功",failed:"失败",cancelled:"已取消"};
const field="w-full rounded-lg border bg-background px-3 py-2 text-base md:text-sm";
function requestTarget(request?:Request){
 if(request?.action==="class")return request.class;
 if(request?.action==="refs")return [request.class,request.query].filter(Boolean).join(" · ");
 if(request?.action==="list"||request?.action==="dump")return request.query;
}
export default function AndroidAnalysisPage(){
 const [tasks,setTasks]=useState<{id:string;name?:string;description:string}[]>([]);
 const [task,setTask]=useState("");const [path,setPath]=useState("");
 const [action,setAction]=useState("inspect");const [query,setQuery]=useState("");const [className,setClassName]=useState("");const [kind,setKind]=useState("string");const [all,setAll]=useState(false);
 const [offset,setOffset]=useState(0);const [jobs,setJobs]=useState<Job[]>([]);const [reports,setReports]=useState<Report[]>([]);const [selected,setSelected]=useState<Report|null>(null);
 const [source,setSource]=useState("");const [line,setLine]=useState(1);const [error,setError]=useState("");const [busy,setBusy]=useState(false);const upload=useRef<HTMLInputElement>(null);
 const generation=useRef(0);
 useEffect(()=>{api.tasks().then(r=>setTasks(r.tasks)).catch(e=>setError(String(e)));},[]);
 const refresh=useCallback(async()=>{
  if(!task)return;const token=generation.current;
  try{const [j,r]=await Promise.all([http<Job[]>(`/tasks/${task}/android/jobs`),http<Report[]>(`/tasks/${task}/android/reports`)]);if(token!==generation.current)return;setJobs(j.sort((a,b)=>b.created_at.localeCompare(a.created_at)));setReports(r);}
  catch(e){if(token===generation.current)setError(String(e))}
 },[task]);
 useEffect(()=>{generation.current++;setSelected(null);setSource("");setJobs([]);setReports([]);setPath("");setError("");void refresh();const timer=setInterval(()=>void refresh(),1500);return()=>clearInterval(timer)},[refresh]);
 async function run(request?:Request){
  if(!task||!(request?.path??path))return;setBusy(true);setError("");
  try{await http<Job>(`/tasks/${task}/android/jobs`,{method:"POST",body:JSON.stringify(request??{action,path,query,class:className,kind,all,offset,limit:100})});await refresh()}catch(e){setError(String(e))}finally{setBusy(false)}
 }
 async function view(report:Report){
  const token=generation.current;setError("");setSource("");
  try{
   const file=await api.workspaceRead(`tasks/${task}/${report.report_file}`);
   const full=file.content?JSON.parse(file.content) as Report:report;
   if(token!==generation.current)return;setSelected(full);
   if(full.source_file){const f=await api.workspaceRead(`tasks/${task}/${full.source_file}`);if(token!==generation.current)return;setSource(f.content??"文件超过预览上限，请下载完整源码。");}
  }catch(e){setError(String(e))}
 }
 async function viewJob(job:Job){
  try{const data=await http<Job>(`/tasks/${task}/android/jobs/${job.id}`);if(data.report?.report_file)await view(data.report);else setError(data.error??"分析仍在运行")}catch(e){setError(String(e))}
 }
 async function cancel(job:Job){try{await http(`/tasks/${task}/android/jobs/${job.id}/cancel`,{method:"POST"});await refresh()}catch(e){setError(String(e))}}
 async function download(file:string){try{await api.workspaceDownload(`tasks/${task}/${file}`)}catch(e){setError(String(e))}}
 async function onUpload(files:FileList|null){if(!files?.length||!task)return;setBusy(true);try{const result=await api.chatUpload("task",task,[files[0]]);setPath(result.attachments[0]?.path??"")}catch(e){setError(String(e))}finally{setBusy(false);if(upload.current)upload.current.value=""}}
 const selectedPath=selected?.input??path;
 return <div className="mx-auto w-full max-w-[1600px] space-y-5">
  <header className="flex flex-wrap items-center justify-between gap-3"><div><div className="mb-1 flex items-center gap-2 text-xs font-medium uppercase tracking-[0.18em] text-emerald-700"><FileCode2 size={15}/> LANSU / ANDROID</div><h1 className="text-2xl font-semibold">Android 分析</h1><p className="mt-1 text-sm text-muted-foreground">从应用结构定位到代码证据，所有产物保存在所选任务中。</p></div><select aria-label="选择分析任务" className={field+" max-w-sm"} value={task} onChange={e=>setTask(e.target.value)}><option value="">选择任务</option>{tasks.map(t=><option key={t.id} value={t.id}>#{t.id} · {t.name||t.description}</option>)}</select></header>
  {error&&<div role="alert" className="flex gap-2 rounded-xl border border-red-200 bg-red-50 p-3 text-sm text-red-800"><AlertTriangle size={17}/>{error}</div>}
  <div className="grid gap-5 xl:grid-cols-[330px_minmax(0,1fr)]">
   <aside className="min-w-0 space-y-4">
    <section className="space-y-3 rounded-xl border bg-card p-5"><h2 className="font-semibold">分析输入</h2><input aria-label="APK 或 DEX 路径" className={field} placeholder="uploads/app.apk" value={path} onChange={e=>setPath(e.target.value)}/>
     <input hidden ref={upload} type="file" accept=".apk,.dex" onChange={e=>void onUpload(e.target.files)}/>
     <Button className="w-full" variant="outline" disabled={!task||busy} onClick={()=>upload.current?.click()}><Upload size={15}/> 上传 APK / DEX</Button>
     <label className="block space-y-1 text-sm"><span>分析操作</span><select className={field} value={action} onChange={e=>{if(action==="class"&&e.target.value==="refs")setClassName("");setAction(e.target.value);setOffset(0)}}><option value="inspect">应用概览</option><option value="list">类列表</option><option value="class">单类反编译</option><option value="refs">交叉引用</option><option value="dump">源码 ZIP 导出</option></select></label>
     {["list","refs","dump"].includes(action)&&<input aria-label="查询或类过滤" className={field} placeholder="查询内容 / 类名过滤" value={query} onChange={e=>setQuery(e.target.value)}/>}
     {["class","refs"].includes(action)&&<input aria-label="完整类名" className={field} placeholder="com.example.MainActivity" value={className} onChange={e=>setClassName(e.target.value)}/>}
     {action==="refs"&&<select aria-label="引用类型" className={field} value={kind} onChange={e=>setKind(e.target.value)}>{["string","type","method","field"].map(k=><option key={k}>{k}</option>)}</select>}
     {["list","refs"].includes(action)&&<label className="block text-sm">分页起点<input aria-label="分页起点" type="number" min={0} className={field} value={offset} onChange={e=>setOffset(Number(e.target.value))}/></label>}
     {action==="dump"&&<label className="flex gap-2 text-sm"><input type="checkbox" checked={all} onChange={e=>setAll(e.target.checked)}/> 包含第三方库</label>}
     <Button className="w-full" disabled={!task||!path||busy} onClick={()=>void run()}><Play size={15}/> 开始分析</Button><p className="text-xs leading-5 text-muted-foreground">先查看应用概览，再按类或引用定位。静态命中作为分析线索保留。</p>
    </section>
    <section className="rounded-xl border bg-card p-5"><h2 className="mb-3 font-semibold">执行队列</h2>{!jobs.length&&<p className="text-sm text-muted-foreground">暂无执行记录</p>}<div className="space-y-3">{jobs.map(j=><div key={j.id} className="rounded-lg border p-3 text-sm"><div className="flex items-center justify-between"><button className="font-medium hover:underline" onClick={()=>void viewJob(j)}>{j.request.action}</button><span className={j.state==="partial"?"text-amber-700":"text-muted-foreground"}>{labels[j.state]??j.state}</span></div><div className="mt-1 truncate text-xs text-muted-foreground">{j.request.path}</div>{["queued","running"].includes(j.state)&&<div className="mt-2 space-y-2"><p className="text-xs">{labels[j.progress.phase]??"等待处理"} {j.progress.total>0?`${j.progress.done}/${j.progress.total}`:""}</p>{j.progress.total>0&&<progress className="h-1 w-full" max={j.progress.total} value={j.progress.done}/>}<Button variant="outline" size="sm" onClick={()=>void cancel(j)}><Square size={12}/>取消</Button></div>}</div>)}</div></section>
   </aside>
   <main className="min-w-0 space-y-4">
    <section className="rounded-xl border bg-card p-5"><div className="mb-4 flex items-center justify-between"><h2 className="font-semibold">分析产物</h2><span className="text-xs text-muted-foreground">最近 50 份报告</span></div>{!reports.length?<div className="flex min-h-44 flex-col items-center justify-center gap-2 text-muted-foreground"><FileCode2 size={32}/><p className="text-sm">{task?"上传文件并开始分析，结果会显示在这里。":"选择任务，查看与该任务关联的代码证据。"}</p></div>:<div className="flex flex-wrap gap-2">{reports.map(r=><button key={r.id} className={"rounded-lg border px-3 py-2 text-left text-sm hover:bg-muted "+(selected?.id===r.id?"border-emerald-600 bg-emerald-50 dark:bg-emerald-950":"")} onClick={()=>void view(r)}><span className="font-medium">{r.request?.action??r.result.package??"报告"}</span><span className="ml-3 text-xs text-muted-foreground">{labels[r.status]??r.status}</span>{requestTarget(r.request)&&<div title={requestTarget(r.request)} className="max-w-60 truncate font-mono text-xs">{requestTarget(r.request)}</div>}<div className="max-w-60 truncate text-xs text-muted-foreground">{r.input}</div></button>)}</div>}</section>
    {selected&&<section className="space-y-4 rounded-xl border bg-card p-5">
     <div className="flex flex-wrap items-start justify-between gap-3"><div><h2 className="text-lg font-semibold">{selected.result.package||selected.input}</h2><p className="text-sm text-muted-foreground">{labels[selected.status]} · {selected.request?.action==="class"?"Java 源码":`${selected.result.total} 条结果`} · 降级方法 {selected.result.fallback_methods??0}</p></div><Button variant="outline" size="sm" onClick={()=>void download(selected.report_file)}><Download size={14}/>报告</Button></div>
     <div className="break-all rounded-lg bg-muted p-3 font-mono text-xs leading-6">SHA-256 {selected.input_sha256}<br/>引擎 {selected.engine_version}</div>
     {selected.error&&<p className="text-sm text-red-700">{selected.error}</p>}
     {!!selected.result.warnings?.length&&<details className="rounded-lg border border-amber-200 p-3 text-sm"><summary>分析警告（{selected.result.warnings.length}）</summary><ul className="mt-2 space-y-1">{selected.result.warnings.map((w,i)=><li key={i}>{w}</li>)}</ul></details>}
     <div className="flex flex-wrap gap-2">{selected.artifacts?.map(a=><Button title={a.sha256} key={a.path} variant="outline" size="sm" onClick={()=>void download(a.path)}><Download size={14}/>{a.path.split("/").pop()} · {(a.bytes/1024).toFixed(1)} KB</Button>)}</div>
     {!!selected.result.permissions?.length&&<details className="rounded-lg border p-3 text-sm"><summary>应用权限（{selected.result.permissions.length}）</summary><ul className="mt-2 space-y-1 font-mono text-xs">{selected.result.permissions.map(p=><li key={p}>{p}</li>)}</ul></details>}
     {!!selected.result.components?.length&&<details className="rounded-lg border p-3 text-sm"><summary>应用组件（{selected.result.components.length}）</summary><div className="mt-2 max-h-64 overflow-auto">{selected.result.components.map((c,i)=><div key={i} className="border-b py-2 font-mono text-xs">{c.kind} · {c.name}<span className="ml-2 text-muted-foreground">exported: {c.exported}</span></div>)}</div></details>}
     {selected.result.manifest&&<details className="rounded-lg border p-3 text-sm"><summary>AndroidManifest.xml</summary><pre className="mt-2 max-h-80 overflow-auto whitespace-pre-wrap font-mono text-xs">{selected.result.manifest}</pre></details>}
     {!!selected.result.classes?.length&&<div className="max-h-72 overflow-auto rounded-lg border">{selected.result.classes.map(c=><button key={c.dex+c.name} className="flex w-full items-center justify-between border-b px-3 py-2 text-left font-mono text-xs hover:bg-muted" onClick={()=>{setClassName(c.name);setAction("class");setPath(selectedPath);void run({action:"class",path:selectedPath,class:c.name})}}><span>{c.name}</span><ArrowRight size={14}/></button>)}</div>}
     {!!selected.result.references?.length&&<div className="max-h-72 overflow-auto rounded-lg border">{selected.result.references.map((r,i)=><button key={i} className="block w-full border-b p-3 text-left text-xs hover:bg-muted" onClick={()=>{setClassName(r.class);setPath(selectedPath);setAction("class");void run({action:"class",path:selectedPath,class:r.class})}}><span className="font-mono">{r.method}</span><div className="mt-1 text-muted-foreground">{r.matched?.join(" · ")}</div></button>)}</div>}
     {source&&<div><div className="mb-2 flex flex-wrap items-center gap-2"><Search size={14}/><label className="text-sm">跳转行<input className="ml-2 w-20 rounded border bg-background px-2 py-1 text-base md:text-sm" type="number" min={1} value={line} onChange={e=>setLine(Number(e.target.value))}/></label><Button variant="outline" size="sm" onClick={()=>document.getElementById(`source-line-${line}`)?.scrollIntoView({block:"center",behavior:"smooth"})}>跳转</Button></div><pre className="max-h-[600px] overflow-auto rounded-lg bg-slate-950 p-4 text-xs leading-6 text-slate-100">{source.split("\n").map((s,i)=><div id={`source-line-${i+1}`} key={i} className={line===i+1?"bg-emerald-900/50":""}><span className="mr-5 inline-block w-10 select-none text-right text-slate-500">{i+1}</span>{s||" "}</div>)}</pre></div>}
    </section>}
   </main>
  </div>
 </div>
}
