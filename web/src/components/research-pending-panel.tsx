"use client";
import {useCallback,useEffect,useRef,useState} from "react";
import {http} from "@/lib/api";
import {Button} from "@/components/ui/button";
import {ArrowRight,RefreshCw,Clock3,AlertCircle} from "lucide-react";
type Pending={id:string;kind:string;source_id:number;version:number;state:string;title:string;summary:string;next_action:string;blocker:string;resume_condition:string;unresolved:string[];intent_id?:number;owner_intent_id?:number;owner_state?:string;dispatch_state:string;needs_attention:boolean;blocks_completion:boolean;dispatch?:{reason:string;action:string}};
type Page={items:Pending[];summary:{total:number;blocking:number;attention:number;active:number;waiting:number;deferred:number};next_cursor?:string;has_more:boolean};
type Plan={summary:string;business_purpose:string;normal_behavior:string;security_boundary:string;hypothesis:string;verification_plan:string;completion_criteria:string};
const field="w-full rounded-lg border bg-background px-3 py-2 text-base md:text-sm";
const labels:Record<string,string>={active:"执行中 / 已排队",handed_off:"已交接，等待产出",attention:"待主控处置",awaiting_reconciliation:"待接收或核对后继结果",waiting:"已记录阻塞",deferred:"已明确暂缓"};
const names:Record<string,string>={intent:"执行意图",case:"验证分支",chain:"深入链",service_change:"业务恢复"};
export function ResearchPendingPanel({taskId,onChanged}:{taskId:string;onChanged?:()=>void|Promise<void>}){
 const [page,setPage]=useState<Page|null>(null);const [onlyAttention,setOnlyAttention]=useState(true);
 const [cursor,setCursor]=useState("");const [trail,setTrail]=useState<string[]>([]);const [selected,setSelected]=useState<Pending|null>(null);
 const [action,setAction]=useState("defer");const [reason,setReason]=useState("");const [condition,setCondition]=useState("");
 const [facts,setFacts]=useState("");const [evidence,setEvidence]=useState("");const [target,setTarget]=useState("");const [createNew,setCreateNew]=useState(true);
 const [plan,setPlan]=useState<Plan>({summary:"",business_purpose:"",normal_behavior:"",security_boundary:"",hypothesis:"",verification_plan:"",completion_criteria:""});
 const [busy,setBusy]=useState(false);const [error,setError]=useState("");const [notice,setNotice]=useState("");
 const generation=useRef(0);
 const requestNumber=useRef(0);
 const refresh=useCallback(async()=>{
  if(!taskId){setPage(null);return}const token=generation.current,request=++requestNumber.current;
  try{const value=await http<Page>(`/tasks/${taskId}/research/pending?limit=10&cursor=${encodeURIComponent(cursor)}&attention_only=${onlyAttention}`);if(token===generation.current&&request===requestNumber.current)setPage(value)}catch(e){if(token===generation.current&&request===requestNumber.current)setError(String(e))}
 },[taskId,cursor,onlyAttention]);
 useEffect(()=>{generation.current++;setSelected(null);setError("");setNotice("");void refresh();const timer=setInterval(()=>void refresh(),10000);return()=>clearInterval(timer)},[refresh]);
 useEffect(()=>{setCursor("");setTrail([]);setPage(null)},[taskId]);
 function choose(item:Pending,next:string){setSelected(item);setAction(next);setReason("");setCondition(item.resume_condition||"");setFacts("");setEvidence("");setTarget("");setCreateNew(true);setError("");setNotice("");setPlan({summary:item.next_action||item.title,business_purpose:"",normal_behavior:"",security_boundary:"",hypothesis:"",verification_plan:"核对已有实际产物\n执行必要的正常对照与替代解释检查",completion_criteria:"用实际证据回答上游未解决问题"})}
 const lines=(text:string)=>text.split(/[\n,，]/).map(s=>s.trim()).filter(Boolean);
 async function submit(){
  if(!selected||!taskId)return;const token=generation.current;setBusy(true);setError("");setNotice("");
  try{
   const payload:Record<string,unknown>={item_id:selected.id,version:selected.version,action,reason,resume_condition:condition};
   if(action==="handoff"){
    const ids=lines(facts).map(Number);if(ids.some(id=>!Number.isSafeInteger(id)||id<=0))throw new Error("事实编号须为正整数");
    payload.fact_ids=ids;payload.evidence_ids=lines(evidence);
    if(createNew){payload.new_intent={...plan,verification_plan:lines(plan.verification_plan),completion_criteria:lines(plan.completion_criteria)}}
    else{if(!Number.isSafeInteger(Number(target))||Number(target)<=0)throw new Error("请输入待执行的接管意图编号");payload.successor_intent_id=Number(target)}
   }
   await http(`/tasks/${taskId}/research/pending/dispatch`,{method:"POST",body:JSON.stringify(payload)});
   if(token!==generation.current)return;setSelected(null);setNotice(action==="handoff"?"交接已记录，接管意图携带真实输入契约进入队列。":action==="resume"?"后继结果已挂接，来源意图将继续核对。":"处置已记录，事项仍保留在完整清单中。");
   setCursor("");setTrail([]);await refresh();await onChanged?.()
  }catch(e){if(token===generation.current)setError(String(e))}finally{setBusy(false)}
 }
 return <section className="space-y-4 rounded-xl border bg-card p-5">
  <div className="flex flex-wrap items-center justify-between gap-3"><div><h2 className="flex items-center gap-2 font-semibold"><Clock3 size={17}/>深入链 · 未结事项</h2><p className="mt-1 text-xs text-muted-foreground">跨历史窗口持续追踪意图、验证分支、消费链与恢复事项。交接会派发同范围任务；等待和暂缓只记录决定。</p></div><Button size="sm" variant="outline" disabled={!taskId||busy} onClick={()=>void refresh()}><RefreshCw size={14}/>刷新</Button></div>
  {page&&<div className="grid grid-cols-2 gap-3 md:grid-cols-5">{[["需结清",page.summary.blocking],["待主控决策",page.summary.attention],["执行 / 接管中",page.summary.active],["明确等待",page.summary.waiting],["明确暂缓",page.summary.deferred]].map(([label,value])=><div key={String(label)} className="rounded-lg border px-3 py-2"><p className="text-xs text-muted-foreground">{label}</p><strong className="mt-1 block text-lg">{value}</strong></div>)}</div>}
  <div className="flex flex-wrap items-center justify-between gap-2 text-xs"><label className="flex items-center gap-2"><input type="checkbox" checked={onlyAttention} disabled={busy} onChange={e=>{setOnlyAttention(e.target.checked);setCursor("");setTrail([])}}/>只显示需主控决策的事项</label>{page&&<span className="text-muted-foreground">全量记录 {page.summary.total} 项 · 等待/暂缓不表示验证成功</span>}</div>
  {error&&<p role="alert" className="break-all rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-800"><AlertCircle className="mr-2 inline" size={14}/>{error}</p>}
  {notice&&<p role="status" className="rounded-lg border border-emerald-200 bg-emerald-50 p-3 text-sm text-emerald-900">{notice}</p>}
  {!taskId?<p className="py-6 text-center text-sm text-muted-foreground">选择任务查看完整未结清单。</p>:!page?.items.length?<p className="py-6 text-center text-sm text-muted-foreground">{onlyAttention?"当前没有待主控决策的事项；执行中和已明确处置的记录可取消筛选查看。":"当前没有未结事项。"}</p>:
   <div className="space-y-3">{page.items.map(item=><article key={item.id} className="rounded-lg border p-4"><div className="flex flex-wrap items-start justify-between gap-2"><div><h3 className="text-sm font-medium">{names[item.kind]||item.kind} · {item.title}</h3><p className="mt-1 text-xs text-muted-foreground">{item.id} · v{item.version} · {labels[item.dispatch_state]||item.dispatch_state}{item.owner_intent_id?` · 接管/关联意图 #${item.owner_intent_id}（${item.owner_state}）`:""}</p></div>{item.blocks_completion&&<span className="rounded-full bg-amber-50 px-2 py-1 text-xs text-amber-800">尚需结清</span>}</div>
    {item.summary&&<p className="mt-3 text-xs leading-5">{item.summary}</p>}
    {!!item.unresolved?.length&&<ul className="mt-2 list-inside list-disc space-y-1 text-xs">{item.unresolved.map((q,i)=><li key={i}>{q}</li>)}</ul>}
    {item.next_action&&<p className="mt-2 text-xs"><strong>下一步：</strong>{item.next_action}</p>}
    {item.blocker&&<p className="mt-2 text-xs text-amber-800">阻塞：{item.blocker}</p>}
    {item.resume_condition&&<p className="mt-1 text-xs text-muted-foreground">恢复条件：{item.resume_condition}</p>}
    {item.dispatch?.reason&&<p className="mt-2 text-xs text-muted-foreground">已记录决定：{item.dispatch.reason}</p>}
    <div className="mt-3 flex flex-wrap gap-2">
     <Button size="sm" variant="outline" disabled={busy||item.state==="running"||!item.needs_attention} onClick={()=>choose(item,"handoff")}><ArrowRight size={13}/>交接</Button>
     {item.kind==="intent"&&item.dispatch_state==="awaiting_reconciliation"&&item.owner_state==="done"&&<Button size="sm" variant="outline" disabled={busy} onClick={()=>choose(item,"resume")}>接收结果并续接</Button>}
     <Button size="sm" variant="outline" disabled={busy||item.state!=="blocked"} onClick={()=>choose(item,"ack_blocked")}>记录阻塞</Button>
     <Button size="sm" variant="outline" disabled={busy||item.state==="running"||item.kind==="service_change"} onClick={()=>choose(item,"defer")}>明确暂缓</Button>
    </div>
   </article>)}</div>}
  {page&&<div className="flex items-center justify-between"><Button variant="outline" size="sm" disabled={busy||trail.length===0} onClick={()=>{setCursor(trail[trail.length-1]);setTrail(trail.slice(0,-1))}}>上一页</Button><span className="text-xs text-muted-foreground">{page.items.length} 项 / 当前页</span><Button variant="outline" size="sm" disabled={busy||!page.has_more} onClick={()=>{setTrail([...trail,cursor]);setCursor(page.next_cursor||"")}}>下一页</Button></div>}
  {selected&&<div className="space-y-3 rounded-xl border border-emerald-200 bg-emerald-50/30 p-4"><div className="flex items-center justify-between"><h3 className="text-sm font-semibold">处置 {selected.id} · {({defer:"明确暂缓",ack_blocked:"记录阻塞",handoff:"交接验证",resume:"接收后继结果"} as Record<string,string>)[action]}</h3><Button size="sm" variant="ghost" disabled={busy} onClick={()=>setSelected(null)}>取消</Button></div>
   <textarea aria-label="处置理由或交接契约" className={field} placeholder="具体理由 / 需要下游消费什么输入、回答什么问题" value={reason} onChange={e=>setReason(e.target.value)}/>
   {action==="ack_blocked"&&<input aria-label="恢复条件" className={field} placeholder="满足什么条件后可以继续" value={condition} onChange={e=>setCondition(e.target.value)}/>}
   {action==="handoff"&&<><label className="flex gap-2 text-sm"><input type="checkbox" checked={createNew} onChange={e=>setCreateNew(e.target.checked)}/>原子创建接管意图（避免提前被领取）</label>{createNew?<div className="grid gap-3 md:grid-cols-2">{(["summary","business_purpose","normal_behavior","security_boundary","hypothesis","verification_plan","completion_criteria"] as const).map(key=><label key={key} className="space-y-1 text-xs"><span>{({summary:"接管方向",business_purpose:"业务用途与消费者",normal_behavior:"正常流程与资源归属",security_boundary:"待验证边界",hypothesis:"可证伪假设",verification_plan:"对照与验证步骤（每行一项）",completion_criteria:"完成条件（每行一项）"} as Record<string,string>)[key]}</span><textarea className={field} aria-label={key} value={plan[key]} onChange={e=>setPlan({...plan,[key]:e.target.value})}/></label>)}</div>:<input className={field} aria-label="接管意图编号" placeholder="尚未执行的接管意图编号" value={target} onChange={e=>setTarget(e.target.value)}/>}<div className="grid gap-3 md:grid-cols-2"><input className={field} aria-label="输入事实编号" placeholder="来源事实编号，逗号分隔" value={facts} onChange={e=>setFacts(e.target.value)}/><input className={field} aria-label="输入证据编号" placeholder="来源执行证据 ev_…，逗号分隔" value={evidence} onChange={e=>setEvidence(e.target.value)}/></div><p className="text-xs text-muted-foreground">至少提供一项真实输入。新意图继承来源资产范围；跨任务、依赖环和过期版本会被拒绝。</p></>}
   <Button disabled={busy||!reason.trim()} onClick={()=>void submit()}>{busy?"提交中…":action==="handoff"?"交接并派发":action==="resume"?"接收并续接":"记录决定"}</Button>
  </div>}
 </section>
}

