"use client";
import {useEffect,useState} from "react";
import {Button} from "@/components/ui/button";
import {http} from "@/lib/api";

export const verificationLabels:Record<string,string>={candidate:"候选线索",evidence_ready:"待独立复核",confirmed:"已证实",false_positive:"误报",inconclusive:"无法确认",suppressed:"规则抑制",legacy:"历史待核验"};
type Validation={version:number;evidence_version:number;category:string;mode:string;target:string;identity:string;preconditions:string;expected:string;observed:string;impact:string;severity:string;severity_reason:string;checks:Record<string,boolean>;evidence:{kind:string;id:string;role:string}[]};
type View={state:string;version:number;evidence_version:number;validation?:Validation;snapshots:{ref:{kind:string;id:string;role:string};content:string;sha256:string;tool:string;observed_at:string}[];reviews:{actor:string;verdict:string;reason:string;counter_evidence:string;created_at:string}[];suppressions:{id:number;reason:string;expires_at:string;enabled:boolean}[]};
const checks:Record<string,Record<string,string>>={
 access_control:{ownership_checked:"已核对资源归属",distinct_identities:"已使用可比较的不同身份",unauthorized_effect:"确实获得了无权访问的数据或操作能力"},
 xss:{execution_observed:"已观察到目标上下文中的实际脚本执行",context_checked:"已检查输出上下文及浏览器行为"},
 sqli:{repeatable_difference:"正常与测试请求的差异可重复",network_cache_errors_excluded:"已排除网络波动、缓存及普通报错"},
 information_disclosure:{sensitive_content_verified:"内容确实包含敏感信息",public_content_excluded:"已排除预期公开的文件与资源",access_boundary_checked:"已确认违反预期访问边界"},
 configuration:{security_boundary_violated:"已验证实际安全边界受到破坏"},
 other:{security_boundary_violated:"已验证实际安全边界受到破坏"}
};
const fields:Record<string,string>={target:"目标 / 接口 / 参数",identity:"测试身份与权限",preconditions:"前置条件",expected:"正常行为",observed:"实际行为",impact:"已验证影响",severity_reason:"评级依据"};
const empty:Validation={version:0,evidence_version:0,category:"other",mode:"live",target:"",identity:"",preconditions:"",expected:"",observed:"",impact:"",severity:"low",severity_reason:"",checks:{},evidence:[]};
const cls="w-full rounded-md border bg-background px-3 py-2 text-base md:text-sm";
export function FindingVerificationPanel({findingId,readOnly=false,onChanged}:{findingId:string;readOnly?:boolean;onChanged?:()=>void}){
 const [view,setView]=useState<View|null>(null);const [form,setForm]=useState<Validation>(empty);const [open,setOpen]=useState(false);
 const [sources,setSources]=useState<{kind:string;id:string;tool:string;at:string}[]>([]);
 const [proof,setProof]=useState("");const [baseline,setBaseline]=useState("");const [proofKind,setProofKind]=useState("command");const [baselineKind,setBaselineKind]=useState("command");
 const [reason,setReason]=useState("");const [counter,setCounter]=useState("");const [days,setDays]=useState(7);const [error,setError]=useState("");const [busy,setBusy]=useState(false);
 const base=`/exploration/findings/${findingId}`;
 function apply(value:View,reset=false){setView(value);if(reset){setForm(value.validation??{...empty,version:value.version,evidence_version:value.evidence_version});const p=value.validation?.evidence.find(e=>e.role==="proof"),b=value.validation?.evidence.find(e=>e.role==="baseline");setProof(p?.id??"");setProofKind(p?.kind??"command");setBaseline(b?.id??"");setBaselineKind(b?.kind??"command")}}
 useEffect(()=>{let live=true;http<{kind:string;id:string;tool:string;at:string}[]>(base+"/verification/sources").then(value=>{if(live)setSources(value)}).catch(()=>{});http<View>(base+"/verification").then(v=>{if(live)apply(v,true)}).catch(e=>{if(live)setError(String(e))});return()=>{live=false}},[base]);
 async function mutate(path:string,body:unknown,method="POST"){setBusy(true);setError("");try{const value=await http<View>(base+path,{method,...(method==="DELETE"?{}:{body:JSON.stringify(body)})});apply(value);onChanged?.()}catch(e){setError(String(e))}finally{setBusy(false)}}
 async function submit(){if(!view)return;const evidence=[{kind:proofKind,id:proof,role:"proof"}];if(baseline)evidence.push({kind:baselineKind,id:baseline,role:"baseline"});await mutate("/validation",{...form,version:view.version,evidence_version:view.evidence_version,evidence})}
 const current=view?.state??"legacy";
 return <section className="space-y-4 rounded-xl border bg-card p-4">
  <div className="flex flex-wrap items-center justify-between gap-2"><h3 className="font-semibold">证据校验与独立复核</h3><span className={current==="confirmed"?"text-sm text-emerald-700":"text-sm text-amber-700"}>{verificationLabels[current]??current}</span></div>
  <p className="text-xs leading-5 text-muted-foreground">上报保留线索；只有实际证据通过校验和独立复核后才计入已证实统计并发送漏洞通知。正常对照、身份、权限边界、公开资源及替代解释都需要核对。</p>
  {error&&<p role="alert" className="rounded bg-red-50 p-2 text-sm text-red-700">{error}</p>}
  <div className="flex flex-wrap gap-2">
   <Button size="sm" variant="outline" onClick={()=>setOpen(!open)}>{open?"收起验证材料":"填写 / 查看验证材料"}</Button>
   <Button size="sm" variant="outline" disabled={busy} onClick={()=>{void http<View>(base+"/verification").then(v=>apply(v)).catch(e=>setError(String(e)))}}>刷新状态</Button><Button size="sm" variant="ghost" disabled={busy} onClick={()=>void http<{kind:string;id:string;tool:string;at:string}[]>(base+"/verification/sources").then(setSources).catch(e=>setError(String(e)))}>刷新证据来源</Button>
  </div>
  {open&&<div className="space-y-3 border-t pt-3">
   <div className="grid gap-3 md:grid-cols-3">
    <label className="text-sm">验证类型<select disabled={readOnly} className={cls} value={form.category} onChange={e=>setForm({...form,category:e.target.value,checks:{}})}>{Object.entries({access_control:"越权 / 访问控制",xss:"XSS",sqli:"SQL 注入",information_disclosure:"信息泄露 / 目录暴露",configuration:"安全配置",other:"其他"}).map(([k,v])=><option key={k} value={k}>{v}</option>)}</select></label>
    <label className="text-sm">材料性质<select disabled={readOnly} className={cls} value={form.mode} onChange={e=>setForm({...form,mode:e.target.value})}><option value="live">实际执行验证</option><option value="static">静态线索（不会直接确认）</option></select></label>
    <label className="text-sm">影响评级<select disabled={readOnly} className={cls} value={form.severity} onChange={e=>setForm({...form,severity:e.target.value})}>{["low","medium","high","critical"].map(k=><option key={k}>{k}</option>)}</select></label>
   </div>
   <div className="grid gap-3 md:grid-cols-2">{Object.entries(fields).map(([key,label])=><label key={key} className="space-y-1 text-sm">{label}<textarea disabled={readOnly} className={cls} rows={2} value={String(form[key as keyof Validation]??"")} onChange={e=>setForm({...form,[key]:e.target.value})}/></label>)}</div>
   <div className="space-y-2 rounded-lg bg-muted p-3">{Object.entries(checks[form.category]??{}).map(([key,label])=><label className="flex gap-2 text-sm" key={key}><input disabled={readOnly} type="checkbox" checked={!!form.checks[key]} onChange={e=>setForm({...form,checks:{...form.checks,[key]:e.target.checked}})}/>{label}</label>)}</div>
   <div className="grid gap-3 md:grid-cols-2">{[{label:"正常对照",id:baseline,set:setBaseline,kind:baselineKind,setKind:setBaselineKind},{label:"漏洞证明",id:proof,set:setProof,kind:proofKind,setKind:setProofKind}].map(ref=><label className="space-y-1 text-sm" key={ref.label}>{ref.label}<select className={cls} disabled={readOnly} value={ref.kind} onChange={e=>ref.setKind(e.target.value)}><option value="command">实际工具执行记录 ID</option><option value="conversation_command">关联复测中的执行记录 ID</option><option value="traffic">本发现已绑定的流量 binding_id</option></select><select aria-label={ref.label+"来源"} disabled={readOnly} className={cls} value={ref.id} onChange={e=>ref.set(e.target.value)}><option value="">选择已记录的真实来源</option>{sources.filter(s=>s.kind===ref.kind).map(s=><option key={s.kind+s.id} value={s.id}>#{s.id} · {s.tool} · {new Date(s.at).toLocaleString()}</option>)}</select><input disabled={readOnly} className={cls} value={ref.id} onChange={e=>ref.set(e.target.value)} placeholder="真实记录 ID"/></label>)}</div>
   <p className="text-xs text-muted-foreground">执行记录见“工具执行”；流量 binding_id 来自本发现的关联流量。实际验证的对照与证明需分别引用不同记录。不存在、其他任务、过期或仅静态命中的记录不能充当 live 证明。</p>
   {!readOnly&&<Button size="sm" disabled={busy||!proof} onClick={()=>void submit()}>提交材料，进入独立复核</Button>}
  </div>}
  {!!view?.snapshots.length&&<div className="space-y-2">{view.snapshots.map((s,i)=><details key={s.sha256+i} className="rounded-lg border p-3 text-sm"><summary>{s.ref.role} · {s.tool} · {new Date(s.observed_at).toLocaleString()}</summary><p className="my-2 break-all font-mono text-xs">SHA-256 {s.sha256}</p><pre className="max-h-72 overflow-auto whitespace-pre-wrap break-all rounded bg-muted p-2 text-xs">{s.content}</pre></details>)}</div>}
  {!readOnly&&view&&<div className="space-y-3 border-t pt-3">
   <h4 className="text-sm font-medium">人工复核 / 误报反馈</h4>
   <textarea aria-label="复核依据" className={cls} placeholder="原始证据支持的复核结论、实际影响和评级依据" value={reason} onChange={e=>setReason(e.target.value)}/>
   <textarea aria-label="反证与替代解释" className={cls} placeholder="已经检查的反证或替代解释；例如资源是否预期公开、缓存差异、登录身份是否一致" value={counter} onChange={e=>setCounter(e.target.value)}/>
   <div className="flex flex-wrap gap-2">{[{verdict:"confirmed",label:"证据已核对，确认漏洞"},{verdict:"false_positive",label:"标记误报"},{verdict:"inconclusive",label:"无法确认"}].map(item=><Button size="sm" variant="outline" key={item.verdict} disabled={busy||!reason.trim()||!counter.trim()||(item.verdict==="confirmed"&&current!=="evidence_ready")} onClick={()=>void mutate("/verification/review",{version:view.version,verdict:item.verdict,reason,counter_evidence:counter})}>{item.label}</Button>)}</div>
   {current==="false_positive"&&view.validation&&<div className="flex flex-wrap items-center gap-2 text-sm"><span>为当前任务、目标、身份、条件及相同原始证据创建抑制规则</span><input aria-label="抑制天数" type="number" min={1} max={30} className="w-16 rounded border bg-background px-2 py-1" value={days} onChange={e=>setDays(Number(e.target.value))}/><span>天</span><Button size="sm" variant="outline" disabled={busy||!reason.trim()} onClick={()=>void mutate("/verification/suppression",{version:view.version,days,reason})}>保存规则</Button></div>}
  </div>}
  {!!view?.suppressions.length&&<div className="space-y-2">{view.suppressions.map(rule=><div className="flex flex-wrap items-center justify-between gap-2 rounded border p-2 text-xs" key={rule.id}><span>{rule.reason} · 到期 {new Date(rule.expires_at).toLocaleString()} · {rule.enabled?"启用":"停用"}</span>{!readOnly&&rule.enabled&&<Button size="sm" variant="ghost" disabled={busy} onClick={()=>void mutate("/verification/suppression/"+rule.id,null,"DELETE")}>停用</Button>}</div>)}</div>}
  {!!view?.reviews.length&&<details className="text-sm"><summary>复核历史（{view.reviews.length}）</summary><div className="mt-2 space-y-2">{view.reviews.map((r,i)=><div key={i} className="rounded border p-3"><p>{verificationLabels[r.verdict]??r.verdict} · {r.actor} · {new Date(r.created_at).toLocaleString()}</p><p className="mt-1 whitespace-pre-wrap">{r.reason}</p><p className="mt-1 whitespace-pre-wrap text-muted-foreground">{r.counter_evidence}</p></div>)}</div></details>}
 </section>
}
