import { spawn } from 'node:child_process';
const inputSchema={type:'object',properties:{change:{type:'object',description:'Original service plan with change_id, service/account/resource/action/before_state, billing and cleanup.'},changeId:{type:'string'},beforeAction:{type:'boolean'},patch:{type:'object',description:'Observed patch; use command_ids for applied/restored/closed states.'},code:{type:'string'},context:{type:'object'},sessionId:{type:'string'}}};
export const serviceChangeTools=[
{name:'recordServiceChange',description:'Save service plan in the current LANSU task database. Does not activate a service or write a legacy JSON ledger.',inputSchema},
{name:'executeServiceChange',description:'Commit a planned change as submitted/unknown before executing one workflow. Duplicate or unknown changes never replay. Actual business state and recovery need later observations.',inputSchema:{...inputSchema,required:['code']}},
{name:'updateServiceChange',description:'Save observed state/recovery for the current task service change. Terminal states require real task command_ids and observed evidence.',inputSchema:{...inputSchema,required:['changeId','patch']}}
];
function journal(action,args,signal){return new Promise((resolve,reject)=>{
 if(!process.env.LANSU_APITEST_HOST||!process.env.LANSU_APITEST_TASK_ID)return reject(new Error('A LANSU task context is required.'));
 const child=spawn(process.env.LANSU_APITEST_HOST,['-research-service-record','-data='+process.env.LANSU_APITEST_DATA_DIR],{env:process.env,stdio:['pipe','pipe','pipe'],windowsHide:true,signal});
 let body='';child.stdout.setEncoding('utf8');child.stdout.on('data',part=>{body+=part;if(body.length>1048576)child.kill()});
 child.stderr.on('data',()=>{});child.on('error',()=>reject(new Error('Native service journal could not execute.')));
 child.on('close',code=>{if(code!==0)return reject(new Error('Native service journal rejected the operation; workflow was not dispatched.'));try{resolve(JSON.parse(body))}catch{reject(new Error('Invalid native journal output.'))}});
 child.stdin.end(JSON.stringify({action,args}));
})}
export async function runServiceChangeTool(name,args,{executeWorkflow,signal}={}){
 if(name==='recordServiceChange')return {success:true,service_change:await journal(args.beforeAction?'begin':'record',args,signal)};
 if(name==='updateServiceChange')return {success:true,service_change:await journal('update',args,signal)};
 if(name==='executeServiceChange'){
  if(typeof args.code!=='string'||!args.code.trim())throw new Error('Workflow code is required.');
  const record=await journal('begin',args,signal);
  const result=await executeWorkflow(args,signal);
  return {success:result?.success!==false,service_change:record,workflow:result,business_outcome:'unknown',automatic_rollback:false};
 }
 throw new Error('Unknown service journal tool');
}
