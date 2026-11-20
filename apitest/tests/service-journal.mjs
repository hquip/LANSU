import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
const context=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));
const phase=process.argv[3];
const require=createRequire(path.join(context.dataRoot,'runtime/apitest/package.json'));
const {Client}=await import(pathToFileURL(require.resolve('@modelcontextprotocol/sdk/client/index.js')));
const {StdioClientTransport}=await import(pathToFileURL(require.resolve('@modelcontextprotocol/sdk/client/stdio.js')));
const root=path.join(context.dataRoot,'tasks',String(context.taskId));
const client=new Client({name:'native-journal-fixture',version:'1'});
const transport=new StdioClientTransport({command:context.executable,args:['-apitest-mcp','-data='+context.dataRoot],stderr:'pipe',env:{...process.env,LANSU_APITEST_TASK_ROOT:root,LANSU_APITEST_TASK_ID:String(context.taskId),LANSU_APITEST_ALLOWED_TOOLS:JSON.stringify(['recordServiceChange','executeServiceChange','updateServiceChange','executeWorkflow']),LANSU_APITEST_HOST_EXECUTION:'enabled'}});
transport.stderr.on('data',()=>{});
let index=0;
async function call(name,args){
 const key=phase+'-'+(++index);
 console.log(JSON.stringify({event:'tool_use',key,tool:'mcp__apitest__'+name,input:args}));
 const result=await client.callTool({name,arguments:args},undefined,{timeout:30000});
 console.log(JSON.stringify({event:'tool_result',key,tool:'mcp__apitest__'+name,result,is_error:!!result.isError}));
 return result;
}
function parse(result){return JSON.parse(result.content.filter(x=>x.type==='text').map(x=>x.text).join('\n'))}
try{
 await client.connect(transport);
 if(phase==='execute'){
  const code="import os, subprocess\nimport json as json_module\nr=subprocess.run([os.environ['LANSU_APITEST_HOST'],'-research-service-record','-data='+os.environ['LANSU_APITEST_DATA_DIR']],input=json_module.dumps({'action':'record','args':{'changeId':'native-cli'}}),text=True,encoding='utf-8',capture_output=True)\nassert r.returncode==0\nassert json_module.loads(r.stdout)['payload']['state']=='unknown'\ncount=int(readFile('native-service-counter.txt')) if exists('native-service-counter.txt') else 0\nwriteFile('native-service-counter.txt',str(count+1))\nreturn {'counter':count+1}";
  const bad=await call('executeServiceChange',{change:{change_id:'bad-plan'},code});
  assert.equal(bad.isError,true);assert.equal(fs.existsSync(path.join(root,'native-service-counter.txt')),false);
  const change={change_id:'native-cli',service:'local fixture',account:'fixture identity',resource:'owned fixture marker',action:'local synthetic change',before_state:'marker absent',billing:{mode:'free'},cleanup:{steps:['remove fixture marker'],verification:'observe marker absent'}};
  assert.equal(Boolean((await call('recordServiceChange',{change})).isError),false);
  const executed=await call('executeServiceChange',{changeId:'native-cli',code,sessionId:'owned-fixture'});
  assert.equal(Boolean(executed.isError),false,JSON.stringify(parse(executed)));
  assert.equal(fs.readFileSync(path.join(root,'native-service-counter.txt'),'utf8'),'1');
  assert.equal((await call('executeServiceChange',{changeId:'native-cli',code,sessionId:'owned-fixture'})).isError,true);
  assert.equal(fs.readFileSync(path.join(root,'native-service-counter.txt'),'utf8'),'1');
 }else if(phase==='cleanup'){
  const result=await call('executeWorkflow',{code:"import os\nos.remove('native-service-counter.txt')\nreturn {'removed':not exists('native-service-counter.txt')}",sessionId:'owned-fixture'});
  assert.equal(Boolean(result.isError),false);assert.equal(fs.existsSync(path.join(root,'native-service-counter.txt')),false);
 }else if(phase==='close'){
  const result=await call('updateServiceChange',{changeId:'native-cli',patch:{operation_status:'closed',observed:'local fixture marker removed, no service or billing created',command_ids:[context.commandId],cleanup:{status:'closed',remaining_billing:'no'}}});
  assert.equal(Boolean(result.isError),false,JSON.stringify(parse(result)));
  assert.equal(parse(result).service_change.payload.state,'closed');
 }
 console.log(JSON.stringify({event:'phase_complete',phase,ok:true}));
}finally{await client.close()}
