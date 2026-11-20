import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {randomUUID} from 'node:crypto';

const project=path.resolve(process.argv[2]||'.');
const runtime=path.join(project,'data/runtime/apitest');
const require=createRequire(path.join(runtime,'package.json'));
const {Client}=await import(pathToFileURL(require.resolve('@modelcontextprotocol/sdk/client/index.js')));
const {StdioClientTransport}=await import(pathToFileURL(require.resolve('@modelcontextprotocol/sdk/client/stdio.js')));
const executable=path.join(project,'dist/lansu-integration-stage.exe');
const clients=[],owned=[];
const allowed=['executionSurfaceInventory','safeExecProbePlan','httpRaw','executeWorkflow','batchExecuteTools'];
const envBase=Object.fromEntries(Object.entries(process.env).filter(([,value])=>typeof value==='string'));
let requests=0;let slowObserved;const slowArrival=new Promise(resolve=>{slowObserved=resolve});
const server=http.createServer((req,res)=>{requests++;res.setHeader('Content-Type','application/json');if(req.url==='/slow'){slowObserved();setTimeout(()=>res.end(JSON.stringify({fixture:'slow-local'})),250)}else{res.end(JSON.stringify({fixture:'lansu-local-mcp',method:req.method}));}});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const target='http://127.0.0.1:'+server.address().port+'/owned';
async function connect(scope,hostExecution='enabled'){
 const env={...envBase,LANSU_APITEST_HOST_EXECUTION:hostExecution,LANSU_APITEST_ALLOWED_TOOLS:JSON.stringify(allowed)};
 if(scope){const name='apitest-fixture-'+randomUUID();const root=path.join(project,'data/sessions',name);owned.push(root);env.LANSU_APITEST_TASK_ROOT=root;env.LANSU_APITEST_SESSION_ID=name;delete env.LANSU_APITEST_TASK_ID;}
 else {delete env.LANSU_APITEST_TASK_ROOT;delete env.LANSU_APITEST_TASK_ID;delete env.LANSU_APITEST_SESSION_ID;}
 const client=new Client({name:'lansu-local-fixture',version:'1'});
 const transport=new StdioClientTransport({command:executable,args:['-apitest-mcp','-data='+path.join(project,'data')],env,stderr:'pipe'});
 transport.stderr.on('data',()=>{});
 await client.connect(transport);clients.push(client);return client;
}
function decode(result){const body=result.content.filter(x=>x.type==='text').map(x=>x.text).join('\n');try{return JSON.parse(body)}catch{return body}}
async function call(client,name,args,options={}){return client.callTool({name,arguments:args},undefined,{timeout:30000,...options})}
function counter(object){if(typeof object==='string'){try{return counter(JSON.parse(object))}catch{return undefined}}if(!object||typeof object!=='object')return undefined;if(typeof object.counter==='number')return object.counter;for(const value of Object.values(object)){const found=counter(value);if(found!==undefined)return found}return undefined}
const checks=[];
try{
 const inspection=await connect(false);
 const catalog=(await inspection.listTools()).tools;
 assert.equal(catalog.length,59);
 assert.ok(!catalog.find(t=>t.name==='recordServiceChange').inputSchema.required?.includes('ledgerPath'));
 const refused=await call(inspection,'httpRaw',{url:target,method:'GET'});
 assert.equal(refused.isError,true);assert.equal(requests,0);
 const inventory=decode(await call(inspection,'executionSurfaceInventory',{artifacts:[{kind:'source',text:'template expression render eval workflow','label':'local-fixture'}]}));
 assert.equal(inventory.mode,'analysis-only');checks.push('inspection-only-scope');
 const first=await connect(true),second=await connect(true);
 const result=await call(first,'httpRaw',{url:target,method:'GET'});
 assert.equal(Boolean(result.isError),false,JSON.stringify(decode(result)));assert.match(JSON.stringify(decode(result)),/lansu-local-mcp/);assert.equal(requests,1);checks.push('real-loopback-http');
 const denied=await call(first,'queryPostgres',{host:'127.0.0.1',port:1,query:'select 1'});
 assert.equal(denied.isError,true);
 const batch=await call(first,'batchExecuteTools',{calls:[{tool:'queryPostgres',name:'queryPostgres',args:{host:'127.0.0.1',port:1,query:'select 1'}}]});
 assert.match(JSON.stringify(decode(batch)),/disabled/);checks.push('nested-tool-policy');
 const code="set('lansu_fixture_counter', get('lansu_fixture_counter',0)+1)\nreturn {'counter':get('lansu_fixture_counter')}";
 const a1=await call(first,'executeWorkflow',{code,sessionId:'same-explicit-identity'});
 assert.equal(Boolean(a1.isError),false,JSON.stringify(decode(a1)));
 assert.equal(counter(decode(a1)),1);
 assert.equal(counter(decode(await call(first,'executeWorkflow',{code,sessionId:'same-explicit-identity'}))),2);
 assert.equal(counter(decode(await call(second,'executeWorkflow',{code,sessionId:'same-explicit-identity'}))),1);checks.push('workflow-session-isolation');
 const saved=await call(first,'executeWorkflow',{code:"saveSession('https://fixture.invalid/identity', {'cookies':{'fixture':'scope-a'}})\nreturn loadSession('https://fixture.invalid/identity')",sessionId:'same-explicit-identity'});
 assert.match(JSON.stringify(decode(saved)),/scope-a/);
 const isolated=await call(second,'executeWorkflow',{code:"return loadSession('https://fixture.invalid/identity')",sessionId:'same-explicit-identity'});
 assert.doesNotMatch(JSON.stringify(decode(isolated)),/scope-a/);checks.push('persisted-identity-scope');
 const escaped=await call(first,'executeWorkflow',{code:"writeFile('not-written.txt','bad')\nreturn True",context:{taskRoot:owned[1]},sessionId:'same-explicit-identity'});
 assert.equal(escaped.isError,true);assert.equal(fs.existsSync(path.join(owned[1],'not-written.txt')),false);checks.push('helper-root-pinning');
 const restricted=await connect(true,'disabled');
 const blocked=await call(restricted,'executeWorkflow',{code:'return 1'});
 assert.equal(blocked.isError,true);assert.match(JSON.stringify(decode(blocked)),/sandbox/);checks.push('os-sandbox-no-host-bypass');
 const abort=new AbortController();
 const pending=call(first,'batchExecuteTools',{calls:[{name:'httpRaw',args:{url:target.replace('/owned','/slow'),method:'GET'}},{name:'httpRaw',args:{url:target,method:'GET'}}],concurrency:1},{signal:abort.signal});
 await slowArrival;abort.abort();await pending.catch(()=>null);await new Promise(resolve=>setTimeout(resolve,600));
 assert.equal(requests,2);checks.push('batch-cancel-no-late-dispatch');
 console.log(JSON.stringify({ok:true,tools:catalog.length,local_requests:requests,checks}));
}finally{
 for(const client of clients.reverse())await client.close().catch(()=>{});
 await new Promise(resolve=>server.close(resolve));
 for(const root of owned){const expected=path.resolve(project,'data/sessions')+path.sep;if(!path.resolve(root).startsWith(expected))throw new Error('unexpected test cleanup root');fs.rmSync(root,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
}
