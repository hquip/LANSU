import { createInterface } from 'node:readline';
import { randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';

const lines = createInterface({input:process.stdin,crlfDelay:Infinity});
const pending = new Map();
const controller = new AbortController();
const send = value => process.stdout.write(JSON.stringify(value)+'\n');
let started = false;
let diagnostic = '';
lines.on('close',()=>controller.abort());
lines.on('line',line=>{
  let message;
  try {message=JSON.parse(line);} catch {controller.abort();return;}
  if(message.type==='cancel'){controller.abort();return;}
  if(message.type==='stop_result'){const callback=pending.get(message.id);if(callback){pending.delete(message.id);callback(message);}return;}
  if(message.type==='tool_result'){
    const callback=pending.get(message.id);if(callback){pending.delete(message.id);callback(message.result);}return;
  }
  if(message.type==='start'&&!started){started=true;void run(message).catch(error=>{send({type:'failure',error:(String(error?.message??error)+' '+diagnostic).slice(0,1800)});process.exitCode=1;lines.close();});}
});
controller.signal.addEventListener('abort',()=>{
  for(const resolve of pending.values())resolve({isError:true,content:[{type:'text',text:'LANSU session cancelled'}]});
  pending.clear();
});

async function run(input){
  const {query,tool,createSdkMcpServer}=await import(pathToFileURL(input.sdk_entry).href);
  const require=createRequire(input.sdk_entry);
  const {z}=require('zod');
  if(input.probe){send({type:'probe',sdk:'@anthropic-ai/claude-agent-sdk',version:JSON.parse(await readFile(new URL('./package.json',pathToFileURL(input.sdk_entry)),'utf8')).version});lines.close();return;}
  const allowed=new Set();
  const tools=input.tools.map(spec=>{
    allowed.add('mcp__lansu__'+spec.alias);
    const parsed=z.fromJSONSchema(spec.schema);
    const wrapped=!parsed.shape;
    const shape=wrapped?{input:parsed}:parsed.shape;
    return tool(spec.alias,'LANSU tool '+spec.name+': '+spec.description+(wrapped?' Supply its original arguments in input.':''),shape,async args=>{
      if(controller.signal.aborted)return {isError:true,content:[{type:'text',text:'LANSU session cancelled'}]};
      const id=randomUUID();
      return new Promise(resolve=>{pending.set(id,resolve);send({type:'tool_call',id,name:spec.name,args:wrapped?args.input:args});});
    },{annotations:{readOnlyHint:spec.read_only},alwaysLoad:true});
  });
  const server=createSdkMcpServer({name:'lansu',version:'1.0.0',tools,alwaysLoad:true});
  const reject='Use only the LANSU MCP tools. Native tools and filesystem settings are disabled for this executor.';
  const options={
    cwd:input.cwd,
    env:input.env,
    model:input.model,
    systemPrompt:input.system,
    tools:[],
    skills:[],
    plugins:[],
    settingSources:[],
    strictMcpConfig:true,
    mcpServers:{lansu:server},
    allowedTools:[...allowed],
    permissionMode:'default',
    canUseTool:async(name,args)=>allowed.has(name)?{behavior:'allow',updatedInput:args}:{behavior:'deny',message:reject},
    hooks:{
      PreToolUse:[{hooks:[async event=>allowed.has(event.tool_name)?{}:{hookSpecificOutput:{hookEventName:'PreToolUse',permissionDecision:'deny',permissionDecisionReason:reject}}]}],
      Stop:[{hooks:[async()=>{if(controller.signal.aborted)return {};const id=randomUUID();const result=await new Promise(resolve=>{pending.set(id,resolve);send({type:'stop_check',id});});return result.block?{decision:'block',reason:result.reason}:{};}]}],
    },
    includePartialMessages:true,
    persistSession:true,
    abortController:controller,
    stderr:text=>{diagnostic=(diagnostic+String(text).replaceAll(input.env.ANTHROPIC_API_KEY,'[relay credential]')).slice(-1200);},
  };
  if(input.resume)options.resume=input.resume;
  if(input.max_turns>0)options.maxTurns=input.max_turns;
  async function* prompt(){yield {type:'user',message:{role:'user',content:input.message},parent_tool_use_id:null,session_id:input.resume??''};}
  const active=query({prompt:prompt(),options});
  let currentMessage='';
  const streamed=new Set();
  let resultSeen=false;
  try{
    for await(const message of active){
      if(message.type==='system'&&message.subtype==='init'){send({type:'session',session_id:message.session_id});}
      if(message.type==='stream_event'){
        const event=message.event;
        if(event.type==='message_start')currentMessage=event.message?.id??'';
        if(event.type==='content_block_delta'&&event.delta?.type==='text_delta'){streamed.add(currentMessage);send({type:'text',text:event.delta.text});}
        if(event.type==='content_block_delta'&&event.delta?.type==='thinking_delta'){send({type:'thinking',text:event.delta.thinking});}
      }
      if(message.type==='assistant'&&!streamed.has(message.message?.id)){
        for(const part of message.message?.content??[]){if(part.type==='text')send({type:'text',text:part.text});}
      }
      if(message.type==='system'&&message.subtype==='compact_boundary')send({type:'progress',text:'Claude SDK 已压缩会话历史，继续执行'});
      if(message.type==='result'){
        resultSeen=true;
        send({type:'result',session_id:message.session_id,success:message.subtype==='success'&&!message.is_error,text:message.result??'',subtype:message.subtype,usage:message.usage??{},turns:message.num_turns??0,errors:message.errors??[]});
      }
    }
    if(!resultSeen&&!controller.signal.aborted)throw new Error('Claude SDK exited without a result');
  } finally {
    active.close();
    lines.close();
  }
}
