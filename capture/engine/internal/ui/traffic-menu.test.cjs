// Dependency-free regression tests: node --test internal/ui/traffic-menu.test.cjs
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const source=fs.readFileSync(__dirname+'/static/traffic-menu.js','utf8');

function setup(overrides={}){
  const elements={}, events={}, calls=[];
  const menu=elements['#ctx_menu']={style:{},focus(){},innerHTML:''};
  const sandbox={console,TextEncoder,TextDecoder,URL,URLSearchParams,Uint8Array,Blob,Event,atob,btoa,setTimeout,
    HIST:[],HH_PAGE:{rows:[]},RPTABS:[],rpCur:0,
    $:selector=>elements[selector],
    window:{getSelection:()=>null,addEventListener(){}},
    document:{addEventListener:(type,callback)=>events[type]=callback,execCommand:()=>false},
    navigator:{clipboard:{readText:async()=>'paste'}},
    extractHostFromRaw:raw=>(raw.match(/^Host:\s*(.+)$/im)||[])[1]?.trim()||'',
    ensureHttpDetail:async id=>({id,req_raw:'GET /selected HTTP/1.1\r\nHost: fixture.test\r\n\r\n',resp_raw:'selected response'}),
    scopeIsExcludedHost:()=>false,positionCtxMenu:()=>menu.style.display='block',
    activateTxRow:async row=>calls.push(['activate',row.dataset.id]),
    clipText:async text=>calls.push(['clipboard',text]),sendToDecoder:text=>calls.push(['decoder',text]),
    sendToComparer:(slot,text)=>calls.push(['compare',slot,text]),
    rpIsWS:tab=>tab.type==='ws',rpEnsure(){},rpSaveDOM(){},rpBlank:()=>({id:2,hist:[]}),
    renderRPTabs(){},rpLoadDOM(){},rpPersist(){},showView:view=>calls.push(['view',view]),
    itrAutoMark(){},itrSyncPos(){},
    alert:text=>calls.push(['alert',text]),...overrides};
  vm.createContext(sandbox);vm.runInContext(source,sandbox);
  return {app:sandbox,elements,menu,events,calls};
}

function targetFor(element,kind='pane'){
  return {closest:selector=>kind==='row'?(selector.includes('#hh_listwrap')?element:null):selector.startsWith('#rp_req')?element:null};
}

function editorContext(env,value='GET /draft?q=中文 HTTP/1.1\nHost: draft.test\n\n'){
  const {app,elements}=env;
  const tab={id:1,type:'http',req:'old request',resp:'HTTP/1.1 200 OK\r\n\r\nold response'};
  const editor={id:'rp_req',value,selectionStart:5,selectionEnd:10,isConnected:true,
    focus(){},setSelectionRange(start,end){this.selectionStart=start;this.selectionEnd=end;},
    setRangeText(text,start,end){this.value=this.value.slice(0,start)+text+this.value.slice(end);},dispatchEvent(){}};
  elements['#rp_req']=editor;elements['#rp_scheme']={value:'https'};elements['#rp_host']={value:'draft.test'};
  app.RPTABS.push(tab);
  return app.trafficContextFromTarget(targetFor(editor));
}

test('history rows work outside .histlist and use the paged row, not the old selection',()=>{
  const {app}=setup();
  app.HIST.push({id:1,host:'wrong.test'});app.HH_PAGE.rows.push({id:42,host:'right.test'});
  const row={dataset:{id:'42'}};
  const context=app.trafficContextFromTarget(targetFor(row,'row'));
  assert.equal(context.tx.id,42);assert.equal(context.row,true);assert.equal(context.element,row);
  assert.equal(app.trafficContextFromTarget({closest:()=>null}),null);
});

test('response and structured detail panes retain their own transaction id',async()=>{
  const {app,calls}=setup();
  const pane={id:'tgt_resp',dataset:{txid:'42',raw:'rendered summary'},contains:()=>false};
  const context=app.trafficContextFromTarget(targetFor(pane));
  assert.equal(context.side,'response');
  await app.runTrafficAction('copy',context);
  assert.deepEqual(calls,[['clipboard','selected response']]);
});

test('only selection wholly inside the clicked pane is captured',()=>{
  const selection={rangeCount:1,anchorNode:{},focusNode:{},toString:()=>'selected',getRangeAt:()=>({cloneRange:()=>({saved:true})})};
  const {app}=setup({window:{getSelection:()=>selection,addEventListener(){}}});
  const pane={id:'hh_req',dataset:{txid:'42'},contains:()=>true};
  assert.equal(app.trafficContextFromTarget(targetFor(pane)).selection,'selected');
  pane.contains=()=>false;
  assert.equal(app.trafficContextFromTarget(targetFor(pane)).selection,'');
});

test('Repeater sends the edited draft to Intruder without fetching captured traffic',async()=>{
  const env=setup({ensureHttpDetail:async()=>{throw Error('must not fetch');}});
  const context=editorContext(env);
  for(const id of ['#itr_scheme','#itr_host','#itr_req'])env.elements[id]={dispatchEvent(){}};
  await env.app.runTrafficAction('intr',context);
  assert.equal(env.elements['#itr_req'].value,context.original);
  assert.equal(env.elements['#itr_host'].value,'draft.test');
  assert.equal(env.app.RPTABS[0].req,'old request');
});

test('sending a draft to Repeater creates a new tab, not a reference to the original',async()=>{
  const env=setup(),context=editorContext(env);
  await env.app.runTrafficAction('rep',context);
  assert.equal(env.app.RPTABS.length,2);
  assert.equal(env.app.RPTABS[1].req,context.original);
  assert.equal(env.app.RPTABS[0].req,'old request');
  assert.equal(env.app.RPTABS[1].host,'draft.test');
});

test('response actions use the sent request snapshot rather than a later draft',async()=>{
  const env=setup();editorContext(env);
  env.app.RPTABS[0].responseRequest={req_raw:'POST /sent HTTP/1.1\r\nHost: sent.test\r\n\r\n',host:'sent.test',scheme:'http'};
  const context=env.app.trafficContextFromTarget(targetFor({id:'rp_resp'}));
  assert.equal(context.tx.host,'sent.test');assert.equal(context.tx.scheme,'http');
  assert.match(context.tx.req_raw,/POST \/sent/);
  await env.app.runTrafficAction('decoder',context);
  assert.deepEqual(env.calls,[['decoder',env.app.RPTABS[0].resp]]);
});

test('WebSocket tabs do not acquire an HTTP menu',()=>{
  const env=setup();editorContext(env);env.app.RPTABS[0].type='ws';
  assert.equal(env.app.trafficContextFromTarget(targetFor({id:'rp_req'})),null);
});

test('selected text is copied and sent to tools without fetching raw',async()=>{
  const {app,calls}=setup({ensureHttpDetail:async()=>{throw Error('offline');}});
  const context={tx:{id:42},selection:'selected',side:'response'};
  await app.runTrafficAction('copy',context);
  await app.runTrafficAction('decoder',context);
  await app.runTrafficAction('cmp_a',context);
  assert.deepEqual(calls,[['clipboard','selected'],['decoder','selected'],['compare','a','selected']]);
});

test('failed detail loads do not send a misleading summary as a full request',async()=>{
  const {app,calls}=setup({ensureHttpDetail:async()=>({_detail_error:'offline'})});
  await assert.rejects(app.runTrafficAction('rep',{tx:{id:42}}),/无法加载完整报文/);
  assert.deepEqual(calls,[]);
});

test('a successful retry may retain a historical detail-error marker',async()=>{
  const {app}=setup({ensureHttpDetail:async()=>({_detail_loaded:true,_detail_error:'old error',req_raw:'loaded'})});
  assert.equal((await app.trafficFullTx({tx:{id:42}})).req_raw,'loaded');
});

test('read-only panes show tools but do not offer destructive editor actions',()=>{
  const env=setup();
  env.app.showTrafficCtxMenu(10,10,{tx:{id:42,host:'fixture.test'},side:'response',selection:''});
  assert.match(env.menu.innerHTML,/data-act="rep"/);assert.match(env.menu.innerHTML,/data-act="copy_resp"/);
  assert.match(env.menu.innerHTML,/data-act="hex_dec" disabled/);
  assert.doesNotMatch(env.menu.innerHTML,/data-act="paste"/);
  assert.doesNotMatch(env.menu.innerHTML,/data-act="method"/);
  assert.doesNotMatch(env.menu.innerHTML,/data-act="body_multipart"/);
});

test('a selected draft enables editing and transforms, and never offers saved-history deletion',()=>{
  const env=setup(),context=editorContext(env);
  env.app.showTrafficCtxMenu(10,10,context);
  assert.match(env.menu.innerHTML,/data-act="paste"/);assert.match(env.menu.innerHTML,/data-act="method"/);
  assert.match(env.menu.innerHTML,/data-act="body_multipart"/);assert.match(env.menu.innerHTML,/data-act="body_upload_file"/);
  assert.match(env.menu.innerHTML,/data-act="hex_enc">/);
  assert.doesNotMatch(env.menu.innerHTML,/data-act="delhost"/);
});

test('selection replacement uses the original range after menu focus changes',async()=>{
  const env=setup(),context=editorContext(env,'0123456789abcdef');
  context.editor.selectionStart=0;context.editor.selectionEnd=0;
  await env.app.runTrafficAction('paste',context);
  assert.equal(context.editor.value,'01234pasteabcdef');
});

test('delayed clipboard and file reads cannot overwrite a changed or different tab',()=>{
  const env=setup(),context=editorContext(env);
  context.editor.value+='edited';
  assert.throws(()=>env.app.trafficReplace(context,'paste'),/草稿已变化/);
  context.editor.value=context.original;env.app.RPTABS.push({});env.app.rpCur=1;
  assert.throws(()=>env.app.trafficReplace(context,'paste'),/草稿已变化/);
});

test('clipboard denial cannot delete selected request text',async()=>{
  const env=setup({navigator:{clipboard:{writeText:async()=>{throw Error('denied');}}}}),context=editorContext(env);
  await assert.rejects(env.app.runTrafficAction('cut',context),/denied/);
  assert.equal(context.editor.value,context.original);
});

test('Unicode transformations round-trip, and malformed input fails without altering a draft',()=>{
  const {app}=setup();
  for(const [encode,decode] of [['url_enc','url_dec'],['b64_enc','b64_dec'],['hex_enc','hex_dec']]){
    const text='你好 & + / 😀';assert.equal(app.trafficTransform(decode,app.trafficTransform(encode,text)),text);
  }
  for(const [action,text] of [['hex_dec','abc'],['hex_dec','zz'],['b64_dec','***'],['url_dec','%QQ']])
    assert.throws(()=>app.trafficTransform(action,text));
});

test('GET to POST to GET keeps the query and updates body byte length',()=>{
  const {app}=setup();
  const raw='GET /api?q=中文&x=1 HTTP/1.1\r\nHost: fixture.test\r\n\r\n';
  const post=app.trafficRewriteRequest(raw,'method');
  assert.match(post,/^POST \/api HTTP\/1.1/);
  assert.match(post,/Content-Length: 12\r\n/);
  const get=app.trafficRewriteRequest(post,'method');
  assert.equal(get,raw);
});

test('form and JSON conversions retain strings and recompute UTF-8 length',()=>{
  const {app}=setup();
  const raw='POST /api HTTP/1.1\nHost: fixture.test\nContent-Type: application/x-www-form-urlencoded\nContent-Length: 1\n\nq=%E4%B8%AD%E6%96%87';
  const json=app.trafficRewriteRequest(raw,'body_json');
  assert.match(json,/Content-Type: application\/json/);
  assert.match(json,/Content-Length: 14\r\n/);
  assert.equal(json.split('\r\n\r\n')[1],'{"q":"中文"}');
  const form=app.trafficRewriteRequest(json,'body_form');
  assert.equal(form.split('\r\n\r\n')[1],'q=%E4%B8%AD%E6%96%87');
});

test('ambiguous body conversions are rejected rather than silently losing data',()=>{
  const {app}=setup();
  const request=(contentType,body)=>`POST / HTTP/1.1\nContent-Type: ${contentType}\n\n${body}`;
  assert.throws(()=>app.trafficRewriteRequest(request('application/x-www-form-urlencoded','x=1&x=2'),'body_json'),/重复字段/);
  for(const body of ['{"x":{"a":"b"}}','{"x":1}','["x"]'])
    assert.throws(()=>app.trafficRewriteRequest(request('application/json',body),'body_form'),/字符串/);
  assert.throws(()=>app.trafficRewriteRequest(request('application/json','{}'),'method'),/表单 POST/);
  assert.throws(()=>app.trafficRewriteRequest('GET / HTTP/1.1\n\nbody','method'),/已包含请求体/);
  assert.throws(()=>app.trafficRewriteRequest('GET / HTTP/1.1\nTransfer-Encoding: chunked\n\n','method'),/Transfer-Encoding/);
});

test('multipart upload conversion round-trips form fields, supports GET/JSON, and inserts file fields',()=>{
  const {app}=setup();
  const formReq='POST /api HTTP/1.1\r\nHost: fixture.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 26\r\n\r\n%24req=abc&k=%E4%B8%AD%E6%96%87&k=2';
  const mp=app.trafficRewriteRequest(formReq,'body_multipart');
  assert.match(mp,/Content-Type: multipart\/form-data; boundary=----CapxFormBoundary/);
  const mpBody=mp.split('\r\n\r\n').slice(1).join('\r\n\r\n');
  assert.match(mp,new RegExp('Content-Length: '+new TextEncoder().encode(mpBody).length+'\\r\\n'));
  assert.match(mpBody,/name="\$req"\r\n\r\nabc\r\n/);
  assert.match(mpBody,/name="k"\r\n\r\n中文\r\n/);
  assert.match(mpBody,/name="k"\r\n\r\n2\r\n/);
  const backForm=app.trafficRewriteRequest(mp,'body_form');
  assert.equal(backForm.split('\r\n\r\n')[1],'%24req=abc&k=%E4%B8%AD%E6%96%87&k=2');
  assert.throws(()=>app.trafficRewriteRequest(mp,'body_json'),/重复字段/);
  const withFile=app.trafficRewriteRequest(mp,'body_upload_file');
  assert.match(withFile,/filename="test\.txt"/);
  assert.throws(()=>app.trafficRewriteRequest(withFile,'body_form'),/包含文件字段/);
  assert.throws(()=>app.trafficRewriteRequest(withFile,'body_json'),/包含文件字段/);
  const fromGet=app.trafficRewriteRequest('GET /up?token=1 HTTP/1.1\r\nHost: fixture.test\r\n\r\n','body_multipart');
  assert.match(fromGet,/^POST \/up HTTP\/1\.1/);
  assert.match(fromGet,/name="token"\r\n\r\n1\r\n/);
  const jsonFromMp=app.trafficRewriteRequest(fromGet,'body_json');
  assert.equal(jsonFromMp.split('\r\n\r\n')[1],'{"token":"1"}');
  const emptyPost=app.trafficRewriteRequest('POST /up HTTP/1.1\r\nHost: fixture.test\r\n\r\n','body_multipart');
  assert.match(emptyPost,/filename="test\.txt"/);
});

test('copy URL reflects the edited path and supports absolute request targets',()=>{
  const {app}=setup();
  assert.equal(app.trafficRequestURL({scheme:'http',host:'local.test',path:'/old',req_raw:'GET /new?q=1 HTTP/1.1\r\n\r\n'}),'http://local.test/new?q=1');
  assert.equal(app.trafficRequestURL({host:'ignored.test',req_raw:'GET https://actual.test/api HTTP/1.1\r\n\r\n'}),'https://actual.test/api');
  assert.equal(app.trafficRequestURL({scheme:'http',host:'ignored.test',req_raw:'GET https://actual.test/api?q=1 HTTP/1.1\r\n\r\n'}),'http://actual.test/api?q=1');
});

test('history comparison keeps the response default, detail comparison uses its own side',async()=>{
  const {app,calls}=setup();
  await app.runTrafficAction('cmp_a',{tx:{id:42},side:'request',row:true});
  await app.runTrafficAction('cmp_b',{tx:{id:42},side:'request',selection:'only this'});
  assert.deepEqual(calls,[['compare','a','selected response'],['compare','b','only this']]);
});

test('keyboard End and arrows skip controls in closed groups even if Chromium reports rects',()=>{
  const {app,events,menu}=setup();
  const item=(tagName,closed)=>({tagName,closest:()=>closed?{}:null,getClientRects:()=>[{}],focus(){app.document.activeElement=this;}});
  const first=item('BUTTON',false),summary=item('SUMMARY',true),hidden=item('BUTTON',true);
  menu.style.display='block';menu.querySelectorAll=()=>[first,summary,hidden];
  app.document.activeElement=menu;
  const press=key=>events.keydown({key,preventDefault(){}});
  press('End');assert.equal(app.document.activeElement,summary);
  press('ArrowDown');assert.equal(app.document.activeElement,first);
  press('ArrowUp');assert.equal(app.document.activeElement,summary);
  press('Home');assert.equal(app.document.activeElement,first);
});

test('expanding a group refits the menu inside the bottom and right viewport edges',()=>{
  const {app,menu,events}=setup({innerHeight:841,innerWidth:1024});
  menu.style.display='block';
  menu.getBoundingClientRect=()=>({top:281,left:900,height:752.5,width:300});
  events.toggle({target:{closest:()=>menu}});
  assert.equal(menu.style.top,'80.5px');assert.equal(menu.style.left,'716px');
  menu.getBoundingClientRect=()=>({top:80.5,left:716,height:830,width:300});
  app.fitTrafficCtxMenu(menu);assert.equal(menu.style.top,'8px');
});

test('combined Repeater exports retain the sent exchange while draft actions keep the draft',async()=>{
  const env=setup({formatTxsAsMarkdown:txs=>JSON.stringify(txs)});editorContext(env);
  const sent={req_raw:'GET /sent HTTP/1.1\r\nHost: sent.test\r\n\r\n',host:'sent.test',scheme:'http'};
  env.app.RPTABS[0].responseRequest=sent;
  Object.assign(env.app.RPTABS[0],{status:200,resp_len:65,mime:'text/plain'});
  const context=env.app.trafficContextFromTarget(targetFor(env.elements['#rp_req']));
  const downloads=[];env.app.trafficDownload=(text,name)=>downloads.push({text,name});
  await env.app.runTrafficAction('entry',context);await env.app.runTrafficAction('md',context);
  assert.match(downloads[0].text,/GET \/sent/);assert.match(downloads[0].text,/old response/);
  assert.doesNotMatch(downloads[0].text,/\/draft/);
  const evidence=JSON.parse(downloads[1].text)[0];
  assert.equal(evidence.req_raw,sent.req_raw);assert.equal(evidence.host,'sent.test');
  assert.equal(evidence.status,200);assert.equal(evidence.resp_len,65);assert.equal(evidence.mime,'text/plain');
  assert.equal(evidence.resp_raw,env.app.RPTABS[0].resp);
  await env.app.runTrafficAction('copy_req',context);
  assert.equal(env.calls[0][1],context.original);
});

test('combined exports omit an unassociated response rather than inventing an exchange',async()=>{
  const env=setup(),context=editorContext(env),downloads=[];
  env.app.trafficDownload=text=>downloads.push(text);
  await env.app.runTrafficAction('entry',context);
  assert.equal(downloads[0],context.original);
});

test('Markdown evidence closes HTTP blocks on their own lines even with fences in captured bodies',()=>{
  const page=fs.readFileSync(__dirname+'/static/index.html','utf8');
  const app={txURL:tx=>'http://'+tx.host+tx.path,summaryReqRaw:()=>'',summaryRespRaw:()=>''};vm.createContext(app);
  vm.runInContext(page.slice(page.indexOf('function ensureHttpBlankLine('),page.indexOf("{const btn=$('#hh_export_md')")),app);
  const tx={method:'POST',host:'fixture.test',path:'/sent',status:200,resp_len:65,
    req_raw:'POST /sent HTTP/1.1\r\nHost: fixture.test\r\n\r\nmarker=BETA_CAPTURE',resp_raw:'HTTP/1.1 200 OK\r\n\r\n```captured fence'};
  const md=app.formatTxsAsMarkdown([tx]);
  assert.match(md,/HTTP 200/);assert.match(md,/65 字节/);
  assert.match(md,/marker=BETA_CAPTURE\n```\n/);
  assert.match(md,/````http\nHTTP\/1.1 200 OK\n\n```captured fence\n````\n/);
  const get=app.formatTxsAsMarkdown([{...tx,req_raw:'GET /sent HTTP/1.1\r\nHost: fixture.test\r\n\r\n'}]);
  assert.match(get,/Host: fixture.test\n\n```\n/);assert.doesNotMatch(get,/Host: fixture.test\n\n\n```/);
});

test('HAR export uses authenticated browser download or the native desktop save bridge',async()=>{
  const env=setup({downloadAuthFile:async(...args)=>env.calls.push(args)});
  await env.app.runTrafficAction('har',{});
  assert.deepEqual(env.calls,[['/api/http/export','capx-history.har']]);
  env.app.window.capxSaveHAR=async()=>env.calls.push('native');
  await env.app.runTrafficAction('har',{});
  assert.equal(env.calls.at(-1),'native');
});

test('cURL exports quote complete method, URL, headers and body as literal bash arguments',()=>{
  const page=fs.readFileSync(__dirname+'/static/index.html','utf8'),app={};vm.createContext(app);
  vm.runInContext(page.slice(page.indexOf('function parseRawHTTPReq('),page.indexOf("{const sel=$('#rp_copy_code')")),app);
  const raw="CU'STOM /api?q='quoted' HTTP/1.1\r\nHost: fixture.test\r\nX'Name: value' $(printf wrong)\r\n\r\nbody'&more";
  const snippet=app.buildCodeSnippet('curl','https','fixture.test',raw);
  // Stub curl: validate the actual shell argument boundaries without network access.
  const result=require('node:child_process').spawnSync('bash',['-c',"curl(){ printf '%s\\0' \"$@\"; };\n"+snippet],{encoding:'utf8'});
  assert.equal(result.status,0,result.stderr);
  assert.deepEqual(result.stdout.split('\0').slice(0,-1),['-X',"CU'STOM","https://fixture.test/api?q='quoted'",'-H',"X'Name: value' $(printf wrong)",'--data-raw',"body'&more"]);
  assert.match(app.buildCodeSnippet('curl','http','ignored.test','GET https://actual.test/api HTTP/1.1\r\n\r\n'),/'http:\/\/actual.test\/api'/);
  assert.match(app.buildCodeSnippet('curl',null,'ignored.test','GET https://actual.test/api HTTP/1.1\r\n\r\n'),/'https:\/\/actual.test\/api'/);
});

test('desktop HAR handler rejects other frames/origins and never accepts caller-controlled paths',async()=>{
  const script=fs.readFileSync(__dirname+'/../../../capx-desktop/frontend/dist/app.js','utf8').replace(/\r\n/g,'\n');
  const calls=[],responses=[],frame={contentWindow:{postMessage:(...args)=>responses.push(args)}};
  let handler;
  const app={BASE:'http://127.0.0.1:19091',frame,URL,window:{addEventListener:(_,fn)=>handler=fn},
    api:()=>({SaveFromCapx:async(...args)=>{calls.push(args);return 'saved';}})};
  vm.createContext(app);
  const start=script.indexOf("  window.addEventListener('message', event => {");
  vm.runInContext(script.slice(start,script.indexOf('\n\n  if (window.runtime',start)),app);
  const event={source:frame.contentWindow,origin:app.BASE,data:{type:'capx:save-har',id:'save-1',path:'https://untrusted.test',name:'untrusted'}};
  handler({...event,origin:'http://untrusted.test'});handler({...event,source:{}});
  assert.equal(calls.length,0);
  handler(event);await new Promise(resolve=>setImmediate(resolve));
  assert.deepEqual(calls,[['/api/http/export','capx-history.har']]);
  assert.equal(responses[0][0].result,'saved');assert.equal(responses[0][1],app.BASE);
  app.api=()=>({SaveFromCapx:async()=>{throw Error('native save failed');}});
  handler(event);await new Promise(resolve=>setImmediate(resolve));
  assert.match(responses.at(-1)[0].error,/native save failed/);
});

test('console HAR bridge validates the parent before completing a save',async()=>{
  const listeners={},messages=[],origin='http://desktop.test';
  const parent={postMessage:(...args)=>messages.push(args)};
  const app={URL,URLSearchParams,Request,Response,EventTarget,atob,Uint8Array,setTimeout,clearTimeout,
    crypto:{randomUUID:()=>'fixture'},location:{search:'?embed=1&desktop_bridge=1&parent_origin='+encodeURIComponent(origin)},
    window:{parent,fetch(){},EventSource:class {},addEventListener:(type,fn)=>listeners[type]=fn}};
  vm.createContext(app);vm.runInContext(fs.readFileSync(__dirname+'/static/desktop-bridge.js','utf8'),app);
  const promise=app.window.capxSaveHAR();
  assert.equal(messages[0][0].type,'capx:save-har');assert.equal(messages[0][1],origin);
  const data={type:'capx:save-har-result',id:messages[0][0].id,result:'saved'};
  listeners.message({source:{},origin,data});listeners.message({source:parent,origin:'http://untrusted.test',data});
  listeners.message({source:parent,origin,data});assert.equal(await promise,'saved');
  const failed=app.window.capxSaveHAR();
  listeners.message({source:parent,origin,data:{...data,id:messages[1][0].id,error:'denied'}});
  await assert.rejects(failed,/denied/);
});
