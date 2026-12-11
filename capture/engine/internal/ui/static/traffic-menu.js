// Shared HTTP history, target and Repeater menu. Never mutate captured traffic.
'use strict';

let trafficMenuContext=null;

function trafficContextFromTarget(target){
  const el=target.closest('#rp_req,#rp_resp,[data-txid][data-raw]');
  if(el){
    const side=el.id.endsWith('resp')?'response':'request';
    const context={element:el,side,selection:'',range:null};
    if(el.id==='rp_req'||el.id==='rp_resp'){
      const tab=RPTABS[rpCur];
      if(!tab||rpIsWS(tab))return null;
      const sent=side==='response'&&tab.responseRequest;
      context.tx={scheme:sent?sent.scheme:$('#rp_scheme').value,
        host:sent?sent.host:$('#rp_host').value,
        req_raw:sent?sent.req_raw:$('#rp_req').value,resp_raw:tab.resp||''};
      // Combined evidence must never pair an unsent draft with an older response.
      context.exchange=tab.responseRequest&&tab.resp
        ?Object.assign({},tab.responseRequest,{resp_raw:tab.resp,status:tab.status,resp_len:tab.resp_len,mime:tab.mime})
        :Object.assign({},context.tx,{resp_raw:''});
      context.tab=tab;
      if(el.id==='rp_req'){
        context.editor=el;
        context.start=el.selectionStart;context.end=el.selectionEnd;
        context.original=el.value;
        context.selection=el.value.slice(context.start,context.end);
      }
    }else{
      const id=el.dataset.txid;
      if(!id)return null;
      context.tx=HIST.find(t=>String(t.id)===id)||{id};
    }
    if(!context.editor){
      const selection=window.getSelection();
      if(selection&&selection.rangeCount&&el.contains(selection.anchorNode)&&el.contains(selection.focusNode)){
        context.selection=selection.toString();
        context.range=selection.getRangeAt(0).cloneRange();
      }
    }
    return context;
  }
  const row=target.closest('#hh_listwrap tr[data-id],#tgt_listwrap tr[data-id]');
  if(!row)return null;
  const id=row.dataset.id;
  // Paged history is not guaranteed to be present in the live HIST window.
  const tx=(HH_PAGE.rows||[]).find(t=>String(t.id)===id)||HIST.find(t=>String(t.id)===id)||{id};
  return {tx,side:'request',element:row,row:true,selection:''};
}

async function trafficFullTx(context){
  if(context.tx.id!=null){
    const tx=await ensureHttpDetail(context.tx.id);
    if(!tx||(tx._detail_error&&!tx._detail_loaded))throw new Error('无法加载完整报文，请重试');
    return tx;
  }
  return context.tx;
}

function trafficRaw(context,tx){
  return (context.side==='response'?tx.resp_raw:tx.req_raw)||'';
}

function trafficRequest(tx){
  const raw=tx.req_raw||'';
  return Object.assign({},tx,{
    host:tx.host||extractHostFromRaw(raw),
    method:(raw.match(/^(\S+)\s/)||[])[1]||tx.method||'GET',
    path:(raw.match(/^\S+\s+(\S+)/)||[])[1]||tx.path||'/'
  });
}

function trafficRequestURL(tx){
  const request=trafficRequest(tx);
  if(/^https?:\/\//i.test(request.path))return request.scheme?request.path.replace(/^https?:/i,request.scheme+':'):request.path;
  return (request.scheme||'https')+'://'+request.host+request.path;
}

function trafficSendRequest(tool,tx){
  const request=trafficRequest(tx);
  if(!request.req_raw)throw new Error('当前没有可发送的请求');
  if(tool==='rep'){
    rpEnsure();rpSaveDOM();
    const tab=rpBlank();
    Object.assign(tab,{scheme:request.scheme||'https',host:request.host,req:request.req_raw,
      name:request.method+' '+request.host});
    RPTABS.push(tab);rpCur=RPTABS.length-1;
    renderRPTabs();rpLoadDOM();rpPersist();showView('repeater');
  }else{
    const prefix=tool==='intr'?'itr':'tb';
    $('#'+prefix+'_scheme').value=request.scheme||'https';
    $('#'+prefix+'_host').value=request.host;
    const editor=$('#'+prefix+(tool==='intr'?'_req':'_raw'));
    editor.value=request.req_raw;
    if(tool==='intr'){itrAutoMark();itrSyncPos();}
    editor.dispatchEvent(new Event('input',{bubbles:true}));
    $('#'+prefix+'_host').dispatchEvent(new Event('input',{bubbles:true}));
    showView(tool==='intr'?'intruder':'turbo');
  }
}

function trafficButton(action,label,disabled=false,shortcut=''){
  return `<button role="menuitem" data-act="${action}"${disabled?' disabled':''}>${label}${shortcut?`<kbd>${shortcut}</kbd>`:''}</button>`;
}

function trafficGroup(label,body){
  return `<details class="ctx-group"><summary>${label}</summary><div role="group" aria-label="${label}">${body}</div></details>`;
}

function showTrafficCtxMenu(x,y,context){
  const menu=$('#ctx_menu');if(!menu)return;
  trafficMenuContext=context;
  const tx=context.tx, saved=tx.id!=null, editor=!!context.editor, selected=!!context.selection;
  if(context.row)activateTxRow(context.element).catch(console.error);
  const button=trafficButton;
  const colors=[['red','#e03131','红'],['orange','#f76707','橙'],['yellow','#f59f00','黄'],['green','#2f9e44','绿'],['blue','#1971c2','蓝'],['purple','#7048e8','紫'],['','#999','清除']];
  menu.innerHTML=`<div class="lbl">${editor?'重放器 · 请求草稿':context.side==='response'?'响应报文':'请求报文'}${selected?' · 已选文本':''}</div>`+
    button('rep','发送到重放器',false,'Ctrl+R')+button('intr','发送到 Intruder',false,'Ctrl+I')+button('turbo','发送到 Turbo')+
    button('cmp_a','发送到比较器 A')+button('cmp_b','发送到比较器 B')+button('decoder','发送到编码器')+
    '<div class="sep"></div>'+button('copy',selected?'复制选中文本':'复制报文',false,'Ctrl+C')+
    button('pretty','复制美化格式')+button('url','复制网址')+button('curl','复制为 curl 命令（bash）')+
    trafficGroup('复制请求 / 响应',button('copy_req','复制请求原文')+button('copy_resp','复制响应原文'))+
    button('open','在浏览器打开网址')+
    trafficGroup('保存 / 导出',button('save','将选中文本 / 报文保存到文件')+
      button('entry','保存条目（请求和响应）')+button('md','导出为 Markdown 证据')+
      button('har','保存整个 HTTP 历史（HAR）')+button('python','复制为 Python requests'))+
    (editor?'<div class="sep"></div>'+
      button('method','修改请求方法（GET ⇄ POST）')+
      button('body_multipart','切换为上传格式（multipart/form-data）')+
      trafficGroup('Body 编码 / 上传设置',
        button('body_form','转为表单（x-www-form-urlencoded）')+
        button('body_json','转为 JSON（application/json）')+
        button('body_multipart','转为上传格式（multipart/form-data）')+
        button('body_upload_file','插入文件上传字段（file multipart）'))+
      trafficGroup('编辑请求',button('undo','撤销',false,'Ctrl+Z')+button('redo','重做',false,'Ctrl+Shift+Z')+
      button('cut','剪切选中文本',!selected,'Ctrl+X')+
      button('paste','粘贴',false,'Ctrl+V')+button('file','从文件粘贴文本')+button('select','全选',false,'Ctrl+A')+
      button('urlencode','输入 URL 编码')):'')+
    trafficGroup(editor?'转换选中内容（替换）':'转换选中内容（复制）',
      [['url_enc','URL 编码'],['url_dec','URL 解码'],['b64_enc','Base64 编码'],['b64_dec','Base64 解码'],['hex_enc','Hex 编码'],['hex_dec','Hex 解码']]
        .map(([act,label])=>button(act,label,!selected)).join(''))+
    (saved?'<div class="sep"></div>'+trafficGroup('分析 / 改包',button('scan','被动扫描选中的消息')+button('rule','生成 L7 替换规则')+
      button('maplocal','创建 Map Local Mock')+button('dnslog','插入 DNSLog payload'))+
      trafficGroup('标记 / 范围 / 主机',`<div class="ctx-colors">${colors.map(([c,bg,label])=>`<button role="menuitem" data-hl="${c}" aria-label="${label}色标记" title="${label}" style="--swatch:${bg}"></button>`).join('')}</div>`+
        button('note','编辑备注')+button('scope','添加到 Scope')+button('scopeonly','设为唯一 Scope')+
        button(scopeIsExcludedHost(tx.host)?'unexclude':'exclude',scopeIsExcludedHost(tx.host)?'取消排除此主机':'排除此主机 (Exclude)')+
        button('copyurls','复制该主机所有 URL')+button('delhost','删除此主机历史')):'');
  menu.onclick=event=>{
    const control=event.target.closest('button');
    if(!control||control.disabled)return;
    closeTrafficCtxMenu();
    const work=control.hasAttribute('data-hl')
      ?setTxMeta(tx.id,control.dataset.hl,tx.note||'')
      :runTrafficAction(control.dataset.act,context);
    Promise.resolve(work).catch(error=>alert('流量操作失败: '+(error.message||error)));
  };
  positionCtxMenu(menu,x,y);
  menu.focus({preventScroll:true});
}

function closeTrafficCtxMenu(restore=false){
  const menu=$('#ctx_menu');if(menu)menu.style.display='none';
  const context=trafficMenuContext;trafficMenuContext=null;
  if(!restore||!context)return;
  if(context.editor&&context.editor.isConnected){
    context.editor.focus({preventScroll:true});
    context.editor.setSelectionRange(context.start,context.end);
  }else if(context.range&&context.element.isConnected){
    const selection=window.getSelection();selection.removeAllRanges();selection.addRange(context.range);
  }else if(context.element&&context.element.isConnected){
    context.element.focus({preventScroll:true});
  }
}

function fitTrafficCtxMenu(menu){
  if(!menu||menu.style.display!=='block')return;
  const rect=menu.getBoundingClientRect();
  menu.style.left=Math.max(8,Math.min(rect.left,innerWidth-rect.width-8))+'px';
  menu.style.top=Math.max(8,Math.min(rect.top,innerHeight-rect.height-8))+'px';
}

function trafficReplace(context,text,all=false){
  const editor=context.editor;
  if(!editor||!editor.isConnected||RPTABS[rpCur]!==context.tab||editor.value!==context.original)
    throw new Error('请求草稿已变化，请重新右键操作');
  editor.focus();
  editor.setSelectionRange(all?0:context.start,all?editor.value.length:context.end);
  // Chromium's editing command preserves native Undo, unlike assigning .value.
  if(!document.execCommand('insertText',false,text))editor.setRangeText(text,editor.selectionStart,editor.selectionEnd,'end');
  editor.dispatchEvent(new Event('input',{bubbles:true}));
  rpSaveDOM();rpPersist();
}

function trafficTransform(action,text){
  switch(action){
    case 'url_enc':return encodeURIComponent(text);
    case 'url_dec':return decodeURIComponent(text);
    case 'b64_enc':return btoa(Array.from(new TextEncoder().encode(text),b=>String.fromCharCode(b)).join(''));
    case 'b64_dec':return new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(text.replace(/\s/g,'')),c=>c.charCodeAt(0)));
    case 'hex_enc':return Array.from(new TextEncoder().encode(text),b=>b.toString(16).padStart(2,'0')).join('');
    case 'hex_dec':{
      const hex=text.replace(/\s/g,'');
      if(!/^(?:[\da-f]{2})*$/i.test(hex))throw new Error('Hex 必须是成对的十六进制字节');
      return new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(hex.match(/../g)||[],b=>parseInt(b,16)));
    }
    default:throw new Error('不支持的转换');
  }
}

function trafficDownload(text,name,type='text/plain;charset=utf-8'){
  if(typeof window!=='undefined'&&window.capxSaveExportToDisk){
    const kind=String(name||'').toLowerCase().endsWith('.md')?'markdown':'raw';
    return window.capxSaveExportToDisk({kind,filename:name,content:text});
  }
  const link=document.createElement('a');
  link.href=URL.createObjectURL(new Blob([text],{type}));link.download=name;
  link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1000);
}

function trafficReadFile(context){
  const input=document.createElement('input');input.type='file';input.accept='text/*,.http,.json';
  input.onchange=async()=>{
    try{
      const file=input.files[0];if(!file)return;
      if(file.size>8*1024*1024)throw new Error('请选择小于 8 MiB 的文本文件');
      trafficReplace(context,await file.text());
    }catch(error){alert('读取文件失败: '+(error.message||error));}
  };
  input.click();
}

function escapeMultipartParam(value){
  return String(value).replace(/\r/g,'%0D').replace(/\n/g,'%0A').replace(/"/g,'%22');
}

function unescapeMultipartParam(value){
  return String(value).replace(/%22/gi,'"').replace(/%0D/gi,'\r').replace(/%0A/gi,'\n');
}

function extractMultipartBoundary(contentType){
  const match=contentType.match(/;\s*boundary=(?:"([^"]+)"|([^;\s]+))/i);
  return match?(match[1]||match[2]):'';
}

function parseMultipartBody(contentType,body){
  const boundary=extractMultipartBoundary(contentType);
  if(!boundary)throw new Error('multipart/form-data 缺少 boundary 参数');
  const delim='--'+boundary;
  const endIdx=body.indexOf(delim+'--');
  const slice=endIdx>=0?body.slice(0,endIdx):body;
  const chunks=slice.split(delim);
  if(chunks.length<2)throw new Error('multipart/form-data 报文缺少分界块');
  const parts=[];
  for(let i=1;i<chunks.length;i++){
    let chunk=chunks[i];
    if(chunk.startsWith('\n'))chunk=chunk.slice(1);
    if(chunk.endsWith('\n'))chunk=chunk.slice(0,-1);
    const sep=chunk.indexOf('\n\n');
    if(sep<0)throw new Error('multipart 分块缺少头部与正文分隔空行');
    const headerLines=chunk.slice(0,sep).split('\n');
    const value=chunk.slice(sep+2);
    const disp=(headerLines.find(line=>/^content-disposition\s*:/i.test(line))||'');
    const nameMatch=disp.match(/;\s*name="([^"]*)"/i);
    if(!nameMatch)throw new Error('multipart 分块缺少 name 属性');
    const fileMatch=disp.match(/;\s*filename="([^"]*)"/i);
    const partCT=(headerLines.find(line=>/^content-type\s*:/i.test(line))||'').split(':').slice(1).join(':').trim();
    parts.push({name:unescapeMultipartParam(nameMatch[1]),filename:fileMatch?unescapeMultipartParam(fileMatch[1]):null,contentType:partCT,value});
  }
  return {boundary,parts};
}

function buildMultipartBody(parts,preferredBoundary=''){
  const combined=parts.map(p=>`${p.name}\n${p.filename||''}\n${p.value}`).join('\n');
  let boundary=preferredBoundary||'----CapxFormBoundary'+Math.random().toString(16).slice(2,14);
  while(combined.includes(boundary))boundary+=Math.random().toString(16).slice(2,6);
  const chunks=parts.map(part=>{
    const headers=[`Content-Disposition: form-data; name="${escapeMultipartParam(part.name)}"`+(part.filename!=null?`; filename="${escapeMultipartParam(part.filename)}"`:'')];
    if(part.filename!=null||part.contentType)headers.push('Content-Type: '+(part.contentType||'application/octet-stream'));
    return `--${boundary}\r\n${headers.join('\r\n')}\r\n\r\n${part.value}\r\n`;
  });
  return {boundary,body:chunks.join('')+`--${boundary}--\r\n`};
}

function defaultUploadPart(){
  return {name:'file',filename:'test.txt',contentType:'text/plain',value:'capx upload test'};
}

function trafficRewriteRequest(raw,action){
  const normalized=raw.replace(/\r\n/g,'\n');
  const split=normalized.indexOf('\n\n');
  let head=(split<0?normalized:normalized.slice(0,split)).split('\n');
  let body=split<0?'':normalized.slice(split+2);
  const first=head[0].match(/^(\S+)\s+(\S+)\s+(HTTP\/\S+)$/);
  if(!first)throw new Error('请求行无效');
  let [,method,path,version]=first;
  const contentType=(head.find(line=>/^content-type\s*:/i.test(line))||'').split(':').slice(1).join(':').trim();
  const isForm=/^application\/x-www-form-urlencoded\b/i.test(contentType);
  const isJSON=/^application\/(?:[\w.+-]+\+)?json\b/i.test(contentType);
  const isMultipart=/^multipart\/form-data\b/i.test(contentType);

  if(action==='method'){
    if(method==='GET'){
      if(body)throw new Error('GET 已包含请求体，请手动修改方法以免丢失内容');
      const query=path.indexOf('?');body=query<0?'':path.slice(query+1);path=query<0?path:path.slice(0,query);
      method='POST';head=head.filter(line=>!/^content-type\s*:/i.test(line));
      head.push('Content-Type: application/x-www-form-urlencoded');
    }else if(method==='POST'){
      if(!isForm&&(body||contentType))
        throw new Error('仅支持将表单 POST 转为 GET；其他请求体请手动编辑');
      if(body)path+=(path.includes('?')?'&':'?')+body;
      body='';method='GET';head=head.filter(line=>!/^content-type\s*:/i.test(line));
    }else throw new Error('仅支持 GET / POST 切换');
    head[0]=`${method} ${path} ${version}`;
  }else if(action==='body_multipart'||action==='body_upload_file'){
    if(isMultipart){
      if(action==='body_multipart')throw new Error('当前已是 multipart/form-data 上传格式；如需添加文件请选「插入文件上传字段」');
      const {boundary,parts}=parseMultipartBody(contentType,body);
      parts.push(defaultUploadPart());
      const built=buildMultipartBody(parts,boundary);
      body=built.body;
      head=head.filter(line=>!/^content-type\s*:/i.test(line));
      head.push('Content-Type: multipart/form-data; boundary='+built.boundary);
    }else{
      const parts=[];
      if(method==='GET'||method==='HEAD'){
        if(body)throw new Error('GET 已包含请求体，请手动修改方法以免丢失内容');
        const query=path.indexOf('?');
        if(query>=0){
          new URLSearchParams(path.slice(query+1)).forEach((value,key)=>parts.push({name:key,filename:null,contentType:'',value}));
          path=path.slice(0,query);
        }
        method='POST';
        head[0]=`${method} ${path} ${version}`;
      }else if(isForm){
        if(body)new URLSearchParams(body).forEach((value,key)=>parts.push({name:key,filename:null,contentType:'',value}));
      }else if(isJSON){
        const parsed=body.trim()?JSON.parse(body):{};
        if(!parsed||Array.isArray(parsed)||typeof parsed!=='object')throw new Error('仅支持将 JSON 对象转换为上传格式');
        for(const [key,val] of Object.entries(parsed)){
          parts.push({name:key,filename:null,contentType:'',value:typeof val==='string'?val:JSON.stringify(val)});
        }
      }else if(body){
        if(!contentType&&!/[\r\n]/.test(body)&&body.includes('=')){
          new URLSearchParams(body).forEach((value,key)=>parts.push({name:key,filename:null,contentType:'',value}));
        }else{
          parts.push({name:'file',filename:'upload.bin',contentType:contentType||'application/octet-stream',value:body});
        }
      }
      if(!parts.length||action==='body_upload_file')parts.push(defaultUploadPart());
      const built=buildMultipartBody(parts);
      body=built.body;
      head=head.filter(line=>!/^content-type\s*:/i.test(line));
      head.push('Content-Type: multipart/form-data; boundary='+built.boundary);
    }
  }else{
    const toJSON=action==='body_json';
    if(toJSON){
      if(isForm){
        const result=Object.create(null);
        new URLSearchParams(body).forEach((value,key)=>{
          if(Object.hasOwn(result,key))throw new Error('表单含重复字段，不能无损转换为 JSON');
          result[key]=value;
        });
        body=JSON.stringify(result);
      }else if(isMultipart){
        const {parts}=parseMultipartBody(contentType,body);
        if(parts.some(part=>part.filename!=null))throw new Error('multipart 包含文件字段，不能无损转换为 JSON');
        const result=Object.create(null);
        for(const part of parts){
          if(Object.hasOwn(result,part.name))throw new Error('multipart 含重复字段，不能无损转换为 JSON');
          result[part.name]=part.value;
        }
        body=JSON.stringify(result);
      }else throw new Error('仅支持将表单或 multipart 转换为 JSON');
    }else{
      if(isJSON){
        const result=JSON.parse(body);
        if(!result||Array.isArray(result)||typeof result!=='object'||Object.values(result).some(value=>typeof value!=='string'))
          throw new Error('仅支持字段值均为字符串的 JSON 对象，避免丢失类型或嵌套内容');
        body=new URLSearchParams(result).toString();
      }else if(isMultipart){
        const {parts}=parseMultipartBody(contentType,body);
        const params=new URLSearchParams();
        for(const part of parts){
          if(part.filename!=null)throw new Error('multipart 包含文件字段，不能无损转换为表单编码');
          params.append(part.name,part.value);
        }
        body=params.toString();
      }else throw new Error('仅支持将 JSON 对象或 multipart 转换为表单');
    }
    head=head.filter(line=>!/^content-type\s*:/i.test(line));
    head.push('Content-Type: '+(toJSON?'application/json':'application/x-www-form-urlencoded'));
  }
  head=head.filter(line=>!/^content-length\s*:/i.test(line));
  if(head.some(line=>/^transfer-encoding\s*:/i.test(line)))throw new Error('请先移除 Transfer-Encoding 再转换请求');
  if(body)head.push('Content-Length: '+new TextEncoder().encode(body).length);
  return head.join('\r\n')+'\r\n\r\n'+body;
}

async function runTrafficAction(action,context){
  if(action==='undo'||action==='redo'){
    if(!context.editor||!context.editor.isConnected||RPTABS[rpCur]!==context.tab)return;
    context.editor.focus();document.execCommand(action);
    rpSaveDOM();rpPersist();return;
  }
  if(['url_enc','url_dec','b64_enc','b64_dec','hex_enc','hex_dec'].includes(action)){
    if(!context.selection)return;
    const converted=trafficTransform(action,context.selection);
    return context.editor?trafficReplace(context,converted):clipText(converted);
  }
  // Clipboard reads and file pickers must run directly in the user's click gesture.
  if(action==='paste')return trafficReplace(context,await navigator.clipboard.readText());
  if(action==='file')return trafficReadFile(context);
  if(action==='cut'){await navigator.clipboard.writeText(context.selection);return trafficReplace(context,'');}
  if(action==='select'){context.editor.focus();context.editor.select();return;}
  if(action==='urlencode'){
    const text=window.prompt('输入要进行 URL 编码的文本：');
    if(text!==null)trafficReplace(context,encodeURIComponent(text));
    return;
  }
  if(['method','body_json','body_form','body_multipart','body_upload_file'].includes(action))return trafficReplace(context,trafficRewriteRequest(context.original,action),true);
  if(action==='copy'&&context.selection)return clipText(context.selection);
  if(action==='decoder'&&context.selection)return sendToDecoder(context.selection);
  if((action==='cmp_a'||action==='cmp_b')&&context.selection)return sendToComparer(action==='cmp_a'?'a':'b',context.selection);
  if(action==='save'&&context.selection)return trafficDownload(context.selection,'capx-selection.txt');
  if(action==='har')return window.capxSaveHAR?window.capxSaveHAR():(window.capxSaveExportToDisk?window.capxSaveExportToDisk({kind:'har',query:typeof hhQuery==='function'?hhQuery():''}):downloadAuthFile('/api/http/export','capx-history.har'));
  const tx=await trafficFullTx(context), raw=trafficRaw(context,tx), text=context.selection||raw;
  if(['rep','intr','turbo'].includes(action))return trafficSendRequest(action,tx);
  if(action==='cmp_a'||action==='cmp_b')return sendToComparer(action==='cmp_a'?'a':'b',context.selection||(context.row?(tx.resp_raw||tx.req_raw||''):raw));
  if(action==='decoder')return sendToDecoder(text);
  if(action==='copy')return clipText(raw);
  if(action==='copy_req')return clipText(tx.req_raw||'');
  if(action==='copy_resp')return clipText(tx.resp_raw||'');
  if(action==='pretty')return clipText(beautifyRaw2(raw));
  if(action==='url')return clipText(trafficRequestURL(tx));
  if(action==='curl'||action==='python')return clipText(buildCodeSnippet(action,tx.scheme,tx.host,tx.req_raw||''));
  if(action==='open'){
    const url=new URL(trafficRequestURL(tx));
    if(!['http:','https:'].includes(url.protocol))throw new Error('只支持 HTTP / HTTPS 网址');
    window.open(url.href,'_blank','noopener,noreferrer');return;
  }
  if(action==='save')return trafficDownload(text,'capx-'+context.side+'.http');
  if(action==='entry'){
    const exchange=context.exchange||tx;
    return trafficDownload((exchange.req_raw||'')+(exchange.resp_raw?'\r\n\r\n'+exchange.resp_raw:''),'capx-entry.http');
  }
  if(action==='md')return trafficDownload(formatTxsAsMarkdown([trafficRequest(context.exchange||tx)]),'capx-evidence.md','text/markdown;charset=utf-8');
  if(action==='scan')return scanThisTx(tx.id);
  if(action==='rule')return sendToRuleFromTx(tx.id);
  if(action==='maplocal')return prefillMapLocalFromTx(tx);
  if(action==='dnslog')return insertDNSLogIntoTx(tx.id);
  if(action==='note'){
    const note=window.prompt('输入该请求备注（留空清除）：',tx.note||'');
    if(note!==null)return setTxMeta(tx.id,tx.color||'',note);
  }
  if(action==='scope')return addHostScopeByHost(tx.host);
  if(action==='scopeonly')return onlyHostScopeByHost(tx.host);
  if(action==='exclude')return excludeHostScopeByHost(tx.host);
  if(action==='unexclude')return unexcludeHostScopeByHost(tx.host);
  if(action==='copyurls')return copyHostURLs(tx.host);
  if(action==='delhost')return deleteHostHistory(tx.host);
}

document.addEventListener('pointerdown',event=>{
  if(!event.target.closest('#ctx_menu'))closeTrafficCtxMenu();
});
// Opening an inline group changes the height after initial menu placement.
document.addEventListener('toggle',event=>{
  if(event.target.closest('#ctx_menu'))fitTrafficCtxMenu($('#ctx_menu'));
},true);
document.addEventListener('keydown',event=>{
  const menu=$('#ctx_menu');
  if(menu&&menu.style.display==='block'){
    if(event.key==='Escape'){event.preventDefault();event.stopImmediatePropagation();closeTrafficCtxMenu(true);return;}
    if(event.key==='Tab'){closeTrafficCtxMenu();return;}
    if(['ArrowDown','ArrowUp','Home','End'].includes(event.key)){
      // Chromium can report nonempty rects for descendants of closed details.
      // Those controls still cannot be focused, so exclude them explicitly.
      const items=Array.from(menu.querySelectorAll('button:not(:disabled),summary')).filter(el=>
        (el.tagName==='SUMMARY'||!el.closest('details:not([open])'))&&el.getClientRects().length);
      if(!items.length)return;
      event.preventDefault();
      const current=items.indexOf(document.activeElement), step=event.key==='ArrowUp'?-1:1;
      const next=event.key==='Home'?0:event.key==='End'?items.length-1:current<0?(step<0?items.length-1:0):(current+step+items.length)%items.length;
      items[next].focus();return;
    }
  }
  if(event.key==='ContextMenu'||(event.shiftKey&&event.key==='F10')){
    const context=trafficContextFromTarget(event.target);if(!context)return;
    event.preventDefault();const rect=context.element.getBoundingClientRect();
    showTrafficCtxMenu(rect.left+20,rect.top+20,context);
    return;
  }
  if((event.ctrlKey||event.metaKey)&&!event.altKey&&!event.shiftKey&&['r','i'].includes(event.key.toLowerCase())){
    const context=trafficMenuContext||trafficContextFromTarget(event.target);
    if(!context)return;
    event.preventDefault();event.stopImmediatePropagation();closeTrafficCtxMenu();
    runTrafficAction(event.key.toLowerCase()==='r'?'rep':'intr',context).catch(error=>alert('流量操作失败: '+(error.message||error)));
  }
},true);
window.addEventListener('resize',()=>closeTrafficCtxMenu());
window.addEventListener('blur',()=>closeTrafficCtxMenu());
window.addEventListener('capx:viewchange',()=>closeTrafficCtxMenu());
document.addEventListener('scroll',event=>{
  if(!event.target.closest||!event.target.closest('#ctx_menu'))closeTrafficCtxMenu();
},true);
