/* This workbench drives the self-hosted WMPF runtime; no WeChat client, no sandbox. */
(() => {
  'use strict';
  const panel = document.getElementById('v_wxdesk'); if (!panel) return;
  const el = name => document.getElementById('wxb_' + name);
  const DISPLAY_MODE_KEY = 'capx:wxdesk:display_mode';
  const savedDisplayMode = (() => {
    try { return localStorage.getItem(DISPLAY_MODE_KEY) === 'external' ? 'external' : 'embedded'; }
    catch (_) { return 'embedded'; }
  })();
  if (new URLSearchParams(location.search).get('wxpopout') === '1') {
    document.body.classList.add('wx-popout');
  }
  const state = {
    environment: null, auth: null, windows: [], selected: '',
    photo: '', photoWindow: '', busy: false, loading: false, shotBusy: false, epoch: 0, error: false,
    qrSession: '', qrPolling: false, rootDir: '', displayMode: savedDisplayMode, displayModeDirty: false,
    localPkgs: [], currentPkg: null
  };
  async function api(path, body) { return call('/api/wxdesk/' + path, path, body); }
  async function hook(path, body) { return call('/api/wxhook/' + path, path, body); }
  async function authApi(path, body) { return call('/api/wxhost/auth/' + path, path, body); }
  async function call(url, path, body) {
    const timeout = url === '/api/wxdesk/open' && state.environment?.preview_only ? 120000 : 45000;
    const response = await fetch(url, {cache:'no-store', signal:AbortSignal.timeout(timeout), ...(body === undefined ? {} : {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)})});
    if (path.startsWith('screenshot') && response.ok) return response.blob();
    let data;try {data=await response.json();}catch(_){throw new Error('后台未提供自研宿主接口，请更新并重启新版后台');}
    if (!response.ok) throw new Error(data.error || '请求失败：HTTP ' + response.status);
    return data;
  }
  function message(text,error=false) {el('message').textContent=text;el('message').dataset.error=String(error);el('log').textContent=new Date().toLocaleTimeString()+' '+text+'\n'+el('log').textContent.slice(0,6000);}
  function normalizeDisplayMode(mode) { return mode === 'external' ? 'external' : 'embedded'; }
  function renderDisplayMode() {
    const ext = state.displayMode === 'external';
    const embBtn = el('mode_embedded');
    const extBtn = el('mode_external');
    if (embBtn) { embBtn.classList.toggle('active', !ext); embBtn.setAttribute('aria-pressed', String(!ext)); }
    if (extBtn) { extBtn.classList.toggle('active', ext); extBtn.setAttribute('aria-pressed', String(ext)); }
    if (el('mode_badge')) el('mode_badge').textContent = ext ? '外部独立窗口' : '内置模式';
    if (el('mode_hint')) {
      el('mode_hint').textContent = ext
        ? '外部模式：小程序弹出为独立的原生桌面窗口直接操作；可随时点「置前窗口」唤回，或一键切回内置页面内模式。'
        : '内置模式：小程序画面嵌入在右侧区域内显示并操作，原生桌面窗口自动离屏收敛；运行中也可随时切换外部独立窗口。';
    }
    if (el('external_bar')) el('external_bar').classList.toggle('hidden', !ext);
    if (el('to_external')) el('to_external').textContent = ext ? '切回内置画面' : '切到外部窗口';
  }
  function controls() {
    const ready=state.environment?.available&&!state.busy&&!state.error;
    const previewOnly=Boolean(state.environment?.preview_only);
    const modeSupported=!state.environment||Boolean(state.environment.display_mode);
    el('refresh').disabled=state.busy||state.loading;el('window').disabled=state.busy;
    el('launch').disabled=previewOnly||state.busy||!state.environment?.runtime_dir;
    if (el('open')) el('open').disabled=state.busy||!state.environment?.runtime_dir;
    if (el('root_save')) el('root_save').disabled=state.busy;
    if (el('local_scan')) el('local_scan').disabled=state.busy;
    if (el('mode_embedded')) el('mode_embedded').disabled=state.busy||!modeSupported;
    if (el('mode_external')) el('mode_external').disabled=state.busy||!modeSupported;
    if (el('to_external')) el('to_external').disabled=state.busy||!modeSupported;
    if (el('back_embedded')) el('back_embedded').disabled=state.busy||!modeSupported;
    if (el('show')) el('show').disabled=previewOnly||!ready||!state.selected||!modeSupported;
    if (el('focus_external')) {
      el('focus_external').classList.toggle('hidden', previewOnly);
      el('focus_external').disabled=previewOnly||!ready||!state.selected||!modeSupported;
    }
    el('stop').disabled=state.busy||!state.selected;
    if (el('f12')) el('f12').disabled=state.busy;
    el('gate').disabled=state.busy;el('net').disabled=state.busy;
    if (el('net_stop')) el('net_stop').disabled=state.busy;
    if (el('qr_start')) el('qr_start').disabled=state.busy||state.qrPolling;
    if (el('qr_logout')) el('qr_logout').disabled=state.busy||!state.auth?.logged_in;
    el('shot').disabled=!ready||!state.selected;
    for (const name of ['input','escape','up','down']) el(name).disabled=previewOnly||!ready||!state.selected;
    if (el('click_enabled')) el('click_enabled').disabled=previewOnly;
    if (el('copy_task')) el('copy_task').disabled=previewOnly;
    el('image_button').disabled=previewOnly||!ready||!state.photo||state.photoWindow!==state.selected||!el('click_enabled').checked;
    renderDisplayMode();
  }
  function clear() {if(state.photo)URL.revokeObjectURL(state.photo);state.photo=state.photoWindow='';el('image').removeAttribute('src');el('image_button').classList.add('hidden');el('empty').classList.remove('hidden');el('size').textContent='尚未读取';}
  function hideQR() {state.qrSession='';state.qrPolling=false;if(el('qr_box'))el('qr_box').classList.add('hidden');if(el('qr_img'))el('qr_img').removeAttribute('src');}
  async function refreshAuth() {
    if (!el('auth_state')) return;
    try {
      const a = await authApi('status');
      state.auth = a;
      const badge = el('auth_state');
      const qrBtn = el('qr_start');
      if (a.logged_in && a.expired) {
        badge.textContent = '登录已过期 · ' + (a.nickname || a.openid || 'PCSDK') + '（请重新扫码）';
        badge.style.color = '#b45309';
        badge.style.borderColor = '#f59e0b';
        if (qrBtn) { qrBtn.classList.remove('sec'); qrBtn.textContent = '重新扫码登录'; }
      } else if (a.logged_in) {
        badge.textContent = '已登录 · ' + (a.nickname || a.openid || 'PCSDK');
        badge.style.color = '';
        badge.style.borderColor = '';
        if (qrBtn) { qrBtn.classList.add('sec'); qrBtn.textContent = '生成登录二维码'; }
        hideQR();
      } else {
        badge.textContent = '未登录';
        badge.style.color = '';
        badge.style.borderColor = '';
        if (qrBtn) { qrBtn.classList.remove('sec'); qrBtn.textContent = '生成登录二维码'; }
      }
    } catch (_) {
      el('auth_state').textContent = '认证状态未知';
    }
  }
  async function refreshConfig() {
    if (!el('root_dir')) return;
    try {
      const cfg = await api('config');
      state.rootDir = cfg.root_dir || '';
      const selectedWin = state.windows.find(w => w.id === state.selected);
      const cfgMode = selectedWin?.display_mode || cfg.display_mode;
      if (cfgMode && !state.displayModeDirty) {
        state.displayMode = normalizeDisplayMode(cfgMode);
        try { localStorage.setItem(DISPLAY_MODE_KEY, state.displayMode); } catch (_) {}
        renderDisplayMode();
      }
      if (!el('root_dir').value || document.activeElement !== el('root_dir')) {
        el('root_dir').value = state.rootDir;
      }
      if (el('root_preset') && Array.isArray(cfg.presets)) {
        const opts = [new Option('快捷选择隔离运行目录…', '')];
        cfg.presets.forEach(p => opts.push(new Option(p.label + ' — ' + p.path, p.path)));
        el('root_preset').replaceChildren(...opts);
      }
      if (el('local_preset') && Array.isArray(cfg.scan_presets)) {
        const opts = [new Option('快捷选择扫描目录（支持只读扫描官方微信 radium）…', '')];
        cfg.scan_presets.forEach(p => opts.push(new Option(p.label + ' — ' + p.path, p.path)));
        el('local_preset').replaceChildren(...opts);
      }
    } catch (_) {}
  }
  async function refreshPolicy() {
    if (!el('policy_bar')) return;
    try {
      const p = await call('/api/policy', 'policy');
      if (p && p.active_allowed === false) {
        el('policy_bar').classList.remove('hidden');
      } else {
        el('policy_bar').classList.add('hidden');
      }
    } catch (_) {}
  }
  async function pollQR(sessionID) {
    state.qrPolling = true;
    controls();
    try {
      for (let i = 0; i < 40; i++) {
        if (state.qrSession !== sessionID) return;
        const res = await authApi('poll', {session_id: sessionID});
        if (state.qrSession !== sessionID) return;
        if (res.status === 'scanned') {
          el('qr_hint').textContent = '已扫码，请在手机微信上点击确认登录…';
        } else if (res.status === 'confirmed' || res.logged_in) {
          hideQR();
          message('微信扫码登录成功：' + (res.nickname || res.openid || 'PCSDK') + '（login_buffer 已保存）。');
          await refresh();
          return;
        } else if (res.status === 'cancelled') {
          hideQR();
          message('扫码已取消，请重新生成二维码。', true);
          return;
        } else if (res.status === 'expired') {
          hideQR();
          message('二维码已过期，请重新生成。', true);
          return;
        }
      }
      if (state.qrSession === sessionID) {
        el('qr_hint').textContent = '轮询超时，请重新点击「生成登录二维码」。';
        state.qrPolling = false;
      }
    } catch (error) {
      if (state.qrSession === sessionID) {
        el('qr_hint').textContent = '扫码轮询出错：' + error.message;
        message('扫码登录失败：' + error.message, true);
      }
    } finally {
      state.qrPolling = false;
      controls();
    }
  }
  async function refresh() {
    const epoch=++state.epoch;state.loading=true;controls();
    try {
      const environment=await api('environment');if(epoch!==state.epoch)return;
      state.environment=environment;
      if (environment.display_mode && !state.displayModeDirty) {
        state.displayMode = normalizeDisplayMode(environment.display_mode);
        try { localStorage.setItem(DISPLAY_MODE_KEY, state.displayMode); } catch (_) {}
      }
      el('environment_state').textContent=environment.available?(environment.cdp_ready?'宿主就绪 · 小程序已回连':'零补丁宿主运行中'):'宿主未就绪';
      el('environment_note').textContent=environment.note||'';
      el('configuration').textContent=[environment.runtime_dir,environment.product,environment.mode,state.displayMode==='external'?'外部独立窗口':'内置页面内',environment.devtools_ready?'F12 已注入':'',environment.data_root?'数据目录 '+environment.data_root:''].filter(Boolean).join(' · ');
      if(!environment.available){state.windows=[];state.selected='';clear();}
      else {
        const result=await api('windows');if(epoch!==state.epoch)return;
        state.windows=Array.isArray(result.windows)?result.windows:[];
        if(result.devtools_port)el('configuration').textContent+=' · devtools '+result.devtools_port;
        if(state.selected&&!state.windows.some(w=>w.id===state.selected)){state.selected='';clear();}
        if(!state.selected&&state.windows.length===1)state.selected=state.windows[0].id;
      }
      const selectedWin=state.windows.find(w=>w.id===state.selected);
      const effectiveMode=selectedWin?.display_mode||environment.display_mode;
      if (effectiveMode && !state.displayModeDirty) {
        state.displayMode = normalizeDisplayMode(effectiveMode);
        try { localStorage.setItem(DISPLAY_MODE_KEY, state.displayMode); } catch (_) {}
        el('configuration').textContent=[environment.runtime_dir,environment.product,environment.mode,state.displayMode==='external'?'外部独立窗口':'内置页面内',environment.devtools_ready?'F12 已注入':'',environment.data_root?'数据目录 '+environment.data_root:''].filter(Boolean).join(' · ');
      }
      const options=[new Option(state.environment.available?'选择宿主实例':'请先启动宿主实例','')];
      state.windows.forEach(w=>options.push(new Option((w.title||'自研宿主')+' · pid '+w.pid+(w.connected?' · CDP已连':' · 未回连')+(w.running?'':' · 已退出'),w.id)));
      el('window').replaceChildren(...options);el('window').value=state.selected;state.error=false;
      await Promise.all([gateState(), refreshAuth(), refreshPolicy(), refreshConfig()]);
    }catch(error){if(epoch===state.epoch){state.error=true;clear();message(error.message,true);el('environment_state').textContent='连接读取失败';}}
    finally{if(epoch===state.epoch){state.loading=false;controls();}}
  }
  async function gateState() {
    try {
      const [status, gate, netSt] = await Promise.all([
        hook('status').catch(()=>null),
        hook('gate/status').catch(()=>null),
        hook('net/status').catch(()=>null)
      ]);
      const parts = [];
      if (status) {
        const pids = Array.isArray(status.injected_pids) ? status.injected_pids : [];
        parts.push('F12/CDP 已注入 PID：' + (pids.length ? pids.join('、') : '无'));
        const cap = status.capture;
        if (cap && cap.enabled) {
          const ready = Array.isArray(cap.ready_pids) ? cap.ready_pids.length : 0;
          const pending = Array.isArray(cap.pending_pids) ? cap.pending_pids.length : 0;
          parts.push('进程内直抓：运行中（就绪 ' + ready + (pending ? ' / 待就绪 ' + pending : '') + '，已重定向 ' + (cap.redirected || 0) + ' 次）');
        } else {
          parts.push('进程内直抓：未启动');
        }
      }
      if (netSt) {
        parts.push('CDP Network：' + (netSt.running ? ('运行中（' + (netSt.events || 0) + ' 条事件）') : '未启动'));
      }
      if (gate && gate.available) {
        const patched = Array.isArray(gate.patched) ? gate.patched : [];
        parts.push('兼容门禁：' + (patched.length ? patched.join('、') : '无需'));
      }
      el('gate_state').textContent = parts.length ? parts.join('；') : '未检测到调试桥接状态';
    } catch(_) {el('gate_state').textContent='调试桥接状态读取失败';}
  }
  async function run(action) {
    if(state.busy)return;
    ++state.epoch;state.loading=false;state.busy=true;controls();
    try {await action();}catch(error){message(error.message,true);}finally{state.busy=false;controls();}
  }
  async function shot(keepExisting=false) {
    const selected=state.selected;
    if (!selected) return;
    if (!keepExisting) clear();
    state.shotBusy = true;
    try {
      const blob=await api('screenshot?window_id='+encodeURIComponent(selected));
      const url=URL.createObjectURL(blob);
      const prevUrl = state.photo;
      try {
        el('image').src=url;await el('image').decode();
        if(selected!==state.selected){URL.revokeObjectURL(url);return;}
        state.photo=url;state.photoWindow=selected;
        if (prevUrl && prevUrl !== url) URL.revokeObjectURL(prevUrl);
        el('image_button').classList.remove('hidden');el('empty').classList.add('hidden');
        el('size').textContent=el('image').naturalWidth+' × '+el('image').naturalHeight;
        controls();
      }catch(error){URL.revokeObjectURL(url);throw new Error('无法显示小程序画面：'+error.message);}
    } finally {
      state.shotBusy = false;
    }
  }
  async function switchDisplayMode(mode) {
    const next = normalizeDisplayMode(mode);
    state.displayMode = next;
    state.displayModeDirty = true;
    try { localStorage.setItem(DISPLAY_MODE_KEY, next); } catch (_) {}
    renderDisplayMode();
    try {
      const body = {display_mode: next};
      if (state.selected) body.window_id = state.selected;
      const res = await api('display-mode', body);
      state.displayModeDirty = false;
      if (res.display_mode) state.displayMode = normalizeDisplayMode(res.display_mode);
      renderDisplayMode();
      const applied = Number(res.applied_windows || 0);
      if (state.displayMode === 'external') {
        message(applied > 0
          ? ('已切换为外部独立窗口模式，并置前显示 ' + applied + ' 个原生小程序窗口。')
          : '已切换为外部独立窗口模式；打开小程序后将直接以独立原生窗口运行。');
      } else {
        message(applied > 0
          ? ('已切换为内置页面内模式（已收敛 ' + applied + ' 个原生窗口），可在右侧画面直接操作。')
          : '已切换为内置页面内模式，打开小程序后将在右侧画面内显示并操作。');
        if (state.selected && (state.environment?.cdp_ready || (state.environment?.preview_only && state.windows.some(w => w.id === state.selected && w.running)))) {
          await shot(true).catch(() => {});
        }
      }
      await refresh();
    } catch (error) {
      if (String(error.message || '').includes('allow_active') || String(error.message || '').includes('403') || String(error.message || '').includes('主动')) {
        message('界面已选为「' + (next === 'external' ? '外部独立窗口' : '内置页面内') + '」，开启主动模式或打开小程序时会自动同步到后台。');
      } else {
        message('切换显示模式失败：' + error.message, true);
      }
    }
  }
  async function action(name,body={}) {
    const selected=state.selected;await api(name,{window_id:selected,...body});clear();await refresh();
    if(state.selected===selected&&!state.error&&state.displayMode==='embedded') await shot();
    message('操作已发送，请以新画面确认结果。');
  }
  async function openAppletWith(appID, entryPath) {
    const rootDir = (el('root_dir')?.value || '').trim();
    const useEnvelope = !!el('envelope')?.checked;
    const body = {app_id: appID, entry_path: entryPath || '', use_envelope: useEnvelope, display_mode: state.displayMode};
    if (rootDir) body.root_dir = rootDir;
    if (state.selected && !state.environment?.preview_only) body.window_id = state.selected;
    const res = await api('open', body);
    state.displayModeDirty = false;
    if (res.display_mode) state.displayMode = normalizeDisplayMode(res.display_mode);
    if (res.window_id) state.selected = res.window_id;
    const notes = ['小程序已下发：' + appID];
    notes.push(state.displayMode === 'external' ? '外部独立窗口' : '内置页面内');
    if (res.browser_pid) notes.push('browser_pid ' + res.browser_pid);
    if (res.root_dir) notes.push('目录 ' + res.root_dir);
    if (res.root_warning) notes.push('目录提醒(' + res.root_warning + ')');
    if (res.auth_applied) notes.push('已注入扫码登录态');
    else if (res.auth_warning) notes.push('登录提示(' + res.auth_warning + ')');
    if (res.envelope_used) notes.push('已签发 f27');
    if (res.devtools_hooked) notes.push('F12/CDP 已挂载');
    else if (res.devtools_warning) notes.push('F12 未挂载(' + res.devtools_warning + ')');
    const hasWarn = Boolean(res.auth_warning || res.root_warning);
    message(notes.join(' · '), hasWarn);
    await refresh();
  }
  function fmtSize(n) {
    if (!n) return '0 B';
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(2) + ' MB';
  }
  function renderLocalPackages(pkgs) {
    const list = el('local_list');
    if (!list) return;
    state.localPkgs = pkgs || [];
    if (el('local_count')) el('local_count').textContent = state.localPkgs.length + ' 个包';
    list.replaceChildren();
    if (state.localPkgs.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'hint';
      empty.textContent = '未在该路径发现 .wxapkg 文件；可先打开一个小程序自动落盘，或填入本机微信/任意 wxapkg 目录再扫描。';
      list.appendChild(empty);
      return;
    }
    state.localPkgs.forEach(pkg => {
      const row = document.createElement('div');
      row.style.cssText = 'display:flex;align-items:center;justify-content:space-between;gap:8px;padding:6px 8px;border:1px solid var(--border,#e5e7eb);border-radius:6px;font-size:12px';
      const info = document.createElement('div');
      info.style.cssText = 'min-width:0;flex:1';
      const title = document.createElement('div');
      title.style.cssText = 'font-weight:600;word-break:break-all';
      title.textContent = (pkg.name ? pkg.name + ' · ' : '') + (pkg.app_id || '(未知AppID)') + (pkg.version ? ' v' + pkg.version : '');
      const meta = document.createElement('div');
      meta.className = 'hint';
      meta.style.cssText = 'margin:2px 0 0;word-break:break-all';
      meta.textContent = fmtSize(pkg.size) + (pkg.encrypted ? ' · 加密' : ' · 明文') + ' · ' + pkg.mtime + ' · ' + pkg.path;
      info.append(title, meta);

      const btns = document.createElement('div');
      btns.style.cssText = 'display:flex;gap:4px;flex:0 0 auto';
      const readBtn = document.createElement('button');
      readBtn.className = 'btn sm sec';
      readBtn.textContent = '读文件';
      readBtn.onclick = () => run(() => inspectLocalPackage(pkg));
      btns.appendChild(readBtn);
      if (pkg.app_id) {
        const openBtn = document.createElement('button');
        openBtn.className = 'btn sm';
        openBtn.textContent = '打开';
        openBtn.onclick = () => run(async () => {
          if (el('appid')) el('appid').value = pkg.app_id;
          await openAppletWith(pkg.app_id, (el('entry')?.value || '').trim());
        });
        btns.appendChild(openBtn);
      }
      row.append(info, btns);
      list.appendChild(row);
    });
  }
  async function inspectLocalPackage(pkg) {
    const res = await api('local/files', {path: pkg.path, app_id: pkg.app_id || ''});
    state.currentPkg = {path: pkg.path, app_id: res.app_id || pkg.app_id || ''};
    el('local_files_box').classList.remove('hidden');
    el('local_pkg_title').textContent = (res.name || res.app_id || '包内文件') + '（' + res.count + ' 个文件）';
    el('local_pkg_meta').textContent = res.encrypted ? '已自动解密' : '明文包';
    const pagesBox = el('local_pages');
    pagesBox.replaceChildren();
    if (Array.isArray(res.pages) && res.pages.length) {
      res.pages.slice(0, 12).forEach(p => {
        const chip = document.createElement('button');
        chip.className = 'btn sm sec';
        chip.style.cssText = 'font-size:11px;padding:2px 6px';
        chip.textContent = p;
        chip.title = '点击填入页面路径';
        chip.onclick = () => { if (el('entry')) el('entry').value = p; message('已填入页面路径：' + p); };
        pagesBox.appendChild(chip);
      });
    }
    const sel = el('local_file_select');
    const opts = [new Option('选择包内文件查看源码（共 ' + res.count + ' 个）…', '')];
    (res.files || []).forEach(f => opts.push(new Option(f.name + ' (' + fmtSize(f.size) + (f.is_text ? '' : ', 二进制') + ')', f.name)));
    sel.replaceChildren(...opts);
    const defaultFile = (res.files || []).find(f => f.name === 'app-config.json') || (res.files || []).find(f => f.is_text);
    if (defaultFile) {
      sel.value = defaultFile.name;
      await readLocalMember(defaultFile.name);
    } else {
      el('local_code').textContent = '该包无文本文件可预览。';
    }
  }
  async function readLocalMember(fileName) {
    if (!state.currentPkg || !fileName) return;
    const res = await api('local/read', {path: state.currentPkg.path, app_id: state.currentPkg.app_id, file: fileName});
    if (!res.is_text) {
      el('local_code').textContent = '[' + res.file + '] 二进制文件，大小 ' + fmtSize(res.size);
      return;
    }
    el('local_code').textContent = (res.truncated ? '/* 仅显示前 512KB */\n' : '') + (res.content || '');
  }

  el('refresh').onclick=refresh;
  if (el('allow_active')) {
    el('allow_active').onclick=()=>run(async()=>{
      await call('/api/policy', 'policy', {allow_active: true});
      message('已开启主动操作模式（allow_active=true），现在可以启动宿主并打开小程序。');
      await refresh();
    });
  }
  if (el('root_preset')) {
    el('root_preset').onchange=()=>{
      if (el('root_preset').value && el('root_dir')) {
        el('root_dir').value = el('root_preset').value;
      }
    };
  }
  if (el('local_preset')) {
    el('local_preset').onchange=()=>{
      if (el('local_preset').value && el('local_dir')) {
        el('local_dir').value = el('local_preset').value;
      }
    };
  }
  if (el('root_save')) {
    el('root_save').onclick=()=>run(async()=>{
      const dir = (el('root_dir').value || '').trim();
      const res = await api('config', {root_dir: dir});
      state.rootDir = res.root_dir || '';
      el('root_dir').value = state.rootDir;
      message('小程序加载位置已更新为：' + state.rootDir + '（下次打开小程序自动生效）。');
      await refresh();
    });
  }
  if (el('local_scan')) {
    el('local_scan').onclick=()=>run(async()=>{
      const dir = (el('local_dir').value || '').trim();
      const q = dir ? ('?dir=' + encodeURIComponent(dir)) : '';
      const res = await api('local/scan' + q);
      renderLocalPackages(res.packages || []);
      message('本地扫描完成：' + res.dir + '（发现 ' + res.count + ' 个 .wxapkg）。');
    });
  }
  if (el('local_file_select')) {
    el('local_file_select').onchange=()=>{
      const f = el('local_file_select').value;
      if (f) run(() => readLocalMember(f));
    };
  }
  el('window').onchange=()=>{
    state.selected=el('window').value;
    const selectedWin=state.windows.find(w=>w.id===state.selected);
    const mode=selectedWin?.display_mode||state.environment?.display_mode;
    if (mode) state.displayMode = normalizeDisplayMode(mode);
    el('click_enabled').checked=false;
    clear();
    controls();
  };
  el('launch').onclick=()=>run(async()=>{
    const rootDir = (el('root_dir')?.value || '').trim();
    const payload = {display_mode: state.displayMode};
    if (rootDir) payload.root_dir = rootDir;
    const result = await api('launch', payload);
    state.displayModeDirty = false;
    const instance=result.instance||{};
    if(result.window_id)state.selected=result.window_id;
    message('零补丁宿主实例已启动（'+(state.displayMode==='external'?'外部独立窗口':'内置页面内')+'）：pid '+(instance.pid||'?')+' · '+(instance.verdict||'browser_init')+'。现在可输入 AppID 打开小程序。');
    await refresh();
  });
  async function showWindow() {
    if (!state.selected) throw new Error('请先选择运行中的宿主实例');
    const res = await api('show', {window_id: state.selected});
    if (state.displayMode === 'external') {
      message(res.focused
        ? ('已置前显示外部原生小程序窗口（' + (res.native_windows || 1) + ' 个窗口）。')
        : '暂未检测到原生桌面窗口，请确认已在宿主中打开小程序。');
    } else {
      await shot(true);
      message('内置小程序画面已刷新。');
    }
  }
  if (el('mode_embedded')) el('mode_embedded').onclick = () => run(() => switchDisplayMode('embedded'));
  if (el('mode_external')) el('mode_external').onclick = () => run(() => switchDisplayMode('external'));
  if (el('to_external')) el('to_external').onclick = () => run(() => switchDisplayMode(state.displayMode === 'external' ? 'embedded' : 'external'));
  if (el('back_embedded')) el('back_embedded').onclick = () => run(() => switchDisplayMode('embedded'));
  if (el('show')) el('show').onclick = () => run(showWindow);
  if (el('focus_external')) el('focus_external').onclick = () => run(showWindow);
  if (el('popout')) {
    el('popout').onclick = () => {
      const url = new URL(location.href);
      url.searchParams.set('embed', '1');
      url.searchParams.set('wxpopout', '1');
      url.hash = 'wxdesk';
      const w = window.open(url.toString(), 'capx_wxdesk_popout', 'width=540,height=880,resizable=yes,scrollbars=yes');
      if (!w) message('浏览器拦截了独立弹窗，请允许当前站点弹出窗口。', true);
      else message('已打开独立测试控制窗口。');
    };
  }
  if (el('open')) {
    el('open').onclick=()=>run(async()=>{
      const appID=(el('appid').value||'').trim();
      if(!appID) throw new Error('请输入小程序 AppID（例如 wx068f5f3aec8ed833）');
      await openAppletWith(appID, (el('entry').value||'').trim());
    });
  }
  el('stop').onclick=()=>run(async()=>{await api('stop',{window_id:state.selected});message('实例已停止。');state.selected='';clear();await refresh();});
  if (el('qr_start')) {
    el('qr_start').onclick=()=>run(async()=>{
      const res=await authApi('qr',{});
      state.qrSession=res.session_id;
      el('qr_img').src=res.image_data_uri;
      el('qr_hint').textContent='请使用手机微信扫码并在手机上确认授权…';
      el('qr_box').classList.remove('hidden');
      message('二维码已生成（session '+res.session_id.slice(0,8)+'），等待手机扫码确认…');
      pollQR(res.session_id);
    });
  }
  if (el('qr_logout')) {
    el('qr_logout').onclick=()=>run(async()=>{
      await authApi('logout',{});
      hideQR();
      message('已退出登录并清除本地凭据。');
      await refresh();
    });
  }
  if (el('f12')) {
    el('f12').onclick=()=>run(async()=>{
      const target=state.windows.find(w=>w.id===state.selected)||state.windows.find(w=>w.running);
      const pid=target?target.pid:0;
      const [en, br] = await Promise.all([
        hook('enable', pid?{pid}:{}),
        hook('cdp/start', {}).catch(()=>null)
      ]);
      message('F12/CDP 已启用：pid '+(en.pid||pid||'?')+'（v'+(en.version||'?')+'）'+(br?' · 桥接 127.0.0.1:9421 已启动':''));
      await gateState();
    });
  }
  el('gate').onclick=()=>run(async()=>{const windows=state.windows;const target=windows.find(w=>w.id===state.selected)||windows.find(w=>w.running);if(!target)throw new Error('没有运行中的宿主实例，请先启动实例');const result=await hook('gate/enable',{pid:target.pid});message('门禁已放行：pid '+(result.pid||'?')+'（session '+(result.session||'-')+'）。');await gateState();});
  el('net').onclick=()=>run(async()=>{
    const notes = [];
    let capErr = null, cdpErr = null;
    try {
      const cap = await hook('capture/start', {watch: true, upstream_proxy: 'auto'});
      const mode = cap.mode || 'direct';
      const pids = (cap.capture && Array.isArray(cap.capture.pids)) ? cap.capture.pids.length : 0;
      notes.push('进程内直抓已启动（' + mode + '，已监测 ' + pids + ' 个进程' + (cap.upstream_proxy ? '，上游 ' + cap.upstream_proxy : '') + '）');
    } catch (e) {
      capErr = e;
    }
    try {
      const net = await hook('net/start', {});
      const doms = Object.keys(net.domains || {});
      notes.push('CDP Network 域已启用' + (doms.length ? '（' + doms.join('、') + '）' : ''));
    } catch (e) {
      cdpErr = e;
    }
    if (!notes.length) {
      throw new Error('抓包启动失败：' + (capErr ? capErr.message : '') + (cdpErr ? '；' + cdpErr.message : ''));
    }
    if (capErr) notes.push('直抓未启用(' + capErr.message + ')');
    if (cdpErr) notes.push('CDP 未启用(' + cdpErr.message + ')');
    notes.push('流量会写入「代理与流量 → HTTP 历史」，请在小程序内触发新请求或重开小程序');
    message(notes.join('；'));
    await gateState();
  });
  if (el('net_stop')) {
    el('net_stop').onclick=()=>run(async()=>{
      await Promise.all([
        hook('capture/stop', {}).catch(()=>null),
        hook('net/stop', {}).catch(()=>null)
      ]);
      message('抓包已停止（进程内直抓与 CDP Network 域均已关闭）。');
      await gateState();
    });
  }
  el('shot').onclick=()=>run(async()=>{await shot();message('画面已更新。');});
  el('input').onclick=()=>run(async()=>{const value=el('text').value;if(!value)throw new Error('请输入内容');await action('input',{value});el('text').value='';});
  el('escape').onclick=()=>run(()=>action('key',{key:'ESC'}));
  el('up').onclick=()=>run(()=>action('scroll',{delta:360}));el('down').onclick=()=>run(()=>action('scroll',{delta:-360}));
  el('click_enabled').onchange=controls;
  el('image_button').onclick=event=>{if(el('image_button').disabled||event.detail===0)return;const image=el('image'),box=image.getBoundingClientRect();
    const width=image.naturalWidth,height=image.naturalHeight,x=Math.floor((event.clientX-box.left)*width/box.width),y=Math.floor((event.clientY-box.top)*height/box.height);
    if(x<0||y<0||x>=width||y>=height)return;run(()=>action('tap',{x,y,width,height}));};
  el('copy_task').onclick=()=>run(async()=>{await navigator.clipboard.writeText('使用 capx_wxdesk_environment 确认自研零补丁 WMPF 宿主与登录态就绪（未登录时用 capx_wxhost_auth_qr + capx_wxhost_auth_poll 引导扫码）。可用 capx_wxdesk_config_set 设置加载位置，用 capx_wxdesk_local_scan / local_files / local_read 扫描并读取本地 .wxapkg 源码。再用 capx_wxdesk_open 传入目标小程序 app_id 启动零补丁 broker、挂载 25819 F12/CDP 并打开小程序。用 capx_wxdesk_windows 确认 connected=true 后，用 capx_wxdesk_screenshot 截图并用 tap/input/scroll 操作。仅操作自研宿主，不启动微信客户端。');message('任务已复制，粘贴给已配置 capx-mcp 的 AI 客户端后指定目标小程序。');});
  window.addEventListener('capx:viewchange',event=>{if(event.detail.view==='wxdesk'&&!state.busy)refresh();});
  setInterval(()=>{if(panel.classList.contains('active')&&!document.hidden&&!state.loading&&!state.busy)refresh();},5000);
  setInterval(()=>{
    const hostSub = document.getElementById('wx_sub_host');
    if (state.displayMode !== 'embedded' || !el('auto_shot')?.checked) return;
    if (!panel.classList.contains('active') || (hostSub && !hostSub.classList.contains('active')) || document.hidden) return;
    const canShot = Boolean(state.environment?.cdp_ready) || (Boolean(state.environment?.preview_only) && state.windows.some(w => w.id === state.selected && w.running));
    if (state.busy || state.loading || state.shotBusy || !state.selected || !canShot) return;
    shot(true).catch(() => {});
  }, 1800);
  renderDisplayMode();
  window.addEventListener('pagehide',()=>{clear();hideQR();});if(panel.classList.contains('active'))refresh();

  // Mobile Mini-Program & Official Account capture controller
  const mpEl = id => document.getElementById('wxmp_' + id);
  let mpTxCache = [];
  let mpLanData = null;
  let mpDevices = [];
  function mpMsg(text, isErr=false) {
    if (!mpEl('msg')) return;
    mpEl('msg').textContent = text;
    mpEl('msg').dataset.error = String(isErr);
  }
  function hdrGet(tx, name) {
    const h = (tx && tx.req_hdr) || {};
    const target = name.toLowerCase();
    for (const k of Object.keys(h)) {
      if (k.toLowerCase() === target) return String(h[k] || '');
    }
    return '';
  }
  function parseMiniAppMeta(tx) {
    if (!tx) return null;
    const ref = hdrGet(tx, 'referer');
    const ua = hdrGet(tx, 'user-agent');
    const url = String(tx.url || tx.path || '');
    let appId = '', version = '';
    const mRef = ref.match(/servicewechat\.com\/(wx[0-9a-fA-F]{15,17})\/([^/?#]+)/i);
    if (mRef) { appId = mRef[1]; version = mRef[2]; }
    if (!appId) {
      const mUA = ua.match(/miniProgram\/(wx[0-9a-fA-F]{15,17})/i);
      if (mUA) appId = mUA[1];
    }
    if (!appId) {
      const mUrl = url.match(/servicewechat\.com\/(wx[0-9a-fA-F]{15,17})\/([^/?#]+)/i);
      if (mUrl) { appId = mUrl[1]; version = mUrl[2]; }
    }
    const lowUA = ua.toLowerCase();
    const isMini = Boolean(appId || lowUA.includes('miniprogram') || ref.toLowerCase().includes('servicewechat.com'));
    if (!isMini) return null;
    let platform = '未知';
    if (lowUA.includes('iphone') || lowUA.includes('ipad') || lowUA.includes('miniprogramenv/ios')) platform = 'iOS';
    else if (lowUA.includes('android') || lowUA.includes('miniprogramenv/android')) platform = 'Android';
    else if (lowUA.includes('windows') || lowUA.includes('wmpf')) platform = 'Windows';
    else if (lowUA.includes('mac os') || lowUA.includes('macintosh')) platform = 'macOS';
    return {appId, version, platform};
  }
  function isMobileUA(tx) {
    const ua = hdrGet(tx, 'user-agent').toLowerCase();
    return ua.includes('iphone') || ua.includes('ipad') || ua.includes('android') || ua.includes('miniprogramenv/android') || ua.includes('miniprogramenv/ios');
  }
  function isWeChatOfficialTx(tx) {
    if (!tx) return false;
    const host = String(tx.host || '').toLowerCase();
    const url = String(tx.url || tx.path || '').toLowerCase();
    const ua = hdrGet(tx, 'user-agent').toLowerCase();
    const ref = hdrGet(tx, 'referer').toLowerCase();
    if (host.includes('mp.weixin.qq.com') || host.includes('open.weixin.qq.com')) return true;
    if (ref.includes('mp.weixin.qq.com') || ref.includes('open.weixin.qq.com')) return true;
    if (url.includes('__biz=') || url.includes('pass_ticket=') || url.includes('oauth2/authorize')) return true;
    if (ua.includes('micromessenger/') && !ref.includes('servicewechat.com') && !ua.includes('miniprogram')) return true;
    return false;
  }
  function extractOfficialTokens(txs) {
    const found = [];
    const seen = new Set();
    const add = (key, val, host) => {
      if (!val) return;
      const k = key + '=' + val;
      if (seen.has(k)) return;
      seen.add(k);
      found.push({key, val, host});
    };
    const keys = ['__biz', 'uin', 'key', 'pass_ticket', 'appmsg_token', 'appid', 'redirect_uri'];
    txs.forEach(tx => {
      const rawURL = String(tx.url || '');
      try {
        const u = new URL(rawURL);
        keys.forEach(k => {
          const v = u.searchParams.get(k);
          if (v) add(k, v, tx.host || '');
        });
      } catch (_) {}
      const ck = hdrGet(tx, 'cookie');
      if (ck && String(tx.host || '').includes('weixin.qq.com')) {
        ['wap_sid2', 'wxuin', 'pass_ticket', 'appmsg_token'].forEach(ckName => {
          const m = ck.match(new RegExp('(?:^|;\\s*)' + ckName + '=([^;]+)'));
          if (m && m[1]) add('cookie:' + ckName, m[1], tx.host || '');
        });
      }
    });
    return found;
  }
  function renderDiscoveredMiniApps(txs) {
    const box = mpEl('miniapps');
    const apps = new Map();
    txs.forEach(tx => {
      const meta = parseMiniAppMeta(tx);
      if (!meta || !meta.appId) return;
      let rec = apps.get(meta.appId);
      if (!rec) {
        rec = {appId: meta.appId, version: meta.version, platforms: new Set(), hosts: new Set(), count: 0};
        apps.set(meta.appId, rec);
      }
      rec.count++;
      if (!rec.version && meta.version) rec.version = meta.version;
      if (meta.platform) rec.platforms.add(meta.platform);
      if (tx.host) rec.hosts.add(tx.host);
    });
    if (mpEl('app_count')) mpEl('app_count').textContent = apps.size + ' 个小程序';
    if (!box) return;
    box.replaceChildren();
    if (!apps.size) {
      const span = document.createElement('span');
      span.className = 'hint';
      span.textContent = '尚未在已抓流量中发现小程序（手机或本机打开任意小程序触发请求后，会自动从 Referer: servicewechat.com/<AppID> 提取）。';
      box.appendChild(span);
      return;
    }
    [...apps.values()].sort((a, b) => b.count - a.count).forEach(rec => {
      const card = document.createElement('div');
      card.style.cssText = 'border:1px solid var(--line);border-radius:8px;padding:8px 10px;background:var(--panel2);min-width:250px;flex:1 1 280px;max-width:420px;font-size:12px';
      const head = document.createElement('div');
      head.style.cssText = 'display:flex;align-items:center;justify-content:space-between;gap:6px;margin-bottom:4px';
      const idEl = document.createElement('strong');
      idEl.style.fontFamily = 'var(--mono)';
      idEl.textContent = rec.appId + (rec.version ? (' · v' + rec.version) : '');
      const tag = document.createElement('span');
      tag.className = 'tag';
      tag.textContent = [...rec.platforms].join('/') + ' · ' + rec.count + ' 条';
      head.append(idEl, tag);

      const hosts = document.createElement('div');
      hosts.className = 'hint';
      hosts.style.cssText = 'margin:0 0 6px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap';
      const hostList = [...rec.hosts];
      hosts.textContent = '涉及域名（' + hostList.length + '）：' + hostList.slice(0, 4).join(', ');
      hosts.title = hostList.join('\n');

      const acts = document.createElement('div');
      acts.style.cssText = 'display:flex;gap:6px;flex-wrap:wrap';
      const filtBtn = document.createElement('button');
      filtBtn.className = 'btn sm sec';
      filtBtn.textContent = '只看它的包';
      filtBtn.onclick = () => {
        if (mpEl('mode')) mpEl('mode').value = 'miniapp';
        if (mpEl('filter')) mpEl('filter').value = rec.appId;
        renderMPTable();
      };
      const sendBtn = document.createElement('button');
      sendBtn.className = 'btn sm';
      sendBtn.textContent = '发到自研宿主';
      sendBtn.onclick = () => {
        if (el('appid')) el('appid').value = rec.appId;
        const hostTab = document.querySelector('.subtabs[data-group="wxdesk"] button[data-s="host"]');
        if (hostTab) hostTab.click();
        message('已从手机抓包提取 AppID：' + rec.appId + '，点「打开小程序」即可在自研宿主运行。');
      };
      const copyBtn = document.createElement('button');
      copyBtn.className = 'btn sm sec';
      copyBtn.textContent = '复制 AppID';
      copyBtn.onclick = async () => {
        try { await navigator.clipboard.writeText(rec.appId); mpMsg('已复制 AppID：' + rec.appId); }
        catch (_) { window.prompt('复制 AppID:', rec.appId); }
      };
      acts.append(filtBtn, sendBtn, copyBtn);
      card.append(head, hosts, acts);
      box.appendChild(card);
    });
  }
  function renderMPTokens(tokens) {
    const box = mpEl('tokens');
    if (mpEl('token_count')) mpEl('token_count').textContent = tokens.length + ' 项';
    if (!box) return;
    box.replaceChildren();
    if (!tokens.length) {
      box.className = 'hint';
      box.textContent = '尚未在 HTTP 历史中发现 __biz / uin / key / pass_ticket / OAuth appid；在手机微信点开小程序或公众号菜单后刷新即可提取。';
      return;
    }
    box.className = '';
    box.style.cssText = 'display:flex;flex-wrap:wrap;gap:6px';
    tokens.slice(0, 30).forEach(item => {
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'btn sm sec';
      chip.style.cssText = 'font-family:var(--mono);font-size:11px;max-width:100%;overflow:hidden;text-overflow:ellipsis';
      chip.textContent = item.key + '=' + (item.val.length > 36 ? item.val.slice(0, 36) + '…' : item.val);
      chip.title = item.host + ' · 点击复制完整值：\n' + item.val;
      chip.onclick = async () => {
        try { await navigator.clipboard.writeText(item.val); mpMsg('已复制 ' + item.key + ' 到剪贴板。'); }
        catch (_) { window.prompt('复制 ' + item.key + ':', item.val); }
      };
      box.appendChild(chip);
    });
  }
  function renderMPTable() {
    const tbody = mpEl('rows');
    if (!tbody) return;
    renderDiscoveredMiniApps(mpTxCache);
    const mode = mpEl('mode') ? mpEl('mode').value : 'all_wx';
    const q = (mpEl('filter')?.value || '').trim().toLowerCase();
    const rows = mpTxCache.filter(tx => {
      const mini = parseMiniAppMeta(tx);
      const off = isWeChatOfficialTx(tx);
      if (mode === 'miniapp' && !mini) return false;
      if (mode === 'official' && !off) return false;
      if (mode === 'mobile_wx' && (!isMobileUA(tx) || (!mini && !off))) return false;
      if (mode === 'all_wx' && !mini && !off) return false;
      if (!q) return true;
      const hay = [mini?.appId || '', mini?.platform || '', tx.host || '', tx.path || '', tx.url || '', hdrGet(tx, 'referer')].join(' ').toLowerCase();
      return hay.includes(q);
    });
    if (mpEl('tx_count')) mpEl('tx_count').textContent = rows.length + ' 条';
    renderMPTokens(extractOfficialTokens(rows.length ? rows : mpTxCache));
    tbody.replaceChildren();
    if (!rows.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 7; td.className = 'empty';
      td.textContent = '暂无匹配流量；请开启上方 Wi-Fi 代理或 ADB 抓包后在手机微信打开目标小程序 / 公众号，或将左侧筛选切到「全部 HTTP 历史」';
      tr.appendChild(td); tbody.appendChild(tr);
      return;
    }
    rows.slice(0, 150).forEach(tx => {
      const tr = document.createElement('tr');
      const mini = parseMiniAppMeta(tx);
      const srcLabel = mini
        ? ((mini.appId || '小程序') + ' [' + mini.platform + ']')
        : (isWeChatOfficialTx(tx) ? ('公众号/H5' + (isMobileUA(tx) ? ' [手机]' : '')) : 'HTTP');
      const cells = [
        String(tx.id || ''),
        srcLabel,
        tx.method || 'GET',
        String(tx.status || ''),
        tx.host || '',
        tx.path || tx.url || ''
      ];
      cells.forEach((text, idx) => {
        const td = document.createElement('td');
        td.textContent = text;
        td.title = text;
        if (idx === 1 && mini) td.style.fontFamily = 'var(--mono)';
        tr.appendChild(td);
      });
      const tdAct = document.createElement('td');
      tdAct.style.cssText = 'display:flex;gap:4px';
      const repBtn = document.createElement('button');
      repBtn.className = 'btn sm sec';
      repBtn.textContent = '重放';
      repBtn.onclick = () => { if (typeof window.toRepeater === 'function') window.toRepeater(tx.id); };
      const itrBtn = document.createElement('button');
      itrBtn.className = 'btn sm sec';
      itrBtn.textContent = 'Intruder';
      itrBtn.onclick = () => { if (typeof window.sendToIntruder === 'function') window.sendToIntruder(tx.id); };
      tdAct.append(repBtn, itrBtn);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }
  function renderMobileControls() {
    const lanOn = !!(mpLanData && mpLanData.running);
    if (mpEl('lan_tag')) mpEl('lan_tag').textContent = lanOn ? ('运行中 ' + mpLanData.addr) : '未开启';
    if (mpEl('lan_start')) mpEl('lan_start').disabled = lanOn || !mpLanData?.available;
    if (mpEl('lan_stop')) mpEl('lan_stop').disabled = !lanOn;
    const onlineDevs = mpDevices.filter(d => d.state === 'device');
    const hasDev = onlineDevs.length > 0 && Boolean(mpEl('adb_dev')?.value);
    if (mpEl('adb_tag')) mpEl('adb_tag').textContent = onlineDevs.length ? ('在线 ' + onlineDevs.length + ' 台') : '无在线设备';
    ['adb_start', 'adb_stop', 'adb_ca', 'adb_wx'].forEach(k => { if (mpEl(k)) mpEl(k).disabled = !hasDev; });
  }
  async function refreshMP(silent=false) {
    if (!mpEl('rows')) return;
    try {
      const [lan, devs, txs] = await Promise.all([
        call('/api/proxy/lan', 'proxy/lan').catch(() => null),
        call('/api/mobile/devices', 'mobile/devices').catch(() => null),
        call('/api/http?limit=400', 'http').catch(() => [])
      ]);
      mpLanData = lan;
      if (lan && mpEl('lan_host')) {
        const sel = mpEl('lan_host');
        const prev = sel.value;
        const addrs = Array.isArray(lan.addresses) ? lan.addresses : [];
        const opts = addrs.length ? addrs.map(a => new Option(a.host + ' · ' + a.interface, a.host)) : [new Option('未检测到局域网 IPv4', '')];
        sel.replaceChildren(...opts);
        if (lan.running && lan.addr) {
          const m = /^([^:]+):(\d+)$/.exec(lan.addr);
          if (m) { sel.value = m[1]; if (mpEl('lan_port')) mpEl('lan_port').value = m[2]; }
          if (mpEl('lan_clients') && Array.isArray(lan.allowed_clients) && document.activeElement !== mpEl('lan_clients')) {
            mpEl('lan_clients').value = lan.allowed_clients.join(', ');
          }
        } else if (prev && addrs.some(a => a.host === prev)) {
          sel.value = prev;
        }
      }
      mpDevices = (devs && Array.isArray(devs.devices)) ? devs.devices : [];
      if (mpEl('adb_dev')) {
        const sel = mpEl('adb_dev');
        const prev = sel.value;
        const online = mpDevices.filter(d => d.state === 'device');
        const opts = online.length ? online.map(d => new Option((d.model || d.serial) + ' (' + d.serial + ')', d.serial)) : [new Option('暂无在线 ADB 设备 / 模拟器', '')];
        sel.replaceChildren(...opts);
        if (prev && online.some(d => d.serial === prev)) sel.value = prev;
      }
      renderMobileControls();
      const lanOn = !!(lan && lan.running);
      const onlineDevs = mpDevices.filter(d => d.state === 'device');
      if (mpEl('link_tag')) mpEl('link_tag').textContent = (lanOn || onlineDevs.length) ? '手机链路就绪' : '待连接手机/模拟器';
      if (!silent) {
        const notes = [];
        if (lanOn) notes.push('Wi-Fi 代理 ' + lan.addr + ' 运行中');
        if (onlineDevs.length) notes.push('ADB 在线 ' + onlineDevs.length + ' 台');
        mpMsg(notes.length
          ? ('已就绪：' + notes.join(' · ') + '。在手机微信点开任意小程序或公众号菜单，流量与 AppID 会自动出现在下方。')
          : '请先开启上方「方式 A：Wi-Fi 代理」（iPhone / Android 通用）或连接 Android 模拟器 / USB 手机走「方式 B」。');
      }
      mpTxCache = Array.isArray(txs) ? txs : [];
      renderMPTable();
    } catch (e) {
      if (!silent) mpMsg('读取手机抓包状态失败：' + e.message, true);
    }
  }
  if (mpEl('lan_start')) {
    mpEl('lan_start').onclick = async () => {
      try {
        const host = mpEl('lan_host')?.value || '';
        const port = Number(mpEl('lan_port')?.value || 18080);
        const clients = (mpEl('lan_clients')?.value || '').split(/[,;\s]+/).filter(Boolean);
        if (!host) throw new Error('请先选择电脑局域网 IP');
        if (!clients.length) throw new Error('请填写允许连接的手机 IP（在手机 Wi-Fi 详情页查看）');
        await call('/api/proxy/lan/start', 'proxy/lan/start', {host, port, allowed_clients: clients});
        mpMsg('Wi-Fi 代理已开启：请在手机 Wi-Fi 手动代理填 ' + host + ':' + port + '，安装并信任 CA 后打开微信程序/公众号。');
        await refreshMP(true);
      } catch (e) { mpMsg('开启 Wi-Fi 代理失败：' + e.message, true); }
    };
  }
  if (mpEl('lan_stop')) {
    mpEl('lan_stop').onclick = async () => {
      try {
        await call('/api/proxy/lan/stop', 'proxy/lan/stop', {});
        mpMsg('Wi-Fi 代理已关闭，请在手机 Wi-Fi 设置里关闭手动代理。');
        await refreshMP(true);
      } catch (e) { mpMsg('关闭 Wi-Fi 代理失败：' + e.message, true); }
    };
  }
  function selectedADBSerial() { return (mpEl('adb_dev')?.value || '').trim(); }
  if (mpEl('adb_refresh')) mpEl('adb_refresh').onclick = () => refreshMP(false);
  if (mpEl('adb_dev')) mpEl('adb_dev').onchange = renderMobileControls;
  if (mpEl('adb_start')) {
    mpEl('adb_start').onclick = async () => {
      try {
        const s = selectedADBSerial();
        if (!s) throw new Error('未选择 ADB 设备');
        let pst = await call('/api/proxy/status', 'proxy/status');
        if (!pst || !pst.running) {
          pst = await call('/api/proxy/start', 'proxy/start', {addr: (pst && pst.addr) || '127.0.0.1:18080'});
        }
        const res = await call('/api/mobile/capture/start?serial=' + encodeURIComponent(s), 'mobile/capture/start', {});
        const addr = (res && res.proxy_addr) || (pst && pst.addr) || '127.0.0.1:18080';
        mpMsg('ADB 抓包已开启（' + s + ' → ' + addr + '），现在可在手机/模拟器微信里打开目标小程序。');
        await refreshMP(true);
      } catch (e) { mpMsg('开启 ADB 抓包失败：' + e.message, true); }
    };
  }
  if (mpEl('adb_stop')) {
    mpEl('adb_stop').onclick = async () => {
      try {
        const s = selectedADBSerial();
        if (!s) throw new Error('未选择 ADB 设备');
        await call('/api/mobile/capture/stop?serial=' + encodeURIComponent(s), 'mobile/capture/stop', {});
        mpMsg('已停止 ADB 抓包并恢复手机代理设置。');
        await refreshMP(true);
      } catch (e) { mpMsg('停止 ADB 抓包失败：' + e.message, true); }
    };
  }
  if (mpEl('adb_ca')) {
    mpEl('adb_ca').onclick = async () => {
      try {
        const s = selectedADBSerial();
        if (!s) throw new Error('未选择 ADB 设备');
        await call('/api/mobile/ca?serial=' + encodeURIComponent(s), 'mobile/ca', {});
        mpMsg('已推送 CA 证书到设备 ' + s + '（Download/capx-ca.crt），请在手机上确认安装。');
      } catch (e) { mpMsg('推送 CA 失败：' + e.message, true); }
    };
  }
  if (mpEl('adb_wx')) {
    mpEl('adb_wx').onclick = async () => {
      try {
        const s = selectedADBSerial();
        if (!s) throw new Error('未选择 ADB 设备');
        await call('/api/mobile/launch?serial=' + encodeURIComponent(s), 'mobile/launch', {package: 'com.tencent.mm'});
        mpMsg('已向设备 ' + s + ' 发送启动微信指令（com.tencent.mm）。');
      } catch (e) { mpMsg('启动手机微信失败：' + e.message, true); }
    };
  }
  if (mpEl('refresh')) mpEl('refresh').onclick = () => refreshMP(false);
  if (mpEl('mode')) mpEl('mode').addEventListener('change', renderMPTable);
  if (mpEl('filter')) mpEl('filter').addEventListener('input', renderMPTable);
  if (mpEl('filter_clear')) mpEl('filter_clear').onclick = () => { if (mpEl('filter')) mpEl('filter').value = ''; renderMPTable(); };
  window.addEventListener('capx:wxmp-activate', () => refreshMP(false));
  setInterval(() => {
    const sub = document.getElementById('wx_sub_mp');
    if (panel.classList.contains('active') && sub && sub.classList.contains('active') && !document.hidden && mpEl('auto')?.checked) {
      refreshMP(true);
    }
  }, 3000);
})();
