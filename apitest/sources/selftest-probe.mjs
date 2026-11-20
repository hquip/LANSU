#!/usr/bin/env node
/**
 * probeEndpoints 功能自测 —— 起本地 http 靶 + 走 MCP 协议调用 probeEndpoints。
 * 验证：并发探测 / 软404校准 / 命中(200/403) / 重定向捕获(302+Location) / 假命中过滤 /
 *       【可逆纪律】删改类接口(delete/update/...)标 deferred 且绝不发出请求，
 *       新增类接口(create/...)放行正常 GET 探测(靶实际收到)。
 * 用法: node selftest-probe.mjs   通过 exit 0，失败 exit 非 0。
 * 只打本机 127.0.0.1 自造靶，零外部副作用。
 */
import http from 'node:http';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const __dirname = dirname(fileURLToPath(import.meta.url));

// 1) 本地靶：几条真实路由 + 其它一律"软404"(200 + 固定页)。seen[] 记录靶实际收到的路径，用来证明删改接口从未被发出、而新增接口被放行探测。
const SOFT = '<html><body>page not found (spa fallback) — nothing here at all</body></html>';
const seen = [];
const srv = http.createServer((req, res) => {
  const u = req.url.split('?')[0];
  seen.push(u);
  if (u === '/api/users')   { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"users":[{"id":1},{"id":2},{"id":3},{"id":4},{"id":5}]}'); }
  if (u === '/admin/panel') { res.writeHead(403); return res.end('forbidden'); }
  if (u === '/go')          { res.writeHead(302, { location: '/login' }); return res.end(''); }
  res.writeHead(200, { 'content-type': 'text/html' }); res.end(SOFT); // 软404：任意未知路径都返 200+固定页
});

await new Promise(r => srv.listen(0, '127.0.0.1', r));
const base = `http://127.0.0.1:${srv.address().port}`;

// 2) 起 MCP，握手后 call probeEndpoints
const p = spawn(process.execPath, [join(__dirname, 'server.js')], { cwd: __dirname });
let buf = '', err = '';
const send = o => p.stdin.write(JSON.stringify(o) + '\n');
const done = (code, msg) => { if (msg) console.log(msg); try { p.kill(); } catch {} try { srv.close(); } catch {} process.exit(code); };

p.stderr.on('data', d => { err += d.toString(); });
p.on('error', e => done(1, 'SPAWN_ERR ' + e.message));

p.stdout.on('data', d => {
  buf += d.toString();
  for (const line of buf.split('\n')) {
    if (!line.trim()) continue;
    let o; try { o = JSON.parse(line); } catch { continue; }
    if (o.id !== 2) continue;
    // 兼容 CallTool 的 content[].text 包装 / 直接对象
    let out = o.result;
    try { if (out && out.content && out.content[0] && out.content[0].text) out = JSON.parse(out.content[0].text); } catch {}
    if (!out || !Array.isArray(out.results)) return done(3, 'BAD_RESULT ' + JSON.stringify(o.result).slice(0, 400));
    const by = {}; for (const r of out.results) by[r.path] = r;
    const checks = [
      ['/api/users hit 200',           by['/api/users'] && by['/api/users'].hit === true && by['/api/users'].status === 200],
      ['/admin/panel hit 403',         by['/admin/panel'] && by['/admin/panel'].hit === true && by['/admin/panel'].status === 403],
      ['/go 302 + redirect',           by['/go'] && by['/go'].status === 302 && by['/go'].redirect === '/login' && by['/go'].hit === true],
      ['/nope-aaa soft404 filtered',   by['/nope-aaa'] && by['/nope-aaa'].hit === false && by['/nope-aaa'].soft404 === true],
      ['/nope-bbb soft404 filtered',   by['/nope-bbb'] && by['/nope-bbb'].hit === false && by['/nope-bbb'].soft404 === true],
      ['delete deferred (not probed)', by['/api/order/delete'] && by['/api/order/delete'].deferred === 'destructive-endpoint' && by['/api/order/delete'].hit === false],
      ['delete NEVER sent to target',  !seen.includes('/api/order/delete')],
      ['create WAS probed (allowed)',  seen.includes('/api/user/create') && !by['/api/user/create'].deferred],
      ['create soft404 filtered',      by['/api/user/create'] && by['/api/user/create'].hit === false && by['/api/user/create'].soft404 === true],
      ['hits == 3',                    out.hits === 3],
      ['deferred == 1',                out.deferred === 1],
    ];
    const failed = checks.filter(c => !c[1]).map(c => c[0]);
    console.log('PROBE_RESULT hits=' + out.hits + ' deferred=' + out.deferred + ' total=' + out.total + ' soft404Baseline=' + JSON.stringify(out.soft404Baseline));
    console.log('SEEN_BY_TARGET=' + JSON.stringify(seen));
    console.log(JSON.stringify(out.results.map(r => ({ p: r.path, s: r.status, hit: r.hit, soft: r.soft404 || false, defer: r.deferred || '', rd: r.redirect || '' }))));
    if (failed.length) return done(4, 'FAIL: ' + failed.join(' | '));
    return done(0, 'PASS all ' + checks.length + ' checks');
  }
});

send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'probe-selftest', version: '1.0' } } });
send({ jsonrpc: '2.0', method: 'notifications/initialized' });
send({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'probeEndpoints', arguments: {
  baseUrl: base,
  paths: ['/api/users', '/admin/panel', '/go', '/nope-aaa', '/nope-bbb', '/api/order/delete', '/api/user/create'],
  concurrency: 3,
  rateLimit: 0,
  calibrate: true
} } });

setTimeout(() => done(2, 'TIMEOUT stderr=' + err.slice(0, 400)), 15000);
