#!/usr/bin/env node
/**
 * apitest_MCP selftest —— MCP 握手 + tools/list 冒烟
 * 用法: node selftest.mjs
 * 通过: 打印 TOOLS_COUNT=N(>0) 并验证 RCE 离线工具；失败 exit 非 0
 * 只做 initialize + tools/list + 两个 analysis-only 工具调用，不调用任何 fuzz/DB/网络工具，零副作用。
 */
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const __dirname = dirname(fileURLToPath(import.meta.url));
const server = join(__dirname, 'server.js');
const p = spawn(process.execPath, [server], { cwd: __dirname });

let buf = '', err = '', toolsChecked = false;
p.stdout.on('data', d => {
  buf += d.toString();
  const lines = buf.split('\n');
  buf = lines.pop() || '';
  for (const line of lines) {
    if (!line.trim()) continue;
    let o; try { o = JSON.parse(line); } catch { continue; }
    if (o.id === 2 && o.result && o.result.tools) {
      const names = o.result.tools.map(t => t.name);
      console.log('TOOLS_COUNT=' + names.length);
      console.log(names.join(', '));
      const required = ['executionSurfaceInventory', 'safeExecProbePlan'];
      if (!required.every(n => names.includes(n))) {
        console.log('SAFE_RCE_SELFTEST=FAIL missing tool');
        p.kill();
        process.exit(4);
      }
      toolsChecked = true;
      send({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: {
        name: 'executionSurfaceInventory',
        arguments: { requests: [{ method: 'POST', url: 'https://owned.test/preview?template=x', body: 'jdbc:mysql://owned.test/db' }], artifacts: [{ kind: 'js', text: 'workflow webhook expression' }], components: ['Jupyter'] }
      } });
      send({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: {
        name: 'safeExecProbePlan',
        arguments: { surface: 'template-expression', channel: 'reflection', context: 'owned test tenant' }
      } });
    }
    if ((o.id === 3 || o.id === 4) && o.result?.content?.[0]?.text) {
      let result;
      try { result = JSON.parse(o.result.content[0].text); } catch { result = null; }
      const valid = o.id === 3
        ? result?.mode === 'analysis-only' && result?.candidate_count > 0 && result?.candidates?.every(c => c.network_requests_sent === 0)
        : result?.mode === 'plan-only' && result?.network_requests_sent === 0 && Array.isArray(result?.prohibited);
      if (!valid) {
        console.log(`SAFE_RCE_SELFTEST=FAIL id=${o.id}`);
        p.kill();
        process.exit(5);
      }
      if (o.id === 4 && toolsChecked) {
        console.log('SAFE_RCE_SELFTEST=PASS (analysis-only, network_requests_sent=0)');
        p.kill();
        process.exit(0);
      }
    }
  }
});
p.stderr.on('data', d => { err += d.toString(); });
p.on('error', e => { console.log('SPAWN_ERR ' + e.message); process.exit(1); });
p.on('exit', c => { if (c !== null && c !== 0) { console.log('SERVER_EXIT code=' + c); if (err) console.log('STDERR=' + err.slice(0, 800)); process.exit(3); } });

const send = o => p.stdin.write(JSON.stringify(o) + '\n');
send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'selftest', version: '1.0' } } });
send({ jsonrpc: '2.0', method: 'notifications/initialized' });
send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
setTimeout(() => { console.log('TIMEOUT'); if (err) console.log('STDERR=' + err.slice(0, 600)); p.kill(); process.exit(2); }, 12000);
