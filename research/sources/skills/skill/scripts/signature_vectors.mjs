import { createHash, createHmac } from 'node:crypto';
import { pathToFileURL } from 'node:url';

function scalar(value) {
  if (value === null) return 'null';
  if (typeof value === 'boolean' || typeof value === 'string') return String(value);
  if (Number.isSafeInteger(value)) return String(value);
  throw new Error('example requires observed scalar or safe integer; implement target format separately');
}

export function canonical(params) {
  if (!params || Array.isArray(params) || typeof params !== 'object' || Object.keys(params).some(k => /[^\x00-\x7f]/.test(k))) {
    throw new Error('example requires an object with ASCII keys');
  }
  return Object.keys(params).sort().map(k => {
    const value = Array.isArray(params[k]) ? params[k].map(v => v === null ? '' : scalar(v)).join(',') : scalar(params[k]);
    return `${k}=${value}`;
  }).join('&');
}

export function signRequest(params, secret) {
  const input = Buffer.from(canonical(params), 'utf8');
  const preimage = Buffer.concat([input, Buffer.from(secret, 'utf8')]);
  return { input_hex: input.toString('hex'), signature: createHash('md5').update(preimage).digest('hex') };
}

export function signHmac(body, secret, timestamp, nonce) {
  if (![body, secret, timestamp, nonce].every(v => typeof v === 'string')) throw new Error('preserve exact observed strings');
  const preimage = Buffer.from(timestamp + nonce + body, 'utf8');
  return { body, timestamp, nonce, preimage_hex: preimage.toString('hex'), signature: createHmac('sha256', Buffer.from(secret, 'utf8')).update(preimage).digest('hex') };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let input = '';
  for await (const chunk of process.stdin) input += chunk;
  const v = JSON.parse(input);
  const result = v.mode === 'md5' ? signRequest(v.params, v.secret) : signHmac(v.body, v.secret, v.timestamp, v.nonce);
  process.stdout.write(JSON.stringify(result) + '\n');
}
