'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

class MockPointer {
  constructor(buffer, offset = 0) {
    this.buffer = buffer;
    this.offset = offset;
  }

  add(bytes) { return new MockPointer(this.buffer, this.offset + bytes); }
  isNull() { return false; }
  readU8() { return this.buffer.readUInt8(this.offset); }
  readU16() { return this.buffer.readUInt16LE(this.offset); }
  readS32() { return this.buffer.readInt32LE(this.offset); }
  writeU8(value) { this.buffer.writeUInt8(value, this.offset); }
  writeS32(value) { this.buffer.writeInt32LE(value, this.offset); }
}

const hooks = new Map();
const events = [];

vm.runInNewContext(fs.readFileSync(process.argv[2], 'utf8'), {
  Process: {
    getModuleByName(name) {
      if (name !== 'ws2_32.dll') throw new Error('Module not loaded: ' + name);
      return { findExportByName: (symbol) => ['connect', 'getsockopt'].includes(symbol) ? symbol : null };
    },
  },
  NativeFunction: function (symbol) {
    assert.equal(symbol, 'getsockopt');
    return (socket, level, option, value, length) => {
      assert.equal(level, 0xffff);
      assert.equal(option, 0x1008);
      assert.equal(length.readS32(), 4);
      value.writeS32(socket.type);
      return 0;
    };
  },
  Memory: { alloc: (length) => new MockPointer(Buffer.alloc(length)) },
  Interceptor: { attach: (symbol, hook) => hooks.set(symbol, hook) },
  send: (event) => events.push(event),
  setInterval: () => {},
});

assert.equal(events[0]?.stage, 'ready');
const connect = hooks.get('connect');
assert.ok(connect, 'connect hook was installed');

function connectTo(family, address, port, type = 1) {
  const sockaddr = Buffer.alloc(family === 2 ? 16 : 28);
  sockaddr.writeUInt16LE(family, 0);
  sockaddr.writeUInt16BE(port, 2);
  Buffer.from(address).copy(sockaddr, family === 2 ? 4 : 8);

  const original = Buffer.from(sockaddr);
  const pointer = new MockPointer(sockaddr);
  const length = { toInt32: () => sockaddr.length };
  const args = [{ type }, pointer, length];
  const start = events.length;
  connect.onEnter(args);
  assert.deepEqual(sockaddr, original, 'original sockaddr was modified');
  assert.equal(args[2], length, 'sockaddr length argument was replaced');
  return { pointer, destination: args[1], original, events: events.slice(start) };
}

function assertRedirect(port, address, bridgePort, transport) {
  const result = connectTo(2, address, port);
  const expected = Buffer.from(result.original);
  expected.writeUInt16BE(bridgePort, 2);
  Buffer.from([127, 0, 0, 1]).copy(expected, 4);
  assert.notEqual(result.destination, result.pointer, transport);
  assert.deepEqual(result.destination.buffer, expected, transport);
  assert.equal(result.events.find((event) => event.stage === 'redirect')?.transport, transport);
}

function assertUnchanged(label, ...args) {
  const result = connectTo(...args);
  assert.equal(result.destination, result.pointer, label);
  assert.ok(!result.events.some((event) => event.stage === 'redirect'), label);
}

const remoteIPv4 = [192, 0, 2, 1];
const remoteIPv6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
assertRedirect(80, remoteIPv4, 18443, 'direct-tcp');
assertRedirect(443, remoteIPv4, 18443, 'direct-tcp');
assertRedirect(7897, [127, 0, 0, 1], 18444, 'explicit-http-proxy');
assertUnchanged('IPv6 HTTPS keeps its original sockaddr', 23, remoteIPv6, 443);
assertUnchanged('local HTTPS is not the configured proxy', 2, [127, 0, 0, 1], 443);
assertUnchanged('matching the proxy port alone is not enough', 2, [127, 0, 0, 2], 7897);
assertUnchanged('non-TCP socket', 2, remoteIPv4, 443, 2);
