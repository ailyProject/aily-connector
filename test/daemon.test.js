'use strict';

const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const test = require('node:test');

const {
  MAX_QUEUED_STREAM_EVENTS,
  createOutboundQueue,
  runDaemon,
} = require('../src/daemon');
const { PROTOCOL_VERSION } = require('../src/protocol');

class FakeChannel {
  constructor() {
    this.messages = [];
  }

  start(onMessage, onClose) {
    this.onMessage = onMessage;
    this.onClose = onClose;
  }

  send(message) {
    this.messages.push(message);
  }

  stop() {}
}

class FakeManager extends EventEmitter {
  capabilities() { return { protocolVersion: PROTOCOL_VERSION }; }
  status() { return { state: 'ready' }; }
  async listPorts() { return { ports: [] }; }
  async connect(params) { return { sessionId: 's1', received: params }; }
  async request(params) { return { received: params }; }
  async disconnect() { return { disconnected: true }; }
  async closeAll() { return { closed: 0 }; }
}

test('daemon correlates responses and forwards asynchronous session events', async () => {
  const channel = new FakeChannel();
  const manager = new FakeManager();
  const daemon = runDaemon({ channel, manager, exitOnClose: false });
  assert.equal(channel.messages[0].method, 'connector.ready');

  channel.onMessage({
    protocolVersion: PROTOCOL_VERSION,
    id: 'status-1',
    method: 'connector.status',
    params: {},
  });
  await new Promise(resolve => setImmediate(resolve));
  assert.deepEqual(channel.messages.at(-1), {
    protocolVersion: PROTOCOL_VERSION,
    id: 'status-1',
    result: { state: 'ready' },
  });

  manager.emit('sessionEvent', { sessionId: 's1', sequence: 1, event: { type: 'terminal.output', text: '$ ' } });
  assert.equal(channel.messages.at(-1).method, 'session.event');
  assert.equal(channel.messages.at(-1).params.sessionId, 's1');
  await daemon.close('test');
});

test('daemon rejects mismatched protocol versions without exposing a stack', async () => {
  const channel = new FakeChannel();
  const daemon = runDaemon({ channel, manager: new FakeManager(), exitOnClose: false });
  channel.onMessage({ protocolVersion: 99, id: 'bad', method: 'connector.status', params: {} });
  await new Promise(resolve => setImmediate(resolve));
  const response = channel.messages.at(-1);
  assert.equal(response.id, 'bad');
  assert.equal(response.error.code, 'PROTOCOL_VERSION_MISMATCH');
  assert.equal('stack' in response.error, false);
  await daemon.close('test');
});

test('bounded daemon output prioritizes responses and reports dropped stream events per session', async () => {
  const writes = [];
  const completions = [];
  const output = createOutboundQueue({
    encode: message => ({ payload: message, bytes: Buffer.byteLength(JSON.stringify(message)) }),
    write(payload, callback) {
      writes.push(payload);
      completions.push(callback);
      return false;
    },
  });
  const streamEvent = sequence => ({
    protocolVersion: PROTOCOL_VERSION,
    method: 'session.event',
    params: {
      sessionId: 's1',
      transport: 'ssh',
      sequence,
      event: { type: 'terminal.output', text: 'x' },
    },
  });

  output.send(streamEvent(1));
  for (let sequence = 2; sequence <= MAX_QUEUED_STREAM_EVENTS + 20; sequence += 1) {
    output.send(streamEvent(sequence));
  }
  output.send({ protocolVersion: PROTOCOL_VERSION, id: 'status-1', result: { state: 'ready' } });

  assert.ok(output.stats().streamEvents <= MAX_QUEUED_STREAM_EVENTS + 1);
  assert.ok(output.stats().droppedMessages > 0);

  completions.shift()();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(writes.at(-1).id, 'status-1', 'control response must overtake queued stream output');

  completions.shift()();
  await new Promise(resolve => setImmediate(resolve));
  const notice = writes.at(-1);
  assert.equal(notice.method, 'session.event');
  assert.equal(notice.params.sessionId, 's1');
  assert.equal(notice.params.event.type, 'connector.outputDropped');
  assert.ok(notice.params.event.droppedMessages > 0);
  output.stop();
});
