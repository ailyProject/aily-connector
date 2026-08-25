'use strict';

const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { EventEmitter, once } = require('node:events');
const path = require('node:path');
const test = require('node:test');

const { ConnectorSessionManager } = require('../src/session-manager');

class FakeDriver extends EventEmitter {
  constructor(transport) {
    super();
    this.transport = transport;
    this.connected = false;
    this.calls = [];
    this.files = new Map();
    this.mtimes = new Map();
    this.clock = 1;
  }

  async connect(endpoint, credentials) {
    this.connected = true;
    this.endpoint = endpoint;
    this.seenPassword = credentials.password;
    return {
      connected: true,
      capabilities: { files: 'agent', shell: true, pty: true },
    };
  }

  status() {
    return { connected: this.connected, transport: this.transport };
  }

  async request(method, payload = {}) {
    this.calls.push({ method, payload });
    if (method === 'io.mkdir') return { created: true };
    if (method === 'io.writeFile') {
      this.files.set(payload.path, Buffer.from(payload.dataBase64, 'base64'));
      this.mtimes.set(payload.path, this.clock++);
      return { written: true };
    }
    if (method === 'io.readFile') {
      if (!this.files.has(payload.path)) throw Object.assign(new Error('missing'), { code: 'ENOENT' });
      return { dataBase64: this.files.get(payload.path).toString('base64') };
    }
    if (method === 'io.stat') {
      if (!this.files.has(payload.path)) throw Object.assign(new Error('missing'), { code: 'ENOENT' });
      return {
        stat: {
          size: this.files.get(payload.path).length,
          mtime: this.mtimes.get(payload.path),
          type: 'file',
        },
      };
    }
    if (method === 'io.deleteFile') {
      this.files.delete(payload.path);
      this.mtimes.delete(payload.path);
      return { deleted: true };
    }
    return { method, payload };
  }

  async disconnect() {
    this.connected = false;
  }
}

function createManager() {
  const drivers = [];
  const manager = new ConnectorSessionManager({
    dataPath: path.resolve('test-data'),
    sshFactory: () => {
      const driver = new FakeDriver('ssh');
      drivers.push(driver);
      return driver;
    },
    serialFactory: () => {
      const driver = new FakeDriver('serial');
      drivers.push(driver);
      return driver;
    },
    listSerialPorts: async () => [{ path: 'COM9', name: 'Test port' }],
  });
  return { manager, drivers };
}

test('SSH and serial sessions expose the same public terminal operation', async () => {
  const { manager, drivers } = createManager();
  const sshCredentials = { password: 'ssh-secret' };
  const ssh = await manager.connect({
    transport: 'ssh',
    endpoint: { host: 'board.local', port: 22, username: 'pi' },
    credentials: sshCredentials,
  });
  const serial = await manager.connect({
    transport: 'serial',
    endpoint: { port: 'COM9', baudRate: 115200 },
  });

  await manager.request({ sessionId: ssh.sessionId, operation: 'terminal.open', payload: {} });
  await manager.request({ sessionId: serial.sessionId, operation: 'terminal.open', payload: {} });

  assert.equal(drivers[0].calls.at(-1).method, 'terminal.open');
  assert.equal(drivers[1].calls.at(-1).method, 'terminal.open');
  assert.equal(drivers[0].seenPassword, 'ssh-secret');
  assert.equal(sshCredentials.password, undefined);
  await manager.closeAll();
});

test('project sync hashes files, skips unchanged content, and deletes only prior manifest entries', async () => {
  const { manager, drivers } = createManager();
  const session = await manager.connect({
    transport: 'ssh',
    endpoint: { host: 'board.local', username: 'pi' },
    credentials: { password: 'secret' },
  });
  const data = Buffer.from('print("hello")\n');
  const sha256 = createHash('sha256').update(data).digest('hex');
  const payload = {
    remoteRoot: '/home/pi/demo',
    files: [{ path: 'main.py', dataBase64: data.toString('base64'), sha256 }],
    deleteExtraneous: true,
  };

  const first = await manager.request({ sessionId: session.sessionId, operation: 'project.sync', payload });
  const second = await manager.request({ sessionId: session.sessionId, operation: 'project.sync', payload });
  assert.deepEqual(first.uploaded, ['main.py']);
  assert.deepEqual(second.skipped, ['main.py']);
  assert.equal(drivers[0].files.get('/home/pi/demo/main.py').toString(), 'print("hello")\n');

  const third = await manager.request({
    sessionId: session.sessionId,
    operation: 'project.sync',
    payload: { remoteRoot: '/home/pi/demo', files: [], deleteExtraneous: true },
  });
  assert.deepEqual(third.deleted, ['main.py']);
  assert.equal(drivers[0].files.has('/home/pi/demo/main.py'), false);
  await manager.closeAll();
});

test('project sync restores a remotely deleted or changed managed file', async () => {
  const { manager, drivers } = createManager();
  const session = await manager.connect({
    transport: 'ssh',
    endpoint: { host: 'board.local', username: 'pi' },
  });
  const payload = {
    remoteRoot: '/home/pi/nested',
    files: [{ path: 'src/utils/main.py', dataBase64: Buffer.from('print(1)\n').toString('base64') }],
  };
  await manager.request({ sessionId: session.sessionId, operation: 'project.sync', payload });
  assert.equal(
    drivers[0].calls.find(call => call.method === 'io.mkdir').payload.recursive,
    true,
  );

  drivers[0].files.set('/home/pi/nested/src/utils/main.py', Buffer.from('print(2)\n'));
  drivers[0].mtimes.set('/home/pi/nested/src/utils/main.py', drivers[0].clock++);
  const changed = await manager.request({
    sessionId: session.sessionId,
    operation: 'project.sync',
    payload,
  });
  assert.deepEqual(changed.uploaded, ['src/utils/main.py']);

  drivers[0].files.delete('/home/pi/nested/src/utils/main.py');
  drivers[0].mtimes.delete('/home/pi/nested/src/utils/main.py');
  const deleted = await manager.request({
    sessionId: session.sessionId,
    operation: 'project.sync',
    payload,
  });
  assert.deepEqual(deleted.uploaded, ['src/utils/main.py']);
  await manager.closeAll();
});

test('project sync preserves remotely modified files during deleteExtraneous cleanup', async () => {
  const { manager, drivers } = createManager();
  const session = await manager.connect({
    transport: 'ssh',
    endpoint: { host: 'board.local', username: 'pi' },
  });
  const remotePath = '/home/pi/conflict/main.py';
  await manager.request({
    sessionId: session.sessionId,
    operation: 'project.sync',
    payload: {
      remoteRoot: '/home/pi/conflict',
      files: [{ path: 'main.py', dataBase64: Buffer.from('print(1)\n').toString('base64') }],
    },
  });

  drivers[0].files.set(remotePath, Buffer.from('print("edited on board")\n'));
  drivers[0].mtimes.set(remotePath, drivers[0].clock++);
  const result = await manager.request({
    sessionId: session.sessionId,
    operation: 'project.sync',
    payload: { remoteRoot: '/home/pi/conflict', files: [], deleteExtraneous: true },
  });

  assert.deepEqual(result.deleted, []);
  assert.deepEqual(result.conflicts, ['main.py']);
  assert.equal(drivers[0].files.get(remotePath).toString(), 'print("edited on board")\n');

  const repeated = await manager.request({
    sessionId: session.sessionId,
    operation: 'project.sync',
    payload: { remoteRoot: '/home/pi/conflict', files: [], deleteExtraneous: true },
  });
  assert.deepEqual(repeated.conflicts, ['main.py']);
  assert.equal(drivers[0].files.get(remotePath).toString(), 'print("edited on board")\n');
  await manager.closeAll();
});

test('driver events are session-scoped, sequenced, and normalized', async () => {
  const { manager, drivers } = createManager();
  const session = await manager.connect({
    transport: 'serial',
    endpoint: { port: 'COM9' },
  });
  const eventPromise = once(manager, 'sessionEvent');
  drivers[0].emit('event', { event: 'shellOutput', params: { text: '$ ' } });
  const [event] = await eventPromise;
  assert.equal(event.sessionId, session.sessionId);
  assert.equal(event.sequence, 1);
  assert.deepEqual(event.event, { type: 'terminal.output', text: '$ ' });
  await manager.closeAll();
});

test('SSH scriptState started is normalized to the public run.started event', () => {
  const { normalizeDriverEvent } = require('../src/session-manager');
  assert.deepEqual(
    normalizeDriverEvent('event', {
      event: 'scriptState',
      params: { state: 'started', runId: 'run-1', pid: 7, pgid: 7, starttime: '42' },
    }),
    { type: 'run.started', state: 'started', runId: 'run-1', pid: 7, pgid: 7, starttime: '42' },
  );
});

test('an unexpected driver disconnect removes the session', async () => {
  const { manager, drivers } = createManager();
  const session = await manager.connect({
    transport: 'serial',
    endpoint: { port: 'COM9' },
  });
  const eventPromise = once(manager, 'sessionEvent');
  drivers[0].emit('disconnected');
  const [event] = await eventPromise;
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(event.event.type, 'device.disconnected');
  assert.equal(manager.status().activeSessions, 0);
  await assert.rejects(
    manager.request({ sessionId: session.sessionId, operation: 'device.status' }),
    error => error.code === 'SESSION_CLOSED',
  );
});

test('remote and relative path traversal is rejected before reaching a driver', async () => {
  const { manager, drivers } = createManager();
  const session = await manager.connect({
    transport: 'ssh',
    endpoint: { host: 'board.local', username: 'pi' },
  });
  await assert.rejects(
    manager.request({ sessionId: session.sessionId, operation: 'files.read', payload: { path: '/../etc/passwd' } }),
    error => error.code === 'INVALID_REQUEST',
  );
  await assert.rejects(
    manager.request({
      sessionId: session.sessionId,
      operation: 'project.sync',
      payload: { remoteRoot: '/tmp/demo', files: [{ path: '../escape', dataBase64: '' }] },
    }),
    error => error.code === 'INVALID_REQUEST',
  );
  assert.equal(drivers[0].calls.length, 0);
  await manager.closeAll();
});
