'use strict';

const { createHash, randomUUID } = require('node:crypto');
const { EventEmitter } = require('node:events');
const os = require('node:os');
const path = require('node:path');

const {
  CONNECTOR_CAPABILITIES,
  DEFAULT_DIRECTORY_LIST_ENTRIES,
  MAX_DIRECTORY_LIST_ENTRIES,
  MAX_FILE_BYTES,
  MAX_PROJECT_SYNC_BYTES,
  MAX_PROJECT_SYNC_FILES,
  MAX_REMOTE_PATH_BYTES,
  PUBLIC_OPERATIONS,
  protocolError,
} = require('./protocol');
const { createSerialPort, listSerialPorts } = require('./serial-port');
const { LinuxSerialShellBackend } = require('./runtime/linux-serial-shell/backend');
const { JsonKnownHostStore, LinuxSshDriver } = require('./runtime/linux-ssh/driver');

const DEFAULT_OPERATION_TIMEOUT_MS = 30_000;
const MAX_OPERATION_TIMEOUT_MS = 4 * 60 * 60 * 1_000;
const MANIFEST_NAME = '.aily-connector-manifest.json';

class ConnectorSessionManager extends EventEmitter {
  constructor(options = {}) {
    super();
    this.sessions = new Map();
    this.sshFactory = options.sshFactory || (driverOptions => new LinuxSshDriver(driverOptions));
    this.serialFactory = options.serialFactory || (driverOptions => new LinuxSerialShellBackend(driverOptions));
    this.serialPortFactory = options.serialPortFactory || createSerialPort;
    this.listSerialPortsImpl = options.listSerialPorts || listSerialPorts;
    this.operationTimeoutMs = options.operationTimeoutMs ?? DEFAULT_OPERATION_TIMEOUT_MS;
    this.dataPath = path.resolve(
      options.dataPath
        || process.env.AILY_CONNECTOR_DATA_PATH
        || path.join(os.homedir(), '.aily-connector'),
    );
    this.sshKnownHostStore = options.sshKnownHostStore || new JsonKnownHostStore(
      path.join(this.dataPath, 'ssh-known-hosts.json'),
    );
  }

  capabilities() {
    return CONNECTOR_CAPABILITIES;
  }

  status() {
    return {
      state: 'ready',
      activeSessions: this.sessions.size,
      sessions: Array.from(this.sessions.values(), session => this.publicSession(session)),
    };
  }

  async listPorts() {
    return { ports: await this.listSerialPortsImpl() };
  }

  async connect(params = {}) {
    const transport = normalizeTransport(params.transport || params.endpoint?.kind);
    const sessionId = randomUUID();
    const driver = transport === 'ssh'
      ? this.sshFactory({
        knownHostStore: this.sshKnownHostStore,
        operationTimeoutMs: this.operationTimeoutMs,
        maxRemoteFileBytes: MAX_FILE_BYTES,
      })
      : this.serialFactory({
        portFactory: this.serialPortFactory,
        requestTimeoutMs: Math.min(this.operationTimeoutMs, 15_000),
        maxFileSize: MAX_FILE_BYTES,
      });
    const session = {
      id: sessionId,
      transport,
      driver,
      sequence: 0,
      listeners: [],
      connectedAt: null,
      closed: false,
    };
    this.sessions.set(sessionId, session);
    this.bindDriverEvents(session);

    const endpoint = normalizeEndpoint(transport, params.endpoint || params);
    const credentials = params.credentials && typeof params.credentials === 'object'
      ? { ...params.credentials }
      : {};
    try {
      const result = await withTimeout(
        driver.connect(endpoint, credentials),
        params.timeoutMs || Math.max(this.operationTimeoutMs, 45_000),
        'CONNECT_TIMEOUT',
        `Timed out connecting over ${transport}`,
      );
      session.connectedAt = new Date().toISOString();
      return {
        sessionId,
        transport,
        status: result,
        capabilities: result?.capabilities || driver.status?.().capabilities || null,
      };
    } catch (error) {
      await this.closeSession(sessionId).catch(() => undefined);
      throw error;
    } finally {
      scrubCredentials(credentials);
      scrubCredentials(params.credentials);
    }
  }

  async request(params = {}) {
    const session = this.requireSession(params.sessionId);
    const operation = requiredString(params.operation, 'operation');
    if (!PUBLIC_OPERATIONS.includes(operation)) {
      throw protocolError('UNSUPPORTED_OPERATION', `Unsupported operation: ${operation}`);
    }
    const payload = params.payload && typeof params.payload === 'object' && !Array.isArray(params.payload)
      ? params.payload
      : {};
    const timeoutMs = params.timeoutMs === undefined
      ? defaultOperationTimeout(session, operation, payload, this.operationTimeoutMs)
      : normalizeTimeout(params.timeoutMs, this.operationTimeoutMs);
    try {
      return await withTimeout(
        this.dispatchOperation(session, operation, payload),
        timeoutMs,
        'OPERATION_TIMEOUT',
        `Connector operation timed out: ${operation}`,
      );
    } catch (error) {
      if (error?.code === 'OPERATION_TIMEOUT') {
        await this.closeSession(session.id).catch(() => undefined);
      }
      throw error;
    }
  }

  async disconnect(params = {}) {
    const sessionId = requiredString(params.sessionId, 'sessionId');
    this.requireSession(sessionId);
    await this.closeSession(sessionId);
    return { sessionId, disconnected: true };
  }

  async closeAll() {
    const results = await Promise.allSettled(
      Array.from(this.sessions.keys(), sessionId => this.closeSession(sessionId)),
    );
    return { closed: results.length };
  }

  async dispatchOperation(session, operation, payload) {
    const request = (method, value = payload) => session.driver.request(method, value);
    switch (operation) {
      case 'device.status':
        return request('status');
      case 'device.upgrade':
        return request('device.upgrade');
      case 'terminal.open':
      case 'terminal.write':
      case 'terminal.resize':
      case 'terminal.close':
        return request(operation, payload);
      case 'project.sync':
        return this.syncProject(session, payload);
      case 'files.list': {
        const limit = normalizeDirectoryLimit(payload.limit);
        const result = await request('io.listDir', {
          path: requiredRemotePath(payload.path || '/'),
          limit,
        });
        return normalizeDirectoryListing(result, limit);
      }
      case 'files.stat':
        return request('io.stat', { path: requiredRemotePath(payload.path) });
      case 'files.read':
        return normalizeFileReadResult(await request('io.readFile', {
          path: requiredRemotePath(payload.path),
        }));
      case 'files.write':
        return request('io.writeFile', normalizeFileWrite(payload));
      case 'files.delete':
        return request('io.deleteFile', { path: requiredRemotePath(payload.path) });
      case 'files.rename':
        return request('io.renameFile', {
          oldPath: requiredRemotePath(payload.oldPath),
          newPath: requiredRemotePath(payload.newPath),
        });
      case 'files.mkdir':
        return request('io.mkdir', { path: requiredRemotePath(payload.path), recursive: true });
      case 'files.rmdir':
        return request('io.rmdir', { path: requiredRemotePath(payload.path) });
      case 'run.start':
        return request('runScript', { script: requiredString(payload.script, 'script', true) });
      case 'run.file':
        return request('io.fileExec', { path: requiredRemotePath(payload.path) });
      case 'run.input':
        return request('terminalInput', { text: requiredString(payload.text, 'text', true) });
      case 'run.resize':
        return request('terminalSetSize', normalizeTerminalSize(payload));
      case 'run.status':
        return request('scriptRunning');
      case 'run.stop':
        return request('stopScript');
      case 'deploy.apply':
        return request('installAutostart', {
          projectId: requiredProjectId(payload.projectId),
          script: requiredString(payload.script, 'script', true),
        });
      case 'deploy.status':
        return request('autostartStatus', { projectId: requiredProjectId(payload.projectId) });
      case 'deploy.remove':
        return request('removeAutostart', { projectId: requiredProjectId(payload.projectId) });
      case 'preview.start':
        return request('startPreview', payload);
      case 'preview.stop':
        return request('stopPreview', payload);
      default:
        throw protocolError('UNSUPPORTED_OPERATION', `Unsupported operation: ${operation}`);
    }
  }

  async syncProject(session, payload) {
    const remoteRoot = requiredRemotePath(payload.remoteRoot);
    const files = normalizeSyncFiles(payload.files);
    const manifestPath = path.posix.join(remoteRoot, MANIFEST_NAME);
    const previous = await this.readManifest(session, manifestPath);
    const nextEntries = Object.create(null);
    const uploaded = [];
    const skipped = [];
    const deleted = [];
    const conflicts = [];
    const ensuredDirectories = new Set();

    await this.ensureRemoteDirectory(session, remoteRoot, ensuredDirectories);
    for (const file of files) {
      const remotePath = path.posix.join(remoteRoot, file.path);
      const previousEntry = previous.files?.[file.path];
      const remoteStat = previousEntry?.sha256 === file.sha256
        && previousEntry?.size === file.data.length
        ? await this.readRemoteStat(session, remotePath)
        : null;
      if (
        remoteStat
        && remoteStat.size === file.data.length
        && Number.isFinite(previousEntry.mtime)
        && remoteStat.mtime === previousEntry.mtime
      ) {
        nextEntries[file.path] = {
          sha256: file.sha256,
          size: file.data.length,
          mtime: remoteStat.mtime,
        };
        skipped.push(file.path);
        continue;
      }
      await this.ensureRemoteDirectory(session, path.posix.dirname(remotePath), ensuredDirectories);
      await session.driver.request('io.writeFile', {
        path: remotePath,
        dataBase64: file.data.toString('base64'),
      });
      const writtenStat = await this.readRemoteStat(session, remotePath);
      nextEntries[file.path] = {
        sha256: file.sha256,
        size: file.data.length,
        ...(Number.isFinite(writtenStat?.mtime) ? { mtime: writtenStat.mtime } : {}),
      };
      uploaded.push(file.path);
    }

    if (payload.deleteExtraneous === true) {
      for (const oldPath of Object.keys(previous.files || {})) {
        if (nextEntries[oldPath]) continue;
        const previousEntry = previous.files[oldPath];
        const remotePath = path.posix.join(remoteRoot, requiredRelativePath(oldPath));
        const remoteStat = await this.readRemoteStat(session, remotePath);
        if (!remoteStat) continue;
        if (
          !Number.isSafeInteger(previousEntry?.size)
          || !Number.isFinite(previousEntry?.mtime)
          || remoteStat.size !== previousEntry.size
          || remoteStat.mtime !== previousEntry.mtime
        ) {
          nextEntries[oldPath] = previousEntry;
          conflicts.push(oldPath);
          continue;
        }
        await session.driver.request('io.deleteFile', {
          path: remotePath,
        });
        deleted.push(oldPath);
      }
    }

    const manifest = Buffer.from(`${JSON.stringify({ version: 1, files: nextEntries }, null, 2)}\n`);
    await session.driver.request('io.writeFile', {
      path: manifestPath,
      dataBase64: manifest.toString('base64'),
    });
    return { remoteRoot, uploaded, skipped, deleted, conflicts, manifestPath };
  }

  async readManifest(session, manifestPath) {
    try {
      const result = await session.driver.request('io.readFile', { path: manifestPath });
      const parsed = JSON.parse(Buffer.from(result.dataBase64 || '', 'base64').toString('utf8'));
      return parsed?.version === 1 && parsed.files && typeof parsed.files === 'object'
        ? parsed
        : { version: 1, files: {} };
    } catch {
      return { version: 1, files: {} };
    }
  }

  async ensureRemoteDirectory(session, directory, seen) {
    if (seen.has(directory) || directory === '/') return;
    await session.driver.request('io.mkdir', { path: directory, recursive: true });
    seen.add(directory);
  }

  async readRemoteStat(session, remotePath) {
    try {
      const result = await session.driver.request('io.stat', { path: remotePath });
      const stat = result?.stat || result;
      if (!stat || !Number.isSafeInteger(stat.size) || stat.size < 0) return null;
      return {
        size: stat.size,
        ...(Number.isFinite(stat.mtime) ? { mtime: stat.mtime } : {}),
      };
    } catch {
      return null;
    }
  }

  bindDriverEvents(session) {
    for (const channel of [
      'event',
      'frame',
      'state',
      'stderr',
      'output',
      'runtimeError',
      'disconnected',
      'previewState',
      'protocolDesync',
    ]) {
      const listener = payload => {
        if (session.closed || this.sessions.get(session.id) !== session) return;
        session.sequence += 1;
        this.emit('sessionEvent', {
          sessionId: session.id,
          transport: session.transport,
          sequence: session.sequence,
          event: normalizeDriverEvent(channel, payload),
        });
        if (
          channel === 'disconnected'
          || (channel === 'event' && payload?.event === 'boardDisconnected')
        ) {
          queueMicrotask(() => void this.closeSession(session.id).catch(() => undefined));
        }
      };
      session.driver.on?.(channel, listener);
      session.listeners.push({ channel, listener });
    }
  }

  publicSession(session) {
    return {
      sessionId: session.id,
      transport: session.transport,
      connectedAt: session.connectedAt,
      status: session.driver.status?.() || null,
    };
  }

  requireSession(sessionId) {
    const id = requiredString(sessionId, 'sessionId');
    const session = this.sessions.get(id);
    if (!session || session.closed) {
      throw protocolError('SESSION_CLOSED', 'Connector session is closed');
    }
    return session;
  }

  async closeSession(sessionId) {
    const session = this.sessions.get(sessionId);
    if (!session || session.closed) return;
    session.closed = true;
    this.sessions.delete(sessionId);
    for (const { channel, listener } of session.listeners) {
      session.driver.off?.(channel, listener);
      session.driver.removeListener?.(channel, listener);
    }
    session.listeners = [];
    await session.driver.disconnect?.();
  }
}

function normalizeTransport(value) {
  if (value === 'ssh') return 'ssh';
  if (value === 'serial' || value === 'serial-shell') return 'serial';
  throw protocolError('INVALID_ENDPOINT', `Unsupported device transport: ${String(value)}`);
}

function normalizeEndpoint(transport, endpoint) {
  if (!endpoint || typeof endpoint !== 'object') {
    throw protocolError('INVALID_ENDPOINT', 'Connection endpoint is required');
  }
  if (transport === 'ssh') {
    return {
      kind: 'ssh',
      host: endpoint.host,
      port: endpoint.port ?? 22,
      username: endpoint.username,
      ...(endpoint.privateKeyPath ? { privateKeyPath: endpoint.privateKeyPath } : {}),
      ...(endpoint.hostKeyPolicy === 'strict' ? { hostKeyPolicy: 'strict' } : {}),
    };
  }
  return {
    kind: 'serial-shell',
    port: endpoint.port || endpoint.path,
    baudRate: endpoint.baudRate ?? 115200,
    allowRawConsole: endpoint.allowRawConsole !== false,
  };
}

function normalizeDriverEvent(channel, payload) {
  if (channel === 'event' && payload?.event === 'scriptOutput') {
    return { type: 'run.output', ...payload.params };
  }
  if (channel === 'event' && payload?.event === 'scriptExited') {
    return { type: 'run.exited', ...payload.params };
  }
  if (channel === 'event' && payload?.event === 'scriptState') {
    return { type: `run.${payload.params?.state || 'state'}`, ...payload.params };
  }
  if (channel === 'event' && payload?.event === 'shellOutput') {
    return { type: 'terminal.output', ...payload.params };
  }
  if (channel === 'event' && payload?.event === 'shellState') {
    return { type: 'terminal.state', ...payload.params };
  }
  if (channel === 'event' && payload?.event === 'boardDisconnected') {
    return { type: 'device.disconnected', ...payload.params };
  }
  if (channel === 'frame') return { type: 'preview.frame', ...payload };
  if (channel === 'state') return { type: 'device.state', state: payload };
  if (channel === 'stderr') return { type: 'diagnostic.stderr', text: String(payload || '') };
  if (channel === 'output') return { type: 'console.output', text: String(payload || '') };
  if (channel === 'runtimeError') {
    return { type: 'device.error', code: payload?.code || 'RUNTIME_UNAVAILABLE', message: payload?.message || 'Runtime error' };
  }
  if (channel === 'disconnected') return { type: 'device.disconnected' };
  return { type: `driver.${channel}`, payload };
}

function normalizeSyncFiles(value) {
  if (!Array.isArray(value) || value.length > MAX_PROJECT_SYNC_FILES) {
    throw protocolError('INVALID_REQUEST', `files must contain at most ${MAX_PROJECT_SYNC_FILES} entries`);
  }
  let totalBytes = 0;
  const seen = new Set();
  return value.map(file => {
    if (!file || typeof file !== 'object') throw protocolError('INVALID_REQUEST', 'Invalid sync file');
    const relativePath = requiredRelativePath(file.path);
    if (relativePath === MANIFEST_NAME || seen.has(relativePath)) {
      throw protocolError('INVALID_REQUEST', `Duplicate or reserved sync path: ${relativePath}`);
    }
    seen.add(relativePath);
    const dataBase64 = requiredString(file.dataBase64, 'dataBase64', true);
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(dataBase64) || dataBase64.length % 4 === 1) {
      throw protocolError('INVALID_REQUEST', `Invalid base64 data for ${relativePath}`);
    }
    const data = Buffer.from(dataBase64, 'base64');
    if (data.length > MAX_FILE_BYTES) {
      throw protocolError('FILE_TOO_LARGE', `${relativePath} exceeds the per-file limit`);
    }
    totalBytes += data.length;
    if (totalBytes > MAX_PROJECT_SYNC_BYTES) {
      throw protocolError('FILE_TOO_LARGE', 'Project sync exceeds the total size limit');
    }
    const sha256 = createHash('sha256').update(data).digest('hex');
    if (file.sha256 && file.sha256 !== sha256) {
      throw protocolError('HASH_MISMATCH', `SHA-256 mismatch for ${relativePath}`);
    }
    return { path: relativePath, data, sha256 };
  });
}

function normalizeFileWrite(payload) {
  const pathValue = requiredRemotePath(payload.path);
  const dataBase64 = requiredString(payload.dataBase64, 'dataBase64', true);
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(dataBase64) || dataBase64.length % 4 === 1) {
    throw protocolError('INVALID_REQUEST', 'dataBase64 is invalid');
  }
  if (Buffer.byteLength(dataBase64, 'base64') > MAX_FILE_BYTES) {
    throw protocolError('FILE_TOO_LARGE', 'File exceeds the transfer limit');
  }
  return { path: pathValue, dataBase64 };
}

function normalizeFileReadResult(value) {
  if (!value || typeof value !== 'object') {
    throw protocolError('INVALID_RESPONSE', 'Device returned an invalid file response');
  }
  const dataBase64 = requiredString(value.dataBase64, 'dataBase64', true);
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(dataBase64) || dataBase64.length % 4 === 1) {
    throw protocolError('INVALID_RESPONSE', 'Device returned invalid base64 file data');
  }
  if (Buffer.byteLength(dataBase64, 'base64') > MAX_FILE_BYTES) {
    throw protocolError('FILE_TOO_LARGE', 'Remote file exceeds the transfer limit');
  }
  return value;
}

function normalizeTerminalSize(payload) {
  const columns = Number(payload.columns);
  const rows = Number(payload.rows);
  if (!Number.isInteger(columns) || columns < 1 || columns > 1000) {
    throw protocolError('INVALID_REQUEST', 'columns must be between 1 and 1000');
  }
  if (!Number.isInteger(rows) || rows < 1 || rows > 1000) {
    throw protocolError('INVALID_REQUEST', 'rows must be between 1 and 1000');
  }
  return { columns, rows };
}

function requiredRemotePath(value) {
  const text = requiredString(value, 'remote path');
  if (Buffer.byteLength(text, 'utf8') > MAX_REMOTE_PATH_BYTES) {
    throw protocolError('INVALID_REQUEST', `remote path exceeds ${MAX_REMOTE_PATH_BYTES} UTF-8 bytes`);
  }
  if (!text.startsWith('/') || text.includes('\\') || text.includes('\0') || path.posix.normalize(text) !== text || text.split('/').includes('..')) {
    throw protocolError('INVALID_REQUEST', 'remote path must be a normalized absolute POSIX path');
  }
  return text;
}

function requiredRelativePath(value) {
  const text = requiredString(value, 'relative path').replace(/\\/g, '/');
  if (Buffer.byteLength(text, 'utf8') > MAX_REMOTE_PATH_BYTES) {
    throw protocolError('INVALID_REQUEST', `project file path exceeds ${MAX_REMOTE_PATH_BYTES} UTF-8 bytes`);
  }
  if (text.startsWith('/') || path.posix.normalize(text) !== text || text.split('/').some(part => part === '..' || part === '.')) {
    throw protocolError('INVALID_REQUEST', 'project file path must be normalized and relative');
  }
  return text;
}

function requiredProjectId(value) {
  const text = requiredString(value, 'projectId');
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(text)) {
    throw protocolError('INVALID_REQUEST', 'projectId must use 1-64 letters, numbers, underscores, or dashes');
  }
  return text;
}

function requiredString(value, label, allowEmpty = false) {
  if (typeof value !== 'string' || (!allowEmpty && !value.trim()) || value.includes('\0')) {
    throw protocolError('INVALID_REQUEST', `${label} is required`);
  }
  return value;
}

function normalizeTimeout(value, fallback) {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value < 100 || value > MAX_OPERATION_TIMEOUT_MS) {
    throw protocolError(
      'INVALID_REQUEST',
      `timeoutMs must be between 100 and ${MAX_OPERATION_TIMEOUT_MS}`,
    );
  }
  return value;
}

function defaultOperationTimeout(session, operation, payload, fallback) {
  if (!['project.sync', 'files.read', 'files.write'].includes(operation)) return fallback;
  if (session.transport !== 'serial') return Math.max(fallback, 5 * 60_000);
  const status = session.driver.status?.() || {};
  const baudRate = Number(status.endpoint?.baudRate || status.boardInfo?.baudRate || 115200);
  let bytes = 0;
  if (operation === 'files.write') bytes = base64DecodedSize(payload.dataBase64);
  if (operation === 'files.read') bytes = MAX_FILE_BYTES;
  if (operation === 'project.sync' && Array.isArray(payload.files)) {
    bytes = payload.files.reduce(
      (total, file) => total + base64DecodedSize(file?.dataBase64),
      0,
    );
  }
  const estimatedWireMs = Number.isFinite(baudRate) && baudRate > 0
    ? Math.ceil((bytes * 10 * 1_000) / baudRate)
    : 0;
  return Math.min(
    MAX_OPERATION_TIMEOUT_MS,
    Math.max(fallback, 60_000, estimatedWireMs * 3 + 30_000),
  );
}

function normalizeDirectoryLimit(value) {
  if (value === undefined) return DEFAULT_DIRECTORY_LIST_ENTRIES;
  if (!Number.isInteger(value) || value < 1 || value > MAX_DIRECTORY_LIST_ENTRIES) {
    throw protocolError(
      'INVALID_REQUEST',
      `files.list limit must be between 1 and ${MAX_DIRECTORY_LIST_ENTRIES}`,
    );
  }
  return value;
}

function normalizeDirectoryListing(value, limit) {
  if (!value || !Array.isArray(value.entries)) {
    throw protocolError('INVALID_RESPONSE', 'Device returned an invalid directory listing');
  }
  if (value.entries.length > limit) {
    throw protocolError(
      'DIRECTORY_TOO_LARGE',
      `Directory contains more than the requested ${limit} entries`,
    );
  }
  return value;
}

function base64DecodedSize(value) {
  if (typeof value !== 'string' || !value) return 0;
  const padding = value.endsWith('==') ? 2 : (value.endsWith('=') ? 1 : 0);
  return Math.max(0, Math.floor((value.length * 3) / 4) - padding);
}

function withTimeout(promise, timeoutMs, code, message) {
  let timer;
  return Promise.race([
    Promise.resolve(promise),
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(protocolError(code, message, { retryable: true })), timeoutMs);
      timer.unref?.();
    }),
  ]).finally(() => clearTimeout(timer));
}

function scrubCredentials(value) {
  if (!value || typeof value !== 'object') return;
  for (const key of ['password', 'passphrase', 'privateKey', 'privateKeyPassphrase']) {
    if (Object.prototype.hasOwnProperty.call(value, key)) value[key] = undefined;
  }
}

module.exports = {
  ConnectorSessionManager,
  normalizeDirectoryLimit,
  normalizeDirectoryListing,
  normalizeDriverEvent,
  normalizeFileReadResult,
  normalizeSyncFiles,
};
