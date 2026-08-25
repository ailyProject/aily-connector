'use strict';

const PROTOCOL_VERSION = 1;
const MAX_MESSAGE_BYTES = 32 * 1024 * 1024;
const MAX_FILE_BYTES = 8 * 1024 * 1024;
const MAX_PROJECT_SYNC_BYTES = 16 * 1024 * 1024;
const MAX_PROJECT_SYNC_FILES = 1_000;
const MAX_REMOTE_PATH_BYTES = 1_024;
const DEFAULT_DIRECTORY_LIST_ENTRIES = 1_000;
const MAX_DIRECTORY_LIST_ENTRIES = 5_000;

const PUBLIC_OPERATIONS = Object.freeze([
  'device.status',
  'device.upgrade',
  'terminal.open',
  'terminal.write',
  'terminal.resize',
  'terminal.close',
  'project.sync',
  'files.list',
  'files.stat',
  'files.read',
  'files.write',
  'files.delete',
  'files.rename',
  'files.mkdir',
  'files.rmdir',
  'run.start',
  'run.file',
  'run.input',
  'run.resize',
  'run.status',
  'run.stop',
  'deploy.apply',
  'deploy.status',
  'deploy.remove',
  'preview.start',
  'preview.stop',
]);

const CONNECTOR_CAPABILITIES = Object.freeze({
  name: '@aily-project/aily-connector',
  protocolVersion: PROTOCOL_VERSION,
  daemonTransports: ['ipc', 'stdio'],
  deviceTransports: ['ssh', 'serial'],
  operations: PUBLIC_OPERATIONS,
  security: {
    credentialsInArgv: false,
    sshHostKeyVerification: 'trust-on-first-use',
    changedHostKeys: 'rejected',
    credentialsPersistence: 'none',
  },
  serial: {
    rawConsoleBeforeLogin: true,
    helperTransport: 'temporary-python-framed',
    helperPersistence: 'session-only',
  },
  limits: {
    daemonMessageBytes: MAX_MESSAGE_BYTES,
    fileTransferBytes: MAX_FILE_BYTES,
    projectSyncTotalBytes: MAX_PROJECT_SYNC_BYTES,
    projectSyncFiles: MAX_PROJECT_SYNC_FILES,
    remotePathBytes: MAX_REMOTE_PATH_BYTES,
    directoryEntriesDefault: DEFAULT_DIRECTORY_LIST_ENTRIES,
    directoryEntriesMax: MAX_DIRECTORY_LIST_ENTRIES,
  },
});

function createRequest(id, method, params = {}) {
  return { protocolVersion: PROTOCOL_VERSION, id, method, params };
}

function createResult(id, result) {
  return { protocolVersion: PROTOCOL_VERSION, id, result };
}

function createError(id, error) {
  return {
    protocolVersion: PROTOCOL_VERSION,
    id: id ?? null,
    error: serializeError(error),
  };
}

function createEvent(method, params) {
  return { protocolVersion: PROTOCOL_VERSION, method, params };
}

function assertRequest(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw protocolError('INVALID_REQUEST', 'Request must be an object');
  }
  if (value.protocolVersion !== PROTOCOL_VERSION) {
    throw protocolError(
      'PROTOCOL_VERSION_MISMATCH',
      `Unsupported protocol version: ${String(value.protocolVersion)}`,
      { supportedProtocolVersion: PROTOCOL_VERSION },
    );
  }
  if ((typeof value.id !== 'string' && typeof value.id !== 'number') || value.id === '') {
    throw protocolError('INVALID_REQUEST', 'Request id is required');
  }
  if (typeof value.method !== 'string' || !value.method) {
    throw protocolError('INVALID_REQUEST', 'Request method is required');
  }
  if (value.params !== undefined && (!value.params || typeof value.params !== 'object' || Array.isArray(value.params))) {
    throw protocolError('INVALID_REQUEST', 'Request params must be an object');
  }
  return value;
}

function protocolError(code, message, details) {
  const error = new Error(message);
  error.code = code;
  if (details) error.details = details;
  return error;
}

function serializeError(error) {
  const candidate = error && typeof error === 'object' ? error : {};
  const code = safeToken(candidate.code) || 'INTERNAL_ERROR';
  const message = safeMessage(candidate.message) || 'Connector request failed';
  const details = sanitizeDetails(candidate.details);
  return { code, message, ...(details ? { details } : {}) };
}

function safeToken(value) {
  const text = typeof value === 'string' ? value : '';
  return /^[A-Z][A-Z0-9_]{1,63}$/.test(text) ? text : '';
}

function safeMessage(value) {
  if (typeof value !== 'string') return '';
  return value.replace(/[\0\r\n]+/g, ' ').slice(0, 500);
}

function sanitizeDetails(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return undefined;
  const output = {};
  for (const key of [
    'phase',
    'operation',
    'retryable',
    'transport',
    'fingerprint',
    'host',
    'port',
    'supportedProtocolVersion',
  ]) {
    const item = value[key];
    if (typeof item === 'boolean' || Number.isSafeInteger(item)) output[key] = item;
    if (typeof item === 'string' && item.length <= 256 && !/[\0\r\n]/.test(item)) output[key] = item;
  }
  return Object.keys(output).length ? output : undefined;
}

function encodeBinary(value) {
  if (Buffer.isBuffer(value) || value instanceof Uint8Array) {
    return { $binary: Buffer.from(value).toString('base64') };
  }
  if (Array.isArray(value)) return value.map(encodeBinary);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, encodeBinary(item)]));
  }
  return value;
}

function decodeBinary(value) {
  if (Array.isArray(value)) return value.map(decodeBinary);
  if (value && typeof value === 'object') {
    if (Object.keys(value).length === 1 && typeof value.$binary === 'string') {
      return Buffer.from(value.$binary, 'base64');
    }
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, decodeBinary(item)]));
  }
  return value;
}

module.exports = {
  CONNECTOR_CAPABILITIES,
  DEFAULT_DIRECTORY_LIST_ENTRIES,
  MAX_DIRECTORY_LIST_ENTRIES,
  MAX_FILE_BYTES,
  MAX_MESSAGE_BYTES,
  MAX_PROJECT_SYNC_BYTES,
  MAX_PROJECT_SYNC_FILES,
  MAX_REMOTE_PATH_BYTES,
  PROTOCOL_VERSION,
  PUBLIC_OPERATIONS,
  assertRequest,
  createError,
  createEvent,
  createRequest,
  createResult,
  decodeBinary,
  encodeBinary,
  protocolError,
  serializeError,
};
