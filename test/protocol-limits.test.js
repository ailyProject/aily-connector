'use strict';

const assert = require('node:assert/strict');
const { PassThrough } = require('node:stream');
const test = require('node:test');

const {
  CONNECTOR_CAPABILITIES,
  DEFAULT_DIRECTORY_LIST_ENTRIES,
  MAX_DIRECTORY_LIST_ENTRIES,
  MAX_FILE_BYTES,
  MAX_MESSAGE_BYTES,
  MAX_PROJECT_SYNC_BYTES,
  MAX_PROJECT_SYNC_FILES,
  MAX_REMOTE_PATH_BYTES,
} = require('../src/protocol');
const {
  normalizeDirectoryLimit,
  normalizeDirectoryListing,
  normalizeFileReadResult,
} = require('../src/session-manager');
const { buildHelperSource } = require('../src/runtime/linux-serial-shell/helper-source');
const { ChunkedFileTransfer } = require('../src/runtime/linux-serial-shell/file-transfer');
const {
  LinuxSshDriver,
  SSH_COMMAND_STDOUT_LIMIT_BYTES,
  SSH_FILE_PROTOCOL_LINE_LIMIT_BYTES,
  SSH_FILE_PROTOCOL_MESSAGE_LIMIT,
  SSH_FILE_PROTOCOL_STDERR_LIMIT_BYTES,
  SshFileProtocol,
} = require('../src/runtime/linux-ssh/driver');

test('published transfer limits leave safe room inside a daemon JSON message', () => {
  assert.deepEqual(CONNECTOR_CAPABILITIES.limits, {
    daemonMessageBytes: MAX_MESSAGE_BYTES,
    fileTransferBytes: MAX_FILE_BYTES,
    projectSyncTotalBytes: MAX_PROJECT_SYNC_BYTES,
    projectSyncFiles: MAX_PROJECT_SYNC_FILES,
    remotePathBytes: MAX_REMOTE_PATH_BYTES,
    directoryEntriesDefault: DEFAULT_DIRECTORY_LIST_ENTRIES,
    directoryEntriesMax: MAX_DIRECTORY_LIST_ENTRIES,
  });

  // Base64 adds at most four bytes per source triplet (plus per-file padding).
  // JSON escaping can expand every one-byte path character to six bytes.
  const worstCaseProjectRequestBytes = (
    (4 * Math.ceil(MAX_PROJECT_SYNC_BYTES / 3))
    + (4 * MAX_PROJECT_SYNC_FILES)
    + (6 * MAX_REMOTE_PATH_BYTES * (MAX_PROJECT_SYNC_FILES + 1))
    + (256 * MAX_PROJECT_SYNC_FILES)
    + 4096
  );
  assert.ok(worstCaseProjectRequestBytes < MAX_MESSAGE_BYTES);
  assert.ok((4 * Math.ceil(MAX_FILE_BYTES / 3)) + 4096 < MAX_MESSAGE_BYTES);
});

test('files.list validates its limit and rejects oversized results instead of truncating', () => {
  assert.equal(normalizeDirectoryLimit(undefined), DEFAULT_DIRECTORY_LIST_ENTRIES);
  assert.equal(normalizeDirectoryLimit(MAX_DIRECTORY_LIST_ENTRIES), MAX_DIRECTORY_LIST_ENTRIES);
  assert.throws(
    () => normalizeDirectoryLimit(MAX_DIRECTORY_LIST_ENTRIES + 1),
    error => error.code === 'INVALID_REQUEST',
  );
  assert.throws(
    () => normalizeDirectoryListing({ entries: [{}, {}] }, 1),
    error => error.code === 'DIRECTORY_TOO_LARGE',
  );
});

test('public file reads enforce the same 8 MiB limit as writes', () => {
  assert.equal(
    normalizeFileReadResult({ dataBase64: Buffer.alloc(16).toString('base64') }).dataBase64.length,
    24,
  );
  assert.throws(
    () => normalizeFileReadResult({
      dataBase64: Buffer.alloc(MAX_FILE_BYTES + 1).toString('base64'),
    }),
    error => error.code === 'FILE_TOO_LARGE',
  );
});

test('serial file listing sends the limit and rejects a non-conforming helper result', async () => {
  const calls = [];
  const transfer = new ChunkedFileTransfer({
    request: async (operation, params) => {
      calls.push({ operation, params });
      return { entries: [{ name: 'a' }, { name: 'b' }] };
    },
  });
  await assert.rejects(
    transfer.list('/tmp', 1),
    error => error.code === 'DIRECTORY_TOO_LARGE',
  );
  assert.deepEqual(calls[0], {
    operation: 'file.list',
    params: { path: '/tmp', limit: 1 },
  });
});

test('serial helper bounds directory enumeration before building the response', () => {
  const source = buildHelperSource({ magic: Buffer.alloc(16, 0x61) });
  assert.match(source, /MAX_DIRECTORY_LIST_ENTRIES = 5000/);
  assert.match(source, /with os\.scandir\(path\) as iterator:/);
  assert.match(source, /if len\(names\) > limit:/);
  assert.match(source, /send_error\(request, "DIRECTORY_TOO_LARGE", error\)/);
});

test('SSH SFTP listing rejects directories larger than the requested limit', async () => {
  const driver = new LinuxSshDriver();
  const sftp = {
    readdir(_path, callback) {
      callback(null, [
        { filename: 'a', attrs: {} },
        { filename: 'b', attrs: {} },
      ]);
    },
  };
  await assert.rejects(
    driver.sftpOperation(sftp, 'listDir', { path: '/tmp', limit: 1 }),
    error => error.code === 'DIRECTORY_TOO_LARGE',
  );
});

test('SSH command capture destroys the channel when stdout exceeds its hard limit', async () => {
  const stream = createSshStream();
  const driver = new LinuxSshDriver();
  driver.state = 'connected';
  driver.client = {
    exec(_command, _options, callback) {
      callback(null, stream);
    },
  };
  const result = driver.execCommand('printf test');
  await new Promise(resolve => setImmediate(resolve));
  stream.write(Buffer.alloc(SSH_COMMAND_STDOUT_LIMIT_BYTES + 1));
  await assert.rejects(result, /stdout exceeded/);
  assert.equal(stream.destroyed, true);
});

test('SSH file protocol rejects oversized lines, stderr, and queued messages', async t => {
  await t.test('line', async () => {
    const stream = createSshStream();
    const protocol = new SshFileProtocol(stream, '__MARKER__', 1000);
    stream.write(Buffer.alloc(SSH_FILE_PROTOCOL_LINE_LIMIT_BYTES + 1, 0x61));
    await assert.rejects(protocol.readMessage(), /line exceeded/);
    assert.equal(stream.destroyed, true);
  });

  await t.test('stderr', async () => {
    const stream = createSshStream();
    const protocol = new SshFileProtocol(stream, '__MARKER__', 1000);
    stream.stderr.write(Buffer.alloc(SSH_FILE_PROTOCOL_STDERR_LIMIT_BYTES + 1));
    await assert.rejects(protocol.readMessage(), /stderr exceeded/);
    assert.equal(stream.destroyed, true);
  });

  await t.test('message queue', async () => {
    const stream = createSshStream();
    const protocol = new SshFileProtocol(stream, '__MARKER__', 1000);
    const lines = Array.from(
      { length: SSH_FILE_PROTOCOL_MESSAGE_LIMIT + 1 },
      () => '__MARKER__{"type":"result"}\n',
    ).join('');
    stream.write(lines);
    await assert.rejects(protocol.readMessage(), /queued more than/);
    assert.equal(stream.destroyed, true);
  });
});

function createSshStream() {
  const stream = new PassThrough();
  stream.stderr = new PassThrough();
  stream.close = () => stream.destroy();
  return stream;
}
