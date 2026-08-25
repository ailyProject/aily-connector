'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');

const {
  PROTOCOL_VERSION,
  assertRequest,
  decodeBinary,
  encodeBinary,
  serializeError,
} = require('../src/protocol');

test('protocol accepts only the supported version and object params', () => {
  assert.deepEqual(
    assertRequest({ protocolVersion: PROTOCOL_VERSION, id: '1', method: 'connector.status', params: {} }),
    { protocolVersion: PROTOCOL_VERSION, id: '1', method: 'connector.status', params: {} },
  );
  assert.throws(
    () => assertRequest({ protocolVersion: 99, id: '1', method: 'connector.status', params: {} }),
    error => error.code === 'PROTOCOL_VERSION_MISMATCH',
  );
  assert.throws(
    () => assertRequest({ protocolVersion: PROTOCOL_VERSION, id: '1', method: 'x', params: [] }),
    error => error.code === 'INVALID_REQUEST',
  );
});

test('binary payloads use explicit base64 envelopes', () => {
  const encoded = encodeBinary({ frame: Buffer.from([0, 1, 2, 255]) });
  assert.deepEqual(encoded, { frame: { $binary: 'AAEC/w==' } });
  assert.deepEqual(decodeBinary(encoded), { frame: Buffer.from([0, 1, 2, 255]) });
});

test('public errors omit stack, cause, secrets, and unknown details', () => {
  const error = new Error('failed\nwith details');
  error.code = 'AUTH_FAILED';
  error.password = 'secret';
  error.details = {
    phase: 'connect',
    fingerprint: 'SHA256:abc',
    privateKey: 'secret',
  };
  const result = serializeError(error);
  assert.deepEqual(result, {
    code: 'AUTH_FAILED',
    message: 'failed with details',
    details: { phase: 'connect', fingerprint: 'SHA256:abc' },
  });
  assert.equal('stack' in result, false);
});
