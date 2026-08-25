'use strict';

const readline = require('node:readline');

const {
  MAX_MESSAGE_BYTES,
  assertRequest,
  createError,
  createEvent,
  createResult,
  decodeBinary,
  encodeBinary,
  protocolError,
} = require('./protocol');
const { ConnectorSessionManager } = require('./session-manager');

const MAX_QUEUED_STREAM_EVENTS = 256;
const MAX_QUEUED_STREAM_EVENT_BYTES = 8 * 1024 * 1024;
const MAX_DROP_NOTICE_SESSIONS = 64;

function runDaemon(options = {}) {
  const manager = options.manager || new ConnectorSessionManager(options.managerOptions);
  const channel = options.channel || createChannel(options.mode || inferMode());
  let closing = false;
  let closePromise = null;
  let signalHandler = null;

  const send = message => channel.send(encodeBinary(message));
  const onSessionEvent = event => send(createEvent('session.event', event));
  manager.on('sessionEvent', onSessionEvent);

  const close = async reason => {
    if (closePromise) return closePromise;
    closing = true;
    closePromise = (async () => {
      channel.stop?.();
      manager.off('sessionEvent', onSessionEvent);
      if (signalHandler) {
        process.off('SIGINT', signalHandler);
        process.off('SIGTERM', signalHandler);
      }
      await manager.closeAll();
      options.onClose?.(reason);
    })();
    return closePromise;
  };

  const handle = async rawMessage => {
    let request;
    try {
      request = assertRequest(decodeBinary(rawMessage));
      if (closing && request.method !== 'connector.shutdown') {
        throw protocolError('DAEMON_STOPPING', 'Connector daemon is stopping');
      }
      const result = await dispatch(manager, request.method, request.params || {});
      send(createResult(request.id, result));
      if (request.method === 'connector.shutdown') {
        setImmediate(() => void close('request'));
      }
    } catch (error) {
      send(createError(request?.id ?? rawMessage?.id ?? null, error));
    }
  };

  channel.start(message => handle(message), reason => void close(reason));
  send(createEvent('connector.ready', {
    pid: process.pid,
    capabilities: manager.capabilities(),
  }));

  signalHandler = signal => void close(signal).finally(() => {
    if (options.exitOnClose !== false) process.exit(0);
  });
  process.once('SIGINT', signalHandler);
  process.once('SIGTERM', signalHandler);

  return {
    manager,
    close,
    closed: () => closePromise,
  };
}

async function dispatch(manager, method, params) {
  switch (method) {
    case 'connector.capabilities':
      return manager.capabilities();
    case 'connector.status':
      return manager.status();
    case 'connector.listSerialPorts':
      return manager.listPorts();
    case 'connector.shutdown':
      return { shuttingDown: true };
    case 'session.connect':
      return manager.connect(params);
    case 'session.request':
      return manager.request(params);
    case 'session.disconnect':
      return manager.disconnect(params);
    default:
      throw protocolError('METHOD_NOT_FOUND', `Unknown connector method: ${method}`);
  }
}

function inferMode() {
  return typeof process.send === 'function' ? 'ipc' : 'stdio';
}

function createChannel(mode) {
  if (mode === 'ipc') return createIpcChannel();
  if (mode === 'stdio') return createStdioChannel();
  throw protocolError('INVALID_DAEMON_MODE', `Unsupported daemon mode: ${mode}`);
}

function createIpcChannel() {
  if (typeof process.send !== 'function') {
    throw protocolError('IPC_UNAVAILABLE', 'Node IPC is not available for this process');
  }
  let messageListener;
  let disconnectListener;
  let output;
  let incoming = Promise.resolve();
  return {
    start(onMessage, onClose) {
      output = createOutboundQueue({
        encode: encodeIpcMessage,
        write(payload, callback) {
          if (!process.connected) {
            callback(new Error('Node IPC is disconnected'));
            return false;
          }
          return process.send(payload, callback);
        },
        onError: () => onClose('ipc-write-error'),
      });
      messageListener = message => {
        if (serializedSize(message) > MAX_MESSAGE_BYTES) {
          output.send(createError(message?.id ?? null, protocolError(
            'MESSAGE_TOO_LARGE',
            'Request exceeds protocol message limit',
          )));
          return;
        }
        incoming = incoming.then(() => onMessage(message)).catch(() => undefined);
      };
      disconnectListener = () => onClose('ipc-disconnect');
      process.on('message', messageListener);
      process.once('disconnect', disconnectListener);
    },
    send(message) {
      output?.send(message);
    },
    stop() {
      if (messageListener) process.off('message', messageListener);
      if (disconnectListener) process.off('disconnect', disconnectListener);
      output?.stop();
    },
  };
}

function createStdioChannel() {
  let lines;
  let closeListener;
  let output;
  let requestPaused = false;
  let outputPaused = false;
  let stopped = false;
  const updateInputFlow = () => {
    if (!lines || stopped) return;
    if (requestPaused || outputPaused) lines.pause?.();
    else lines.resume?.();
  };
  return {
    start(onMessage, onClose) {
      output = createOutboundQueue({
        encode: encodeStdioMessage,
        write(payload, callback) {
          return process.stdout.write(payload, callback);
        },
        onFlowChange(paused) {
          outputPaused = paused;
          updateInputFlow();
        },
        onError: () => onClose('stdout-error'),
      });
      lines = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
      lines.on('line', line => {
        if (!line.trim()) return;
        if (Buffer.byteLength(line, 'utf8') > MAX_MESSAGE_BYTES) {
          output.send(createError(null, protocolError(
            'MESSAGE_TOO_LARGE',
            'Request exceeds protocol message limit',
          )));
          return;
        }
        let message;
        try {
          message = JSON.parse(line);
        } catch {
          const response = createError(null, protocolError('PARSE_ERROR', 'Invalid JSON request'));
          output.send(response);
          return;
        }
        requestPaused = true;
        updateInputFlow();
        Promise.resolve(onMessage(message)).finally(() => {
          requestPaused = false;
          updateInputFlow();
        });
      });
      closeListener = () => onClose('stdin-closed');
      lines.once('close', closeListener);
    },
    send(message) {
      output?.send(message);
    },
    stop() {
      stopped = true;
      if (lines && closeListener) lines.off('close', closeListener);
      lines?.close();
      output?.stop();
    },
  };
}

function createOutboundQueue(options) {
  const controlQueue = [];
  const eventQueue = [];
  let eventBytes = 0;
  let current = null;
  let stopped = false;
  let backpressured = false;
  const dropSummaries = new Map();
  let overflowDropSummary = null;

  const updateFlow = () => options.onFlowChange?.(
    backpressured
      || controlQueue.length > 0
      || current?.kind === 'control',
  );

  const prepare = message => {
    let encoded = options.encode(message);
    const droppable = isDroppableStreamEvent(message);
    if (encoded.bytes > MAX_MESSAGE_BYTES) {
      if (droppable) return { message, ...encoded, droppable, oversized: true };
      const fallback = createError(
        message?.id ?? null,
        protocolError('MESSAGE_TOO_LARGE', 'Response exceeds protocol message limit'),
      );
      encoded = options.encode(fallback);
      return { message: fallback, ...encoded, droppable: false, oversized: false };
    }
    return { message, ...encoded, droppable, oversized: false };
  };

  const recordDrop = item => {
    const sessionId = item.message?.params?.sessionId;
    const transport = item.message?.params?.transport;
    const sequence = item.message?.params?.sequence;
    let summary = typeof sessionId === 'string' ? dropSummaries.get(sessionId) : null;
    if (!summary && typeof sessionId === 'string' && dropSummaries.size < MAX_DROP_NOTICE_SESSIONS) {
      summary = { sessionId, transport, droppedMessages: 0, droppedBytes: 0, lastSequence: sequence };
      dropSummaries.set(sessionId, summary);
    }
    if (!summary) {
      overflowDropSummary ||= {
        sessionId: typeof sessionId === 'string' ? sessionId : null,
        transport,
        droppedMessages: 0,
        droppedBytes: 0,
        lastSequence: sequence,
        additionalSessionsOmitted: true,
      };
      summary = overflowDropSummary;
    }
    summary.droppedMessages += 1;
    summary.droppedBytes += item.bytes;
    if (Number.isSafeInteger(sequence)) summary.lastSequence = sequence;
  };

  const nextDropNotice = () => {
    const first = dropSummaries.entries().next();
    let summary;
    if (!first.done) {
      const [sessionId, value] = first.value;
      dropSummaries.delete(sessionId);
      summary = value;
    } else if (overflowDropSummary) {
      summary = overflowDropSummary;
      overflowDropSummary = null;
    } else {
      return null;
    }
    if (!summary.sessionId) {
      return {
        ...prepare(createEvent('connector.outputDropped', {
          droppedMessages: summary.droppedMessages,
          droppedBytes: summary.droppedBytes,
        })),
        kind: 'control',
      };
    }
    return {
      ...prepare(createEvent('session.event', {
        sessionId: summary.sessionId,
        ...(typeof summary.transport === 'string' ? { transport: summary.transport } : {}),
        ...(Number.isSafeInteger(summary.lastSequence) ? { sequence: summary.lastSequence } : {}),
        event: {
          type: 'connector.outputDropped',
          droppedMessages: summary.droppedMessages,
          droppedBytes: summary.droppedBytes,
          ...(summary.additionalSessionsOmitted ? { additionalSessionsOmitted: true } : {}),
        },
      })),
      kind: 'control',
    };
  };

  const pump = () => {
    if (stopped || current) return;
    current = controlQueue.shift() || nextDropNotice() || eventQueue.shift() || null;
    if (!current) {
      backpressured = false;
      updateFlow();
      return;
    }
    if (current.kind === 'event') eventBytes -= current.bytes;
    let completed = false;
    const complete = error => {
      if (completed) return;
      completed = true;
      const finished = current;
      current = null;
      backpressured = false;
      if (error) {
        stopped = true;
        controlQueue.length = 0;
        eventQueue.length = 0;
        eventBytes = 0;
        dropSummaries.clear();
        overflowDropSummary = null;
        options.onError?.(error, finished?.message);
        return;
      }
      updateFlow();
      queueMicrotask(pump);
    };
    try {
      const accepted = options.write(current.payload, complete);
      if (!completed) {
        backpressured = accepted === false;
        updateFlow();
      }
    } catch (error) {
      complete(error);
    }
  };

  return {
    send(message) {
      if (stopped) return false;
      const item = prepare(message);
      if (
        item.droppable
        && (
          item.oversized
          || eventQueue.length >= MAX_QUEUED_STREAM_EVENTS
          || eventBytes + item.bytes > MAX_QUEUED_STREAM_EVENT_BYTES
        )
      ) {
        recordDrop(item);
        pump();
        return false;
      }
      item.kind = item.droppable ? 'event' : 'control';
      if (item.kind === 'event') {
        eventQueue.push(item);
        eventBytes += item.bytes;
      } else {
        controlQueue.push(item);
      }
      updateFlow();
      pump();
      return true;
    },
    stop() {
      stopped = true;
      controlQueue.length = 0;
      eventQueue.length = 0;
      eventBytes = 0;
      dropSummaries.clear();
      overflowDropSummary = null;
      updateFlow();
    },
    stats() {
      return {
        controlMessages: controlQueue.length + (current?.kind === 'control' ? 1 : 0),
        streamEvents: eventQueue.length + (current?.kind === 'event' ? 1 : 0),
        streamEventBytes: eventBytes + (current?.kind === 'event' ? current.bytes : 0),
        droppedMessages: Array.from(
          dropSummaries.values(),
          summary => summary.droppedMessages,
        ).reduce((total, count) => total + count, overflowDropSummary?.droppedMessages || 0),
      };
    },
  };
}

function isDroppableStreamEvent(message) {
  if (message?.method !== 'session.event') return false;
  return [
    'terminal.output',
    'run.output',
    'console.output',
    'diagnostic.stderr',
    'preview.frame',
  ].includes(message.params?.event?.type);
}

function encodeStdioMessage(message) {
  const json = JSON.stringify(message);
  return { payload: `${json}\n`, bytes: Buffer.byteLength(json, 'utf8') };
}

function encodeIpcMessage(message) {
  return { payload: message, bytes: serializedSize(message) };
}

function serializedSize(value) {
  try {
    return Buffer.byteLength(JSON.stringify(value), 'utf8');
  } catch {
    return MAX_MESSAGE_BYTES + 1;
  }
}

module.exports = {
  MAX_QUEUED_STREAM_EVENTS,
  MAX_QUEUED_STREAM_EVENT_BYTES,
  createChannel,
  createOutboundQueue,
  dispatch,
  isDroppableStreamEvent,
  runDaemon,
};
