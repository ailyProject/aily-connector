'use strict';

const { EventEmitter } = require('node:events');
const { randomBytes, randomUUID } = require('node:crypto');
const { StringDecoder } = require('node:string_decoder');

const {
  RUNTIME_ERROR_CODES,
  RuntimeError,
  runtimeError,
} = require('../runtime-errors');
const { normalizeCapabilities } = require('../linux-shared/capabilities');
const {
  buildBase64HelperBootstrap,
  buildHelperStartCommand,
} = require('./bootstrap');
const {
  getBootStartScriptPath,
  getManagedAutostartPaths,
  renderBootStartScript,
} = require('./autostart');
const { ChunkedFileTransfer } = require('./file-transfer');
const { buildHelperSource } = require('./helper-source');
const { JpegPreviewLimiter } = require('./preview');
const {
  FrameDecoder,
  TYPES,
  createProtocolMagic,
  encodeFrame,
} = require('./protocol');
const {
  buildShellNonceCommand,
  createShellNonce,
  createShellNotDetectedError,
  detectShellPrompt,
  ShellNonceDetector,
} = require('./shell');

function defaultPortFactory(options) {
  return require('../../serial-port').createSerialPort(options);
}

function callPort(port, method, ...args) {
  return new Promise((resolve, reject) => {
    if (!port || typeof port[method] !== 'function') {
      reject(new Error(`serial port does not implement ${method}`));
      return;
    }
    port[method](...args, (error, value) => (error ? reject(error) : resolve(value)));
  });
}

function waitWithTimeout(promise, timeoutMs, createError) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(createError()), timeoutMs);
    }),
  ]).finally(() => clearTimeout(timer));
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((resolvePromise, rejectPromise) => {
    resolve = resolvePromise;
    reject = rejectPromise;
  });
  return { promise, reject, resolve };
}

function requiredInteger(value, label, min, max) {
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new TypeError(`${label} must be an integer between ${min} and ${max}`);
  }
  return value;
}

function defaultCapabilities(sessionDirectory) {
  return normalizeCapabilities({
    platform: 'linux',
    hostname: '',
    architecture: '',
    pythonVersion: '',
    homeDirectory: '',
    writableWorkspace: sessionDirectory,
    pty: true,
    shell: true,
    terminalResize: true,
    processGroups: true,
    files: 'agent',
    autostart: 'none',
    preview: {
      available: false,
      transports: ['serial-framed'],
    },
  });
}

function rawConsoleCapabilities() {
  return normalizeCapabilities({
    platform: 'linux',
    pty: false,
    shell: true,
    terminalResize: false,
    processGroups: false,
    files: 'none',
    autostart: 'none',
    preview: { available: false, transports: [] },
  });
}

function normalizeRuntimeError(error, fallbackCode, message, details = {}) {
  if (error instanceof RuntimeError) return error;
  return runtimeError(fallbackCode, message, {
    cause: error,
    details,
  });
}

const SHELL_COMMAND_TERMINATOR = '\r';

class LinuxSerialShellDriver extends EventEmitter {
  constructor({
    portFactory = defaultPortFactory,
    agentRequest,
    nonce = createShellNonce(),
    nonceTimeoutMs = 1500,
    bootstrapTimeoutMs = 5000,
    requestTimeoutMs = 5000,
    protocolMagic = createProtocolMagic(),
    helperPath,
    sessionDirectory,
    helperSource,
    fileChunkSize,
    maxFileSize,
    previewFps = 2,
    previewBytesPerSecond,
    leaseIntervalMs = 5_000,
    leaseFailureLimit = 2,
  } = {}) {
    super();
    this.id = 'linux-serial-shell';
    this.portFactory = portFactory;
    this.agentRequest = agentRequest;
    this.nonce = nonce;
    this.nonceTimeoutMs = nonceTimeoutMs;
    this.bootstrapTimeoutMs = bootstrapTimeoutMs;
    this.requestTimeoutMs = requestTimeoutMs;
    this.protocolMagic = Buffer.from(protocolMagic);
    this.sessionId = randomBytes(8).toString('hex');
    this.helperPath = helperPath || `/tmp/aily-serial-helper-${this.sessionId}.py`;
    this.sessionDirectory = sessionDirectory || `/tmp/aily-runtime/${this.sessionId}`;
    this.helperSource = helperSource || buildHelperSource({
      magic: this.protocolMagic,
      helperPath: this.helperPath,
      sessionDirectory: this.sessionDirectory,
      ...(maxFileSize === undefined ? {} : { maxFileSize }),
      ...(previewBytesPerSecond === undefined ? {} : { previewBytesPerSecond }),
    });
    this.port = null;
    this.connected = false;
    this.connecting = false;
    this.disconnecting = false;
    this._remoteDisconnectHandled = false;
    this.mode = 'closed';
    this.endpoint = null;
    this.activeRun = null;
    this.completedRunIds = new Set();
    this.previewRunning = false;
    this.capabilities = defaultCapabilities(this.sessionDirectory);
    this.lastHeartbeatAt = null;
    this.leaseIntervalMs = leaseIntervalMs;
    this.leaseFailureLimit = leaseFailureLimit;
    this._leaseTimer = null;
    this._leaseRequestPending = false;
    this._leaseFailures = 0;
    this._onData = null;
    this._onPortError = null;
    this._onPortClose = null;
    this._shellBuffer = '';
    this._rawTextDecoder = new StringDecoder('utf8');
    this._shellTextDecoder = new StringDecoder('utf8');
    this._runTextDecoder = new StringDecoder('utf8');
    this._terminalTextDecoder = new StringDecoder('utf8');
    this._nonceDetector = new ShellNonceDetector(this.nonce);
    this._probeWaiter = null;
    this._bootstrapWaiter = null;
    this._readyWaiter = null;
    this._upgradePromise = null;
    this._upgradeAbortController = null;
    this._requestSequence = 1;
    this._pendingRequests = new Map();
    this._writeChain = Promise.resolve();
    this.decoder = new FrameDecoder({
      magic: this.protocolMagic,
      onDesync: info => {
        if (info.reason !== 'noise') this.emit('protocolDesync', info);
      },
    });
    this.previewLimiter = new JpegPreviewLimiter({
      fps: previewFps,
      ...(previewBytesPerSecond === undefined ? {} : { bytesPerSecond: previewBytesPerSecond }),
      onFrame: data => this.emit('frame', { data }),
    });
    this.fileTransfer = new ChunkedFileTransfer({
      request: (action, params) => this.requestAgent(action, params),
      ...(fileChunkSize === undefined ? {} : { chunkSize: fileChunkSize }),
      ...(maxFileSize === undefined ? {} : { maxFileSize }),
    });
  }

  async connect({
    port,
    baudRate = 115200,
    skipProbe = false,
    skipBootstrap = false,
    allowRawConsole = true,
  } = {}) {
    if (typeof port !== 'string' || !port.trim()) {
      throw runtimeError(RUNTIME_ERROR_CODES.INVALID_ENDPOINT, 'serial port path is required');
    }
    if (this.connected) return this.status();
    if (this.connecting) {
      throw runtimeError(RUNTIME_ERROR_CODES.RUNTIME_UNAVAILABLE, 'serial connection is already in progress');
    }
    baudRate = requiredInteger(Number(baudRate), 'baudRate', 1_200, 12_000_000);

    this.connecting = true;
    this._remoteDisconnectHandled = false;
    this.endpoint = { port, baudRate };
    this.configureForBaudRate(baudRate);
    this.resetTextDecoders();
    this.port = this.portFactory({ path: port, baudRate, autoOpen: false });
    this.installPortListeners();
    try {
      await callPort(this.port, 'open');
      if (!skipProbe) {
        try {
          await this.probeShell();
        } catch (error) {
          if (!allowRawConsole || error?.code !== RUNTIME_ERROR_CODES.SHELL_NOT_DETECTED) {
            throw error;
          }
          this.mode = 'raw';
          this.connected = true;
          this.capabilities = rawConsoleCapabilities();
          this.emit('state', 'raw-console');
          this.emit('event', {
            event: 'serialLoginRequired',
            params: { port, baudRate },
          });
          return this.status();
        }
      }
      if (!skipBootstrap) {
        await this.bootstrapHelper();
      } else {
        this.mode = 'framed';
      }
      this.connected = true;
      this.startLeaseHeartbeat();
      this.emit('state', 'connected');
      return this.status();
    } catch (error) {
      await this.closePort();
      this.endpoint = null;
      this.mode = 'closed';
      throw normalizeRuntimeError(
        error,
        RUNTIME_ERROR_CODES.RUNTIME_UNAVAILABLE,
        'Unable to initialize the Linux serial shell runtime',
        { phase: 'connect', retryable: true },
      );
    } finally {
      this.connecting = false;
    }
  }

  installPortListeners() {
    this._onData = chunk => this.handlePortData(Buffer.from(chunk));
    this._onPortError = error => this.handleRemoteDisconnect(error);
    this._onPortClose = () => this.handleRemoteDisconnect();
    this.port.on?.('data', this._onData);
    this.port.on?.('error', this._onPortError);
    this.port.on?.('close', this._onPortClose);
  }

  handleRemoteDisconnect(error) {
    if (this.disconnecting || this._remoteDisconnectHandled) return;
    this._remoteDisconnectHandled = true;
    const port = this.port;
    this.stopLeaseHeartbeat();
    const sessionError = normalizeRuntimeError(
      error,
      RUNTIME_ERROR_CODES.SESSION_CLOSED,
      'The serial device disconnected unexpectedly',
      { phase: 'serial-port', retryable: true },
    );
    this.cancelUpgrade(sessionError);
    this.rejectPendingWork(sessionError);
    this.clearRemoteSession();
    if (error && port?.isOpen) {
      void callPort(port, 'close').catch(() => undefined);
    }
    this.emit('runtimeError', sessionError);
    this.emit('disconnected');
    this.emit('state', 'disconnected');
  }

  rejectPendingWork(error) {
    this.rejectPendingRequests(error);
    for (const waiter of [this._probeWaiter, this._bootstrapWaiter, this._readyWaiter]) {
      waiter?.reject?.(error);
    }
    this._probeWaiter = null;
    this._bootstrapWaiter = null;
    this._readyWaiter = null;
  }

  clearRemoteSession() {
    this.stopLeaseHeartbeat();
    this.connected = false;
    this.connecting = false;
    this.endpoint = null;
    this.mode = 'closed';
    this.activeRun = null;
    this.previewRunning = false;
    this.previewLimiter.clearPending();
    this.detachPort();
  }

  detachPort() {
    const port = this.port;
    if (!port) return;
    if (this._onData) port.off?.('data', this._onData);
    if (this._onPortError) port.off?.('error', this._onPortError);
    if (this._onPortClose) port.off?.('close', this._onPortClose);
    this.port = null;
    this._onData = null;
    this._onPortError = null;
    this._onPortClose = null;
  }

  throwIfUpgradeCancelled(signal) {
    if (!signal?.aborted) return;
    if (signal.reason instanceof Error) throw signal.reason;
    throw runtimeError(
      RUNTIME_ERROR_CODES.SESSION_CLOSED,
      'The serial helper upgrade was cancelled',
    );
  }

  cancelUpgrade(error) {
    const operation = this._upgradePromise;
    const controller = this._upgradeAbortController;
    if (controller && !controller.signal.aborted) controller.abort(error);
    for (const waiter of [this._probeWaiter, this._bootstrapWaiter, this._readyWaiter]) {
      waiter?.reject?.(error);
    }
    return operation;
  }

  async probeShell(signal) {
    this.throwIfUpgradeCancelled(signal);
    this.mode = 'shell';
    this._shellBuffer = '';
    this._nonceDetector = new ShellNonceDetector(this.nonce);
    this._probeWaiter = {
      ...deferred(),
      nonceSent: false,
    };
    await this.writeRaw(SHELL_COMMAND_TERMINATOR);
    try {
      await waitWithTimeout(
        this._probeWaiter.promise,
        this.nonceTimeoutMs,
        () => createShellNotDetectedError(),
      );
    } finally {
      this._probeWaiter = null;
    }
    this.throwIfUpgradeCancelled(signal);
  }

  async bootstrapHelper(signal) {
    this.throwIfUpgradeCancelled(signal);
    const bootstrap = buildBase64HelperBootstrap(this.helperSource, this.helperPath);
    this._bootstrapWaiter = deferred();
    this._bootstrapWaiter.marker = bootstrap.shaMarker;
    for (const command of bootstrap.commands) {
      this.throwIfUpgradeCancelled(signal);
      await this.writeRaw(`${command}${SHELL_COMMAND_TERMINATOR}`);
    }
    try {
      await waitWithTimeout(
        this._bootstrapWaiter.promise,
        this.bootstrapTimeoutMs,
        () => runtimeError(
          RUNTIME_ERROR_CODES.PYTHON3_NOT_FOUND,
          'The helper could not be verified with python3 on the board',
          {
            details: {
              phase: 'helper-upload',
              suggestion: 'Verify that python3 and base64 are available on WalnutPi.',
              retryable: true,
            },
          },
        ),
      );
    } finally {
      this._bootstrapWaiter = null;
    }
    this.throwIfUpgradeCancelled(signal);

    this.mode = 'framed';
    this.decoder.reset();
    this._readyWaiter = deferred();
    await this.writeRaw(`${buildHelperStartCommand(this.helperPath)}${SHELL_COMMAND_TERMINATOR}`);
    try {
      await waitWithTimeout(
        this._readyWaiter.promise,
        this.bootstrapTimeoutMs,
        () => runtimeError(
          RUNTIME_ERROR_CODES.PROTOCOL_DESYNC,
          'The serial helper did not enter framed mode',
          {
            details: {
              phase: 'helper-start',
              retryable: true,
            },
          },
        ),
      );
    } finally {
      this._readyWaiter = null;
    }
    this.throwIfUpgradeCancelled(signal);
    this.startLeaseHeartbeat();
  }

  configureForBaudRate(baudRate) {
    const bytesPerSecond = Math.max(1, Number(baudRate) / 10);
    const safeChunkSize = Math.max(
      256,
      Math.min(this.fileTransfer.chunkSize, Math.floor(bytesPerSecond * 3)),
    );
    this.fileTransfer.chunkSize = safeChunkSize;
    const encodedFrameBytes = Math.ceil((safeChunkSize * 4) / 3) + 2_048;
    const frameWireMs = Math.ceil((encodedFrameBytes * 10 * 1_000) / Number(baudRate));
    if (Number.isFinite(frameWireMs)) {
      this.requestTimeoutMs = Math.max(this.requestTimeoutMs, frameWireMs * 3 + 5_000);
    }
  }

  resetTextDecoders() {
    this._rawTextDecoder = new StringDecoder('utf8');
    this._shellTextDecoder = new StringDecoder('utf8');
    this._runTextDecoder = new StringDecoder('utf8');
    this._terminalTextDecoder = new StringDecoder('utf8');
  }

  upgradeToFramed() {
    this.ensurePortConnected();
    if (this._upgradePromise) return this._upgradePromise;
    if (this.mode === 'framed') return Promise.resolve(this.status());
    const controller = new AbortController();
    this._upgradeAbortController = controller;
    const operation = this.performUpgradeToFramed(controller.signal);
    this._upgradePromise = operation;
    operation.then(
      () => this.finishUpgrade(operation, controller),
      () => this.finishUpgrade(operation, controller),
    );
    return operation;
  }

  finishUpgrade(operation, controller) {
    if (this._upgradePromise !== operation) return;
    this._upgradePromise = null;
    if (this._upgradeAbortController === controller) this._upgradeAbortController = null;
  }

  async performUpgradeToFramed(signal) {
    try {
      await this.probeShell(signal);
      await this.bootstrapHelper(signal);
      this.throwIfUpgradeCancelled(signal);
      this.connected = true;
      this.emit('state', 'connected');
      return this.status();
    } catch (error) {
      if (
        !signal.aborted
        && !this.disconnecting
        && !this._remoteDisconnectHandled
        && this.connected
        && this.port?.isOpen
      ) {
        this.mode = 'raw';
        this.capabilities = rawConsoleCapabilities();
      }
      throw error;
    }
  }

  handlePortData(data) {
    if (this.mode === 'raw') {
      const text = this._rawTextDecoder.write(data);
      this.emit('event', {
        event: 'shellOutput',
        params: { text, rawConsole: true },
      });
      return;
    }
    if (this.mode === 'shell') {
      this.handleShellData(data);
      return;
    }
    if (this.mode !== 'framed') return;
    for (const frame of this.decoder.push(data)) this.handleFrame(frame);
  }

  handleShellData(data) {
    const text = this._shellTextDecoder.write(data);
    this._shellBuffer = `${this._shellBuffer}${text}`.slice(-8192);
    this.emit('output', text);

    if (this._bootstrapWaiter && this._shellBuffer.includes(this._bootstrapWaiter.marker)) {
      this._bootstrapWaiter.resolve();
    }

    const waiter = this._probeWaiter;
    if (!waiter) return;
    if (this._nonceDetector.push(data)) {
      waiter.resolve();
      return;
    }
    const prompt = detectShellPrompt(this._shellBuffer);
    if (prompt === 'login') {
      waiter.reject(createShellNotDetectedError(
        'A login prompt was found instead of an authenticated shell. Connect the WalnutPi SERIAL-A port and log in before retrying.',
      ));
      return;
    }
    if (prompt === 'shell' && !waiter.nonceSent) {
      waiter.nonceSent = true;
      this.writeRaw(`${buildShellNonceCommand(this.nonce)}${SHELL_COMMAND_TERMINATOR}`).catch(waiter.reject);
    }
  }

  handleFrame(frame) {
    this.emit('protocolFrame', frame);
    if (frame.type === TYPES.HEARTBEAT) {
      this.lastHeartbeatAt = Date.now();
      return;
    }
    if (frame.type === TYPES.PREVIEW) {
      if (!this.previewRunning) return;
      try {
        this.previewLimiter.push(frame.payload);
      } catch (error) {
        this.emit('runtimeError', normalizeRuntimeError(
          error,
          RUNTIME_ERROR_CODES.PROTOCOL_DESYNC,
          'Invalid preview frame received from the board',
          { phase: 'preview-frame', retryable: true },
        ));
      }
      return;
    }
    if (frame.type === TYPES.TERMINAL) {
      this.emitScriptOutput(this._runTextDecoder.write(frame.payload), this.activeRun?.runId);
      return;
    }
    if (frame.type === TYPES.SHELL) {
      this.emit('event', {
        event: 'shellOutput',
        params: { text: this._terminalTextDecoder.write(frame.payload), rawConsole: false },
      });
      return;
    }
    if (![TYPES.CONTROL, TYPES.FILE, TYPES.ACK, TYPES.ERROR].includes(frame.type)) return;

    let message;
    try {
      message = JSON.parse(frame.payload.toString('utf8'));
    } catch (error) {
      this.emit('runtimeError', runtimeError(
        RUNTIME_ERROR_CODES.PROTOCOL_DESYNC,
        'The serial helper sent invalid JSON',
        {
          cause: error,
          details: { phase: 'frame-json', retryable: true },
        },
      ));
      return;
    }

    if (message.replyTo !== undefined && message.replyTo !== null) {
      const pending = this._pendingRequests.get(String(message.replyTo));
      if (pending) {
        this._pendingRequests.delete(String(message.replyTo));
        clearTimeout(pending.timer);
        if (frame.type === TYPES.ERROR) {
          pending.reject(runtimeError(
            message.code || RUNTIME_ERROR_CODES.RUNTIME_UNAVAILABLE,
            message.message || 'The serial helper rejected the request',
          ));
        } else {
          pending.resolve(message.result ?? message);
        }
      }
      return;
    }

    if (frame.type === TYPES.ERROR) {
      this.emit('runtimeError', runtimeError(
        message.code || RUNTIME_ERROR_CODES.RUNTIME_UNAVAILABLE,
        message.message || 'The serial helper reported an error',
      ));
      return;
    }
    this.handleHelperEvent(message);
  }

  handleHelperEvent(message) {
    if (message.event === 'ready') {
      this.capabilities = normalizeCapabilities(message.capabilities || {});
      this._readyWaiter?.resolve(this.capabilities);
      return;
    }
    if (message.event === 'shellState') {
      if (message.state === 'opened') this._terminalTextDecoder = new StringDecoder('utf8');
      if (message.state === 'closed') {
        const tail = this._terminalTextDecoder.end();
        if (tail) this.emit('event', {
          event: 'shellOutput',
          params: { text: tail, rawConsole: false },
        });
      }
      this.emit('event', { event: 'shellState', params: message });
      return;
    }
    if (message.event === 'started') {
      if (this.completedRunIds.has(message.runId)) return;
      const metadata = {
        runId: message.runId,
        token: message.token,
        pid: message.pid,
        pgid: message.pgid,
        starttime: String(message.starttime),
      };
      if (this.activeRun?.runId === message.runId) {
        Object.assign(this.activeRun, metadata, { lifecycle: 'started' });
      } else {
        this.activeRun = { ...metadata, lifecycle: 'started' };
      }
      this._runTextDecoder = new StringDecoder('utf8');
      this.emitScriptState({ state: 'started', ...metadata });
      return;
    }
    if (message.event === 'output') {
      const text = message.dataBase64
        ? this._runTextDecoder.write(Buffer.from(message.dataBase64, 'base64'))
        : String(message.text || '');
      this.emitScriptOutput(text, message.runId);
      return;
    }
    if (message.event === 'exited') {
      if (this.completedRunIds.has(message.runId)) return;
      const run = this.activeRun?.runId === message.runId ? this.activeRun : null;
      const wasStopping = run?.lifecycle === 'stopping';
      if (run) this.activeRun = null;
      const tail = this._runTextDecoder.end();
      if (tail) this.emitScriptOutput(tail, message.runId);
      this.rememberCompletedRun(message.runId);
      if (wasStopping) return;
      const exitCode = message.exitCode ?? null;
      const failed = exitCode !== 0;
      this.emitScriptState({
        state: failed ? 'error' : 'finished',
        runId: message.runId,
        exitCode,
        ...(message.signal ? { signal: message.signal } : {}),
        ...(failed ? {
          message: message.signal
            ? `Script exited after signal ${message.signal}`
            : `Script exited with exit code ${exitCode}`,
        } : {}),
      });
    }
  }

  rememberCompletedRun(runId) {
    if (!runId) return;
    this.completedRunIds.add(runId);
    if (this.completedRunIds.size > 64) {
      this.completedRunIds.delete(this.completedRunIds.values().next().value);
    }
  }

  emitScriptOutput(text, runId = this.activeRun?.runId) {
    if (!text) return;
    this.emit('output', text);
    this.emit('event', {
      event: 'scriptOutput',
      params: {
        text,
        ...(runId ? { runId } : {}),
      },
    });
  }

  emitScriptState(params) {
    this.emit('state', params.state);
    this.emit('event', {
      event: 'scriptState',
      params,
    });
  }

  status() {
    const boardInfo = this.endpoint ? { ...this.endpoint } : null;
    return {
      state: this.connected ? 'connected' : (this.connecting ? 'connecting' : 'disconnected'),
      connected: this.connected,
      transport: 'serial-shell',
      port: this.endpoint?.port || this.port?.path || null,
      endpoint: boardInfo,
      boardInfo,
      capabilities: this.capabilities,
      mode: this.mode,
      activeRun: this.activeRun ? {
        runId: this.activeRun.runId,
        pid: this.activeRun.pid,
        pgid: this.activeRun.pgid,
      } : null,
      previewRunning: this.previewRunning,
    };
  }

  async request(method, params = {}) {
    if (method === 'status') return this.status();
    if (method === 'device.upgrade') return this.upgradeToFramed();
    if (method.startsWith('terminal.')) {
      this.ensurePortConnected();
      return this.requestTerminal(method, params);
    }
    this.ensureConnected();
    switch (method) {
      case 'terminalInput':
        return this.terminalInput(params.text);
      case 'terminalSetSize':
        return this.resizeTerminal(params.columns, params.rows);
      case 'runScript':
        return this.runScript(params);
      case 'io.fileExec':
        return this.fileExec(params);
      case 'stopScript':
        return this.stopScript();
      case 'writeFile':
      case 'io.writeFile':
        return this.fileTransfer.writeFile(
          params.path,
          Buffer.from(params.dataBase64 || '', 'base64'),
          params,
        );
      case 'readFile':
      case 'io.readFile': {
        const result = await this.fileTransfer.readFile(params.path);
        return { ...result, dataBase64: result.data.toString('base64') };
      }
      case 'io.listDir':
        return this.fileTransfer.list(params.path, params.limit);
      case 'io.stat':
      case 'io.queryFileStat':
        return this.fileTransfer.stat(params.path);
      case 'io.deleteFile':
        return this.fileTransfer.delete(params.path);
      case 'io.renameFile':
        return this.fileTransfer.rename(params.oldPath, params.newPath);
      case 'io.mkdir':
        return this.fileTransfer.mkdir(params.path, params.recursive !== false);
      case 'io.rmdir':
        return this.fileTransfer.rmdir(params.path);
      case 'installAutostart':
        return this.installAutostart(params, 'autostart.install');
      case 'updateAutostart':
        return this.installAutostart(params, 'autostart.update');
      case 'autostartStatus':
      case 'statusAutostart':
        return this.autostartStatus(params);
      case 'removeAutostart':
        return this.removeAutostart(params);
      case 'startPreview':
        return this.startPreview(params);
      case 'stopPreview':
        return this.stopPreview();
      case 'getCapabilities':
        return this.capabilities;
      default:
        return this.requestAgent(method, params);
    }
  }

  ensureConnected() {
    if (!this.connected || !this.port || !this.port.isOpen || this.mode !== 'framed') {
      throw runtimeError(
        RUNTIME_ERROR_CODES.SESSION_CLOSED,
        'The linux-serial-shell session is closed',
      );
    }
  }

  ensurePortConnected() {
    if (!this.connected || !this.port || !this.port.isOpen || this.mode === 'closed') {
      throw runtimeError(
        RUNTIME_ERROR_CODES.SESSION_CLOSED,
        'The serial console session is closed',
      );
    }
  }

  async requestTerminal(method, params = {}) {
    if (this.mode === 'raw' || this.mode === 'shell') {
      if (method === 'terminal.open') return { opened: true, rawConsole: true };
      if (method === 'terminal.write') {
        const text = typeof params.text === 'string' ? params.text : '';
        await this.writeRaw(text);
        return { accepted: true, rawConsole: true };
      }
      if (method === 'terminal.resize') {
        return { resized: false, rawConsole: true, reason: 'UART console size is not negotiated before helper upgrade' };
      }
      if (method === 'terminal.close') return { closed: false, rawConsole: true };
    }
    if (method === 'terminal.open') {
      return this.requestAgent('shell.open', {
        columns: params.columns || 80,
        rows: params.rows || 24,
        term: params.term || 'xterm-256color',
      });
    }
    if (method === 'terminal.write') {
      const text = typeof params.text === 'string' ? params.text : '';
      return this.requestAgent('shell.write', {
        dataBase64: Buffer.from(text, 'utf8').toString('base64'),
      });
    }
    if (method === 'terminal.resize') {
      return this.requestAgent('shell.resize', {
        columns: requiredInteger(params.columns, 'columns', 1, 1000),
        rows: requiredInteger(params.rows, 'rows', 1, 1000),
      });
    }
    if (method === 'terminal.close') return this.requestAgent('shell.close', {});
    throw new TypeError(`Unsupported terminal request: ${method}`);
  }

  startLeaseHeartbeat() {
    this.stopLeaseHeartbeat();
    if (this.mode !== 'framed' || this.leaseIntervalMs <= 0) return;
    this._leaseFailures = 0;
    this._leaseTimer = setInterval(() => void this.sendLeaseHeartbeat(), this.leaseIntervalMs);
    this._leaseTimer.unref?.();
  }

  stopLeaseHeartbeat() {
    if (this._leaseTimer) clearInterval(this._leaseTimer);
    this._leaseTimer = null;
    this._leaseRequestPending = false;
    this._leaseFailures = 0;
  }

  async sendLeaseHeartbeat() {
    if (this._leaseRequestPending || this.mode !== 'framed' || !this.connected) return;
    this._leaseRequestPending = true;
    try {
      await this.requestAgent('lease.renew', {});
      this._leaseFailures = 0;
    } catch (error) {
      this._leaseFailures += 1;
      if (this._leaseFailures >= this.leaseFailureLimit) this.handleRemoteDisconnect(error);
    } finally {
      this._leaseRequestPending = false;
    }
  }

  async terminalInput(text = '') {
    if (typeof text !== 'string') throw new TypeError('terminal input must be a string');
    await this.sendFrame(TYPES.TERMINAL, Buffer.from(text, 'utf8'));
    return { accepted: true };
  }

  async resizeTerminal(columns, rows) {
    const params = {
      columns: requiredInteger(columns, 'columns', 1, 1000),
      rows: requiredInteger(rows, 'rows', 1, 1000),
    };
    return this.requestAgent('resize', params, { emitInjectedFrame: true });
  }

  async runScript({ script } = {}) {
    if (typeof script !== 'string') throw new TypeError('script must be a string');
    const scriptPath = `${this.sessionDirectory}/main.py`;
    return this.startRun(scriptPath, async () => {
      await this.fileTransfer.writeFile(scriptPath, Buffer.from(script, 'utf8'));
    });
  }

  async fileExec({ path } = {}) {
    const scriptPath = this.fileTransfer.validatePath(path);
    return this.startRun(scriptPath);
  }

  async startRun(scriptPath, prepare) {
    if (this.activeRun) {
      throw runtimeError(
        RUNTIME_ERROR_CODES.RUN_ALREADY_ACTIVE,
        'A script is already running on this serial session',
      );
    }
    const runId = randomUUID();
    const token = randomBytes(16).toString('hex');
    const run = {
      runId,
      token,
      starttime: null,
      lifecycle: 'starting',
    };
    this.activeRun = run;
    try {
      await prepare?.();
      const started = await this.requestAgent('run', {
        runId,
        token,
        scriptPath,
      });
      const metadata = {
        runId,
        token,
        pid: started.pid,
        pgid: started.pgid,
        starttime: String(started.starttime),
      };
      if (this.activeRun?.runId === runId) {
        Object.assign(this.activeRun, metadata);
        if (this.activeRun.lifecycle !== 'started') {
          this.activeRun.lifecycle = 'started';
          this.emitScriptState({ state: 'started', ...metadata });
        }
      }
      return {
        started: true,
        running: this.activeRun?.runId === runId,
        scriptPath,
        ...metadata,
      };
    } catch (error) {
      if (this.activeRun?.runId === runId) this.activeRun = null;
      throw normalizeRuntimeError(
        error,
        RUNTIME_ERROR_CODES.RUN_START_FAILED,
        'The script could not be started by the serial helper',
        { phase: 'run-start', retryable: true },
      );
    }
  }

  async stopScript() {
    const run = this.activeRun;
    if (!run) return { stopped: true, running: false };
    if (!run.starttime) {
      throw runtimeError(
        RUNTIME_ERROR_CODES.RUN_STOP_FAILED,
        'The active run has not reported a process start time',
      );
    }
    try {
      run.lifecycle = 'stopping';
      const result = await this.requestAgent('stop', {
        runId: run.runId,
        token: run.token,
        starttime: run.starttime,
      });
      if (this.activeRun?.runId === run.runId) this.activeRun = null;
      this.rememberCompletedRun(run.runId);
      this.emitScriptState({ state: 'stopped', runId: run.runId });
      return { stopped: true, running: false, runId: run.runId, ...result };
    } catch (error) {
      if (this.activeRun?.runId === run.runId) run.lifecycle = 'started';
      throw normalizeRuntimeError(
        error,
        RUNTIME_ERROR_CODES.RUN_STOP_FAILED,
        'The running process group could not be stopped safely',
        { phase: 'run-stop', retryable: true },
      );
    }
  }

  async installAutostart(params, action) {
    const project = params.project || params.projectId || 'project';
    if (this.capabilities.autostart !== 'boot-start-sh') {
      throw runtimeError(
        RUNTIME_ERROR_CODES.CAPABILITY_UNAVAILABLE,
        'The board does not expose the /boot/start autostart convention',
      );
    }
    const managed = getManagedAutostartPaths(project, this.capabilities.homeDirectory);
    const hasSource = params.script !== undefined;
    if (hasSource && typeof params.script !== 'string') {
      throw new TypeError('autostart script must be a string');
    }
    const scriptPath = hasSource
      ? managed.scriptPath
      : (params.scriptPath || managed.scriptPath);
    if (hasSource) {
      await this.requestAgent('file.mkdir', {
        path: managed.projectDirectory,
        recursive: true,
      });
      await this.fileTransfer.writeFile(scriptPath, Buffer.from(params.script, 'utf8'));
    }
    const content = renderBootStartScript({
      scriptPath,
      pythonExecutable: this.capabilities.pythonExecutable || '/usr/bin/python3',
      logPath: params.logPath || (scriptPath === managed.scriptPath ? managed.logPath : undefined),
      workingDirectory: params.workingDirectory
        || (scriptPath === managed.scriptPath ? managed.projectDirectory : undefined),
    });
    const result = await this.requestAgent(action, {
      project,
      dataBase64: Buffer.from(content, 'utf8').toString('base64'),
    });
    return {
      ...result,
      kind: 'boot-start-sh',
      scriptPath,
      path: result?.path || managed.bootScriptPath,
    };
  }

  autostartStatus(params) {
    const project = params.project || params.projectId || 'project';
    return this.requestAgent('autostart.status', { project });
  }

  removeAutostart(params) {
    const project = params.project || params.projectId || 'project';
    return this.requestAgent('autostart.remove', {
      project,
      path: getBootStartScriptPath(project),
    });
  }

  async startPreview(params = {}) {
    if (this.previewRunning) return { running: true };
    try {
      if (this.capabilities.preview.available !== true) {
        throw runtimeError(
          RUNTIME_ERROR_CODES.PREVIEW_UNAVAILABLE,
          'Camera preview is unavailable on this board',
          { details: { phase: 'preview-capability', retryable: false } },
        );
      }
      const result = await this.requestAgent('preview.start', {
        fps: params.fps,
        resolution: params.resolution,
      });
      this.previewRunning = true;
      this.emit('previewState', { running: true });
      return { running: true, ...result };
    } catch (error) {
      throw normalizeRuntimeError(
        error,
        RUNTIME_ERROR_CODES.PREVIEW_UNAVAILABLE,
        'Camera preview is unavailable through the serial helper',
        { phase: 'preview-start', retryable: false },
      );
    }
  }

  async stopPreview() {
    if (!this.previewRunning) {
      this.previewLimiter.clearPending();
      return { running: false };
    }
    try {
      await this.requestAgent('preview.stop', {});
    } finally {
      this.previewRunning = false;
      this.previewLimiter.clearPending();
      this.emit('previewState', { running: false });
    }
    return { running: false };
  }

  async requestAgent(action, params = {}, { emitInjectedFrame = false } = {}) {
    if (this.agentRequest) {
      if (emitInjectedFrame) {
        await this.sendJsonFrame(TYPES.CONTROL, { action, ...params });
      }
      return this.agentRequest(action, params);
    }
    return this.requestFramed(action, params);
  }

  async requestFramed(action, params = {}) {
    const id = String(this._requestSequence);
    const sequence = this._requestSequence;
    this._requestSequence = (this._requestSequence + 1) >>> 0 || 1;
    const pending = deferred();
    pending.timer = setTimeout(() => {
      this._pendingRequests.delete(id);
      pending.reject(runtimeError(
        RUNTIME_ERROR_CODES.PROTOCOL_DESYNC,
        `Serial helper request timed out: ${action}`,
        {
          details: {
            phase: action,
            retryable: true,
          },
        },
      ));
    }, this.requestTimeoutMs);
    this._pendingRequests.set(id, pending);
    const type = action.startsWith('file.') ? TYPES.FILE : TYPES.CONTROL;
    try {
      await this.sendJsonFrame(type, { id, action, ...params }, {
        sequence: Number.isInteger(params.sequence) ? params.sequence : sequence,
      });
    } catch (error) {
      clearTimeout(pending.timer);
      this._pendingRequests.delete(id);
      pending.reject(error);
    }
    return pending.promise;
  }

  sendJsonFrame(type, value, options) {
    return this.sendFrame(type, Buffer.from(JSON.stringify(value), 'utf8'), options);
  }

  sendFrame(type, payload, options = {}) {
    const frame = encodeFrame(type, payload, {
      magic: this.protocolMagic,
      flags: options.flags || 0,
      sequence: options.sequence || 0,
    });
    this._writeChain = this._writeChain.then(async () => {
      await callPort(this.port, 'write', frame);
      if (typeof this.port.drain === 'function') await callPort(this.port, 'drain');
    });
    return this._writeChain;
  }

  async writeRaw(data) {
    await callPort(this.port, 'write', Buffer.from(data));
    if (typeof this.port.drain === 'function') await callPort(this.port, 'drain');
  }

  async disconnect() {
    this.stopLeaseHeartbeat();
    const sessionError = runtimeError(
      RUNTIME_ERROR_CODES.SESSION_CLOSED,
      'The linux-serial-shell session was closed',
    );
    if (this._remoteDisconnectHandled || !this.port) {
      this.cancelUpgrade(sessionError);
      this.rejectPendingWork(sessionError);
      if (this.port) {
        this.connected = false;
        this.connecting = false;
      } else {
        this.clearRemoteSession();
        this.disconnecting = false;
      }
      return { connected: false, transport: 'serial-shell' };
    }
    this.disconnecting = true;
    this._remoteDisconnectHandled = true;
    const upgradeInProgress = Boolean(this._upgradePromise);
    this.cancelUpgrade(sessionError);
    const cleanupErrors = [];
    const helperReady = this.mode === 'framed' && !this._readyWaiter;
    if ((!upgradeInProgress || helperReady) && this.mode === 'framed' && this.port.isOpen) {
      if (this.previewRunning) {
        await this.stopPreview().catch(error => cleanupErrors.push(error));
      }
      if (this.activeRun) {
        await this.stopScript().catch(error => cleanupErrors.push(error));
      }
      await this.requestAgent('helper.shutdown', {}).catch(error => cleanupErrors.push(error));
    }
    this.rejectPendingWork(sessionError);
    await this.closePort();
    this.connected = false;
    this.connecting = false;
    this.disconnecting = false;
    this.endpoint = null;
    this.mode = 'closed';
    this.activeRun = null;
    this.previewRunning = false;
    this.previewLimiter.clearPending();
    this.emit('disconnected');
    this.emit('state', 'disconnected');
    if (cleanupErrors.length > 0) this.emit('cleanupErrors', cleanupErrors);
    return { connected: false, transport: 'serial-shell' };
  }

  rejectPendingRequests(error) {
    for (const pending of this._pendingRequests.values()) {
      clearTimeout(pending.timer);
      pending.reject(error);
    }
    this._pendingRequests.clear();
  }

  async closePort() {
    const port = this.port;
    this.detachPort();
    if (!port) return;
    if (port.isOpen) {
      try {
        await callPort(port, 'close');
      } catch {
        // USB removal can make close fail; local listener/state cleanup still completes.
      }
    }
  }
}

class LinuxSerialShellBackend extends EventEmitter {
  constructor({
    driver,
    driverFactory = options => new LinuxSerialShellDriver(options),
    ...driverOptions
  } = {}) {
    super();
    this.driver = driver || null;
    this.driverFactory = driverFactory;
    this.driverOptions = driverOptions;
    this._forwardedEvents = [];
    if (this.driver) this.forwardDriverEvents();
  }

  ensureDriver() {
    if (!this.driver) {
      this.driver = this.driverFactory(this.driverOptions);
      this.forwardDriverEvents();
    }
    return this.driver;
  }

  forwardDriverEvents() {
    for (const event of [
      'output',
      'frame',
      'state',
      'event',
      'previewState',
      'runtimeError',
      'disconnected',
    ]) {
      const listener = payload => this.emit(event, payload);
      this.driver.on?.(event, listener);
      this._forwardedEvents.push([event, listener]);
    }
  }

  async connect(options) {
    return this.ensureDriver().connect(options);
  }

  async request(method, params) {
    return this.ensureDriver().request(method, params);
  }

  async disconnect() {
    if (!this.driver) return { connected: false, transport: 'serial-shell' };
    const driver = this.driver;
    const result = await driver.disconnect();
    for (const [event, listener] of this._forwardedEvents) driver.off?.(event, listener);
    this._forwardedEvents = [];
    this.driver = null;
    return result;
  }
}

module.exports = {
  LinuxSerialShellBackend,
  LinuxSerialShellDriver,
};
