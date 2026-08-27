# aily-connector

`aily-connector` is the device-process boundary between Aily Blockly and Linux development boards. It owns SSH/serial connections, remote terminal sessions, project transfer, Python execution, files, deployment and preview. Aily Blockly talks to one long-lived process through a versioned protocol; it does not import transport code.

## Why a separate process

- SSH credentials are sent after startup and never placed in command-line arguments.
- `ssh2` and the native `serialport` dependency can be upgraded independently of Electron.
- SSH and serial expose the same public operations. Transport-specific behavior stays inside this package.
- A connector crash cannot corrupt the Blockly renderer process; sessions are cleaned up when the parent IPC channel closes.

## Requirements

- Host: Node.js 20 or newer.
- SSH board: an SSH server and Python 3.
- Serial board: a Linux login console and Python 3. The connector first exposes the raw console when login is required, then uploads a temporary framed helper after `device.upgrade`.

SSH autostart uses a per-user systemd unit and never writes a root service. If a project must start before that user logs in, enable systemd user lingering on the board as an explicit administrator step. Boards that expose `/boot/start` use a managed project-specific script there.

The serial helper lives under `/tmp`, is scoped to the connection, and is removed on a normal shutdown. It is not a Python runtime bundled into the board or into Aily Blockly.

## Development

```sh
npm install
npm test
npm run build
node dist/main.js capabilities --json
```

Create a minified distributable package:

```sh
npm run bundle
node dist/bundle-min/index.js capabilities --json
```

The minified package is written to `dist/bundle-min`. Project code and the CLI parser are bundled. The production dependency tree for `serialport` and `ssh2` is copied into `dist/bundle-min/node_modules`, so the directory can run without a separate `npm install`. SerialPort prebuilds are limited to Windows x86/x64, macOS Intel/Apple Silicon, and Linux x64 (glibc/musl).

Install the built package globally for local use:

```sh
npm install -g .
aily-connector --version
aily-connector capabilities --json
```

## Daemon protocol

Aily Blockly starts the real JavaScript entry with its bundled Child Node:

```sh
node dist/main.js daemon --ipc
```

`daemon --stdio` provides the same request model as newline-delimited JSON for diagnostics and non-Electron clients. Stdout is protocol-only; diagnostics go to stderr.

Protocol limits are reported by `connector.capabilities.limits`. The daemon accepts messages up to 32 MiB. Public file reads/writes are limited to 8 MiB; one `project.sync` request is limited to 16 MiB of decoded file data and 1000 files. Remote paths are limited to 1024 UTF-8 bytes. These conservative limits leave room for Base64 expansion and JSON metadata, so every size-valid file write or project sync fits through the stdio transport.

Every request includes `protocolVersion: 1`, an `id`, a `method`, and object `params`:

```json
{"protocolVersion":1,"id":"1","method":"connector.capabilities","params":{}}
```

Main methods:

- `connector.capabilities`, `connector.status`, `connector.listSerialPorts`
- `session.connect`, `session.request`, `session.disconnect`
- `connector.shutdown`

`session.request` accepts a transport-neutral operation such as:

- `terminal.open/write/resize/close`
- `project.sync`
- `files.list/stat/read/write/delete/rename/mkdir/rmdir`
- `run.start/file/input/resize/status/stop`
- `deploy.apply/status/remove`
- `preview.start/stop`

Asynchronous notifications use method `session.event` and include `sessionId`, transport, a monotonically increasing session sequence, and a normalized event.

Daemon IPC/stdio writes are serialized with backpressure. Control responses are prioritized and retained. Stream output is bounded to 256 queued events or 8 MiB; if output must be dropped, the affected session receives a `session.event` whose `event.type` is `connector.outputDropped` and whose payload reports dropped message/byte counts.

`files.list` accepts an optional `limit`. It defaults to 1000 and may be at most 5000. All transports fail with `DIRECTORY_TOO_LARGE` if the directory contains more entries than requested; listings are never silently truncated.

## SSH connection example

Send credentials in the request body, never in argv or environment variables:

```json
{
  "protocolVersion": 1,
  "id": "connect-1",
  "method": "session.connect",
  "params": {
    "transport": "ssh",
    "endpoint": {"host":"192.168.1.10","port":22,"username":"pi"},
    "credentials": {"password":"..."}
  }
}
```

The default SSH policy is trust-on-first-use (TOFU): a first-seen LAN board key is stored automatically in the connector data directory, so normal users see no fingerprint prompt. Every later connection must match that saved key; a changed key is rejected. Integrators that require manual first-use confirmation can set `endpoint.hostKeyPolicy` to `strict` and retry with the accepted `credentials.hostKey`.

## Serial login and upgrade

Serial connect does not guess credentials. If the port presents a login prompt, the session remains in raw-console mode:

1. `terminal.open`
2. `terminal.write` username/password as the user types them
3. after a shell prompt is available, call `device.upgrade`
4. use the same terminal/files/run/project/deploy operations as SSH

Ports are listed without opening them. A port is opened only by an explicit `session.connect` request.

## Project sync

`project.sync` accepts an absolute remote root and relative project files with Base64 data. It writes a connector-owned hash manifest, skips unchanged files, and optionally deletes files previously owned by that manifest. Before deleting an old managed entry it compares the current size and mtime with the manifest; remotely edited files are preserved and returned in `conflicts`. It never recursively deletes an arbitrary remote directory.

## Security boundaries

- Credentials are memory-only and scrubbed after connection setup.
- Remote paths are normalized POSIX paths; traversal is rejected.
- Atomic SSH writes preserve an existing file's permission bits; newly created files default to owner-only `0600`.
- Project paths are relative and bounded in file count and total size.
- First-use SSH host keys use automatic TOFU; changed keys are always rejected.
- Daemon clients do not receive stack traces or raw authentication errors.
- The connector manages only processes it started, using process identity metadata before stopping them.

## License

GPL-3.0-or-later. The Linux transport foundation was adapted from the Aily Blockly Linux runtime work and remains covered by the repository license.
