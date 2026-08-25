'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const test = require('node:test');

const { buildHelperSource } = require('../src/runtime/linux-serial-shell/helper-source');

test('serial helper is real Python syntax and contains lease + independent shell support', t => {
  const source = buildHelperSource({ magic: Buffer.alloc(16, 7) });
  assert.match(source, /def lease_watchdog\(\):/);
  assert.match(source, /def enter_raw_tty\(\):/);
  assert.match(source, /raw\[1\] &= ~termios\.OPOST/);
  assert.match(source, /termios\.ECHO \| termios\.ECHONL \| termios\.ICANON/);
  assert.match(source, /def restore_tty\(\):/);
  assert.match(source, /termios\.tcsetattr\(fd, termios\.TCSAFLUSH, attributes\)/);
  assert.match(source, /finally:\n        restore_tty\(\)/);
  assert.match(source, /signal\.signal\(signal\.SIGTERM, handle_shutdown_signal\)/);
  assert.match(source, /select\.select\(\[input_fd\], \[\], \[\], 0\.25\)/);
  assert.match(source, /def open_shell\(request\):/);
  assert.match(source, /TYPE_SHELL = 8/);
  assert.match(source, /\[sys\.executable, "-u", script_path\]/);

  const candidates = process.platform === 'win32'
    ? ['py', 'python', 'python3']
    : ['python3', 'python'];
  let checked = false;
  for (const command of candidates) {
    const args = command === 'py'
      ? ['-3', '-c', 'import sys; compile(sys.stdin.read(), "<aily-helper>", "exec")']
      : ['-c', 'import sys; compile(sys.stdin.read(), "<aily-helper>", "exec")'];
    const result = spawnSync(command, args, { input: source, encoding: 'utf8' });
    if (result.error?.code === 'ENOENT') continue;
    if (result.status === 112 && /No installed Python found/i.test(result.stderr || '')) continue;
    checked = true;
    assert.equal(result.status, 0, result.stderr);
    break;
  }
  if (!checked) t.diagnostic('Python was not available; structural assertions still ran');
});
