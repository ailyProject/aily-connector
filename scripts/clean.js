'use strict';

const fs = require('node:fs');
const path = require('node:path');

const projectRoot = path.resolve(__dirname, '..');
const output = path.resolve(projectRoot, 'dist');
if (path.dirname(output) !== projectRoot || path.basename(output) !== 'dist') {
  throw new Error(`Refusing to clean unexpected path: ${output}`);
}
fs.rmSync(output, { recursive: true, force: true });
