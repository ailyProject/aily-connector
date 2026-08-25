#!/usr/bin/env node
'use strict';

const { runCli } = require('./cli');

runCli(process.argv).catch(error => {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`aily-connector: ${message}\n`);
  process.exitCode = 1;
});
