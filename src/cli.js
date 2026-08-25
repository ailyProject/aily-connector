'use strict';

const { Command } = require('commander');

const packageJson = require('../package.json');
const { runDaemon } = require('./daemon');
const { CONNECTOR_CAPABILITIES } = require('./protocol');
const { ConnectorSessionManager } = require('./session-manager');

async function runCli(argv) {
  const program = new Command();
  program
    .name('aily-connector')
    .description('Connect Aily Blockly to Linux boards over SSH or serial')
    .version(packageJson.version);

  program
    .command('capabilities')
    .description('Print connector protocol and operation capabilities')
    .option('--json', 'print compact JSON')
    .action(options => {
      process.stdout.write(`${JSON.stringify(CONNECTOR_CAPABILITIES, null, options.json ? 0 : 2)}\n`);
    });

  program
    .command('ports')
    .description('List serial ports without opening them')
    .option('--json', 'print compact JSON')
    .action(async options => {
      const manager = new ConnectorSessionManager();
      const result = await manager.listPorts();
      process.stdout.write(`${JSON.stringify(result, null, options.json ? 0 : 2)}\n`);
    });

  program
    .command('daemon')
    .description('Run the long-lived connector daemon')
    .option('--ipc', 'use Node child-process IPC')
    .option('--stdio', 'use newline-delimited JSON over stdin/stdout')
    .action(options => {
      if (options.ipc && options.stdio) {
        throw new Error('Choose only one daemon transport: --ipc or --stdio');
      }
      const mode = options.ipc ? 'ipc' : (options.stdio ? 'stdio' : undefined);
      runDaemon({ mode });
    });

  await program.parseAsync(argv);
}

module.exports = { runCli };
