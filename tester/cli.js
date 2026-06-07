#!/usr/bin/env node
/**
 * tester-cli: traffic testing/simulation module for the educational honeypot.
 * IMPORTANT: only use on authorized targets (your local rig / lab).
 */
const { parseArgs, printHelp, getOpt } = require('./lib/args');
const { Logger } = require('./lib/runLogger');
const { crawl } = require('./lib/crawl');
const { forms } = require('./lib/forms');
const { scenarioBasic } = require('./lib/scenarios');
const { scan } = require('./lib/scan');

async function main() {
  const argv = process.argv.slice(2);
  const { cmd, opts, positionals } = parseArgs(argv);

  if (!cmd || cmd === 'help' || opts.help) {
    printHelp();
    process.exit(0);
  }

  const logger = new Logger({
    logDir: opts.logDir || './tester/logs',
    verbose: !!opts.verbose,
  });

  const target = opts.target || 'http://127.0.0.1:8080';
  const rate = Number(opts.rate || 5); // req/s
  const seed = opts.seed ? String(opts.seed) : null;

  const ctx = { target, rate, seed, logger };

  try {
    await logger.startRun({ cmd, target, rate, seed, opts, positionals });

    if (cmd === 'crawl') {
      const depth = Number(opts.depth || 1);
      await crawl(ctx, { depth });
    } else if (cmd === 'forms') {
      const count = Number(opts.count || 20);
      await forms(ctx, { count });
    } else if (cmd === 'scenario' || cmd === 'sc') {
      const name = positionals[0] || 'basic';
      if (name !== 'basic') throw new Error(`Unknown scenario: ${name}`);
      await scenarioBasic(ctx, { intensity: opts.intensity || 'normal' });
    } else if (cmd === 'scan') {
      const host = opts.host || '127.0.0.1';
      const ports = opts.ports || '1-1024';
      await scan(ctx, { host, ports });
    } else {
      throw new Error(`Unknown command: ${cmd}`);
    }

    await logger.finishRun({ status: 'ok' });
  } catch (err) {
    await logger.finishRun({ status: 'error', error: String(err && err.stack || err) });
    console.error('\n[tester] ERROR:', err && err.message ? err.message : err);
    process.exit(1);
  }
}

main();
