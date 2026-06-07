function parseArgs(argv) {
  // Very small parser: command + --key value / --flag
  let cmd = null;
  const opts = {};
  const positionals = [];

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!cmd && !a.startsWith('-')) {
      cmd = a;
      continue;
    }
    if (a.startsWith('--')) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (!next || next.startsWith('-')) {
        opts[key] = true;
      } else {
        opts[key] = next;
        i++;
      }
    } else if (a.startsWith('-')) {
      const key = a.slice(1);
      // short flags: -v, -h
      if (key === 'v') opts.verbose = true;
      else if (key === 'h') opts.help = true;
      else opts[key] = true;
    } else {
      positionals.push(a);
    }
  }
  return { cmd, opts, positionals };
}

function printHelp() {
  const msg = `
tester-cli (educational traffic-testing / simulation module)
Use ONLY on authorized targets (your local rig / lab).

Usage:
  node tester/cli.js <command> [options]

Commands:
  crawl                 Simple walk / probe of common paths (GET)
  forms                 Test POST requests (login/search/api)
  scenario basic        Bundled scenario (crawl → admin → login → api → upload)
  scan                  Run nmap (if installed) against an authorized target

Common options:
  --target <url>        Target base URL (default http://127.0.0.1:8080)
  --rate <n>            Requests per second (default 5)
  --seed <s>            Seed for reproducibility
  --logDir <path>       Directory for tester logs (default ./tester/logs)
  -v, --verbose         More console output
  -h, --help            Help

crawl options:
  --depth <n>           How many expansion iterations (default 1)

forms options:
  --count <n>           How many POST requests (default 20)

scan options:
  --host <ip/host>      Host for nmap (default 127.0.0.1)
  --ports <range>       Ports (default 1-1024)

Examples:
  node tester/cli.js crawl --target http://127.0.0.1:8080 --rate 10
  node tester/cli.js forms --count 50 --seed demo
  node tester/cli.js scenario basic --intensity normal
  node tester/cli.js scan --host 127.0.0.1 --ports 1-10000
`;
  console.log(msg.trim());
}

module.exports = { parseArgs, printHelp };
