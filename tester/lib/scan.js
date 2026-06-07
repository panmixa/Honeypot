const { spawn } = require('child_process');

async function scan(ctx, { host, ports }) {
  ctx.logger.info('scan: start', { host, ports });

  // IMPORTANT: only authorized targets.
  // Minimal, safe-ish defaults: TCP connect scan on limited port range.
  const args = ['-Pn', '-sT', '-p', String(ports), String(host)];
  ctx.logger.info('scan: exec', { bin: 'nmap', args });

  await new Promise((resolve, reject) => {
    const p = spawn('nmap', args, { stdio: ['ignore', 'pipe', 'pipe'] });

    let out = '';
    let err = '';
    p.stdout.on('data', (d) => { out += d.toString(); });
    p.stderr.on('data', (d) => { err += d.toString(); });

    p.on('error', (e) => {
      reject(new Error('Failed to start nmap. Is it installed and in PATH? ' + e.message));
    });

    p.on('close', (code) => {
      ctx.logger.info('scan: exit', { code });
      // write output to file for the thesis
      const fs = require('fs');
      const path = require('path');
      const outPath = path.join(ctx.logger.logDir, `nmap_${Date.now()}.txt`);
      fs.writeFileSync(outPath, out + (err ? '\n[stderr]\n' + err : ''), 'utf-8');
      if (code === 0) resolve();
      else reject(new Error('nmap exited with code ' + code + '. Output saved to ' + outPath));
    });
  });

  ctx.logger.info('scan: done');
}

module.exports = { scan };
