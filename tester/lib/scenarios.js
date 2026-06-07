const { httpRequest } = require('./http');
const { rateLimit, joinUrl, makeRng, pick } = require('./utils');
const { crawl } = require('./crawl');

function makeMultipart(boundary, fields) {
  let body = '';
  for (const f of fields) {
    body += `--${boundary}\r\n`;
    if (f.filename) {
      body += `Content-Disposition: form-data; name="${f.name}"; filename="${f.filename}"\r\n`;
      body += `Content-Type: ${f.contentType || 'application/octet-stream'}\r\n\r\n`;
      body += f.value + '\r\n';
    } else {
      body += `Content-Disposition: form-data; name="${f.name}"\r\n\r\n`;
      body += f.value + '\r\n';
    }
  }
  body += `--${boundary}--\r\n`;
  return body;
}

async function scenarioBasic(ctx, { intensity }) {
  const rng = makeRng(ctx.seed);
  ctx.logger.info('scenario: basic start', { intensity });

  // 1) recon-ish crawl
  const depth = intensity === 'aggressive' ? 2 : 1;
  await crawl(ctx, { depth });

  // 2) admin probe
  await rateLimit(ctx.rate);
  {
    const url = joinUrl(ctx.target, '/admin');
    const start = Date.now();
    const { status } = await httpRequest('GET', url, { headers: { 'User-Agent': 'tester-cli/1.0' } });
    ctx.logger.info('scenario: GET /admin', { status, ms: Date.now() - start });
  }

  // 3) login attempts (a few)
  const attempts = intensity === 'aggressive' ? 15 : 6;
  for (let i = 0; i < attempts; i++) {
    await rateLimit(ctx.rate);
    const body = `username=${encodeURIComponent(pick(rng, ['admin','root','test']))}&password=${encodeURIComponent('pass'+Math.floor(rng()*10000))}`;
    const url = joinUrl(ctx.target, '/login');
    const start = Date.now();
    const { status } = await httpRequest('POST', url, {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': 'tester-cli/1.0' },
      body
    });
    ctx.logger.info('scenario: POST /login', { status, ms: Date.now() - start });
  }

  // 4) api burst
  const apiCalls = intensity === 'aggressive' ? 25 : 10;
  for (let i = 0; i < apiCalls; i++) {
    await rateLimit(ctx.rate);
    const url = joinUrl(ctx.target, i % 2 === 0 ? '/api/v1/status' : '/api/v1/users');
    const start = Date.now();
    const { status } = await httpRequest('GET', url, { headers: { 'User-Agent': 'tester-cli/1.0' } });
    ctx.logger.info('scenario: GET api', { status, path: url.split(ctx.target)[1], ms: Date.now() - start });
  }

  // 5) upload attempt (multipart)
  await rateLimit(ctx.rate);
  {
    const boundary = '----testerBoundary' + Math.floor(rng()*1e9);
    const body = makeMultipart(boundary, [
      { name: 'note', value: 'test upload' },
      { name: 'file', filename: 'demo.txt', contentType: 'text/plain', value: 'hello from tester-cli\n' }
    ]);
    const url = joinUrl(ctx.target, '/upload');
    const start = Date.now();
    const { status } = await httpRequest('POST', url, {
      headers: { 'Content-Type': `multipart/form-data; boundary=${boundary}`, 'User-Agent': 'tester-cli/1.0' },
      body
    });
    ctx.logger.info('scenario: POST /upload', { status, ms: Date.now() - start });
  }

  ctx.logger.info('scenario: basic done');
}

module.exports = { scenarioBasic };
