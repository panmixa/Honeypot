const { httpRequest } = require('./http');
const { makeRng, rateLimit, joinUrl } = require('./utils');

const DEFAULT_PATHS = [
  '/', '/login', '/admin', '/robots.txt', '/internal/backup.zip',
  '/api/v1/status', '/api/v1/users', '/api/v1/auth/login',
  '/upload', '/search',
  '/.env', '/wp-login.php', '/phpmyadmin', '/admin.php'
];

function extractLinks(html) {
  // naive same-origin path extraction
  const links = new Set();
  const re = /href\s*=\s*["']([^"'#?]+)["']/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    const href = m[1];
    if (!href) continue;
    if (href.startsWith('http://') || href.startsWith('https://')) continue;
    if (href.startsWith('mailto:') || href.startsWith('javascript:')) continue;
    if (!href.startsWith('/')) continue;
    links.add(href);
  }
  return Array.from(links);
}

async function crawl(ctx, { depth }) {
  const rng = makeRng(ctx.seed);
  const seen = new Set();
  let queue = [...DEFAULT_PATHS];

  ctx.logger.info('crawl: start', { target: ctx.target, depth, initial: queue.length });

  for (let d = 0; d < depth; d++) {
    const nextQueue = [];
    for (const p of queue) {
      if (seen.has(p)) continue;
      seen.add(p);

      const url = joinUrl(ctx.target, p);
      await rateLimit(ctx.rate);

      const start = Date.now();
      const { status, text } = await httpRequest('GET', url, { headers: { 'User-Agent': 'tester-cli/1.0' } });
      const ms = Date.now() - start;

      ctx.logger.info('crawl: GET', { path: p, status, ms });

      // only try to discover links on HTML-ish responses
      if (status >= 200 && status < 400 && typeof text === 'string' && text.includes('<')) {
        for (const l of extractLinks(text)) {
          if (!seen.has(l)) nextQueue.push(l);
        }
      }
    }
    queue = nextQueue;
    if (queue.length === 0) break;
  }

  ctx.logger.info('crawl: done', { uniquePaths: seen.size });
}

module.exports = { crawl };
