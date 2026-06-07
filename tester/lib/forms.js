const { httpRequest } = require('./http');
const { makeRng, rateLimit, joinUrl, pick } = require('./utils');

const USERS = ['admin', 'root', 'user', 'test', 'guest', 'support'];
const PASSWORDS = ['password', '123456', 'qwerty', 'admin', 'letmein', 'test123'];
const QUERIES = ['test', 'admin', 'select', '<script>', '../', 'backup', 'login', 'health'];

function formUrlEncoded(obj) {
  return Object.entries(obj).map(([k,v]) => encodeURIComponent(k) + '=' + encodeURIComponent(v)).join('&');
}

async function forms(ctx, { count }) {
  const rng = makeRng(ctx.seed);
  ctx.logger.info('forms: start', { count });

  for (let i = 0; i < count; i++) {
    await rateLimit(ctx.rate);

    // rotate between login/search/api
    const mode = i % 3;

    if (mode === 0) {
      const username = pick(rng, USERS);
      const password = pick(rng, PASSWORDS);
      const body = formUrlEncoded({ username, password });
      const url = joinUrl(ctx.target, '/login');
      const start = Date.now();
      const { status } = await httpRequest('POST', url, {
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'User-Agent': 'tester-cli/1.0',
        },
        body
      });
      ctx.logger.info('forms: POST /login', { status, username, ms: Date.now() - start });
    } else if (mode === 1) {
      const q = pick(rng, QUERIES) + '_' + Math.floor(rng()*1000);
      const body = formUrlEncoded({ q });
      const url = joinUrl(ctx.target, '/search');
      const start = Date.now();
      const { status } = await httpRequest('POST', url, {
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          'User-Agent': 'tester-cli/1.0',
        },
        body
      });
      ctx.logger.info('forms: POST /search', { status, q, ms: Date.now() - start });
    } else {
      const body = JSON.stringify({ username: pick(rng, USERS), password: pick(rng, PASSWORDS) });
      const url = joinUrl(ctx.target, '/api/v1/auth/login');
      const start = Date.now();
      const { status } = await httpRequest('POST', url, {
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'tester-cli/1.0',
        },
        body
      });
      ctx.logger.info('forms: POST /api/v1/auth/login', { status, ms: Date.now() - start });
    }
  }

  ctx.logger.info('forms: done', { count });
}

module.exports = { forms };
