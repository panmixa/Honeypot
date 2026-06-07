async function httpRequest(method, url, { headers, body } = {}) {
  // Node 18+ has global fetch
  const res = await fetch(url, {
    method,
    headers: headers || {},
    body,
    redirect: 'manual',
  });
  const text = await res.text().catch(() => '');
  return { status: res.status, headers: Object.fromEntries(res.headers.entries()), text };
}

module.exports = { httpRequest };
