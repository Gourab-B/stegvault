const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { createApp } = require('../src/app');

describe('StegVault Security Controls', () => {
  let server;
  let baseUrl;

  before(async () => {
    const app = createApp({ rateLimitMax: 5, rateLimitWindowMs: 60_000 });
    await new Promise((resolve) => {
      server = app.listen(0, () => {
        const { port } = server.address();
        baseUrl = `http://127.0.0.1:${port}`;
        resolve();
      });
    });
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  it('sets strict security headers and disables API caching', async () => {
    const res = await fetch(`${baseUrl}/api/health`);
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(res.headers.get('cross-origin-opener-policy'), 'same-origin');
    assert.equal(res.headers.get('cross-origin-resource-policy'), 'same-origin');
    assert.match(res.headers.get('cache-control') || '', /no-store/);
    assert.match(res.headers.get('content-security-policy') || '', /frame-ancestors 'none'/);
    assert.equal(res.headers.get('x-powered-by'), null);
  });

  it('rejects spoofed image MIME types with invalid magic bytes', async () => {
    const fakePng = Buffer.from('<html><script>alert(1)</script></html>', 'utf8');
    const form = new FormData();
    form.append('image', new Blob([fakePng], { type: 'image/png' }), 'evil.png');

    const res = await fetch(`${baseUrl}/api/inspect`, { method: 'POST', body: form });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.error.code, 'INVALID_IMAGE');
  });

  it('rejects oversized passphrases to prevent PBKDF2 CPU DoS', async () => {
    // Valid 1x1 PNG magic header + minimal bytes
    const validPngHeader = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0]);
    const form = new FormData();
    form.append('image', new Blob([validPngHeader], { type: 'image/png' }), 'tiny.png');
    form.append('text', 'hello');
    form.append('password', 'a'.repeat(2000));

    const res = await fetch(`${baseUrl}/api/encrypt`, { method: 'POST', body: form });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.equal(body.error.code, 'PASSWORD_TOO_LONG');
  });

  it('enforces rate limiting and returns 429 when exceeded', async () => {
    // 3 requests already made above; 2 more allowed, 6th should 429
    const r4 = await fetch(`${baseUrl}/api/health`);
    const r5 = await fetch(`${baseUrl}/api/health`);
    const r6 = await fetch(`${baseUrl}/api/health`);

    assert.equal(r4.status, 200);
    assert.equal(r5.status, 200);
    assert.equal(r6.status, 429);
    const body = await r6.json();
    assert.equal(body.error.code, 'RATE_LIMITED');
  });
});
