const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const sharp = require('sharp');
const { createApp } = require('../src/app');

describe('StegVault HTTP API', () => {
  let server;
  let baseUrl;

  before(async () => {
    const app = createApp();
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

  it('GET /api/health returns ok', async () => {
    const res = await fetch(`${baseUrl}/api/health`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.status, 'ok');
  });

  it('POST /api/inspect, /api/encrypt, and /api/decrypt work end-to-end', async () => {
    const coverPng = await sharp({
      create: { width: 120, height: 120, channels: 4, background: { r: 40, g: 80, b: 120, alpha: 1 } },
    })
      .png()
      .toBuffer();

    const inspectForm = new FormData();
    inspectForm.append('image', new Blob([coverPng], { type: 'image/png' }), 'cover.png');
    const inspectRes = await fetch(`${baseUrl}/api/inspect`, { method: 'POST', body: inspectForm });
    assert.equal(inspectRes.status, 200);
    const inspectData = await inspectRes.json();
    assert.equal(inspectData.width, 120);
    assert.equal(inspectData.height, 120);

    const encForm = new FormData();
    encForm.append('image', new Blob([coverPng], { type: 'image/png' }), 'cover.png');
    encForm.append('text', 'API roundtrip secret payload!');
    encForm.append('filename', 'api_secret.txt');
    encForm.append('password', 'super-secret-pass');

    const encRes = await fetch(`${baseUrl}/api/encrypt`, { method: 'POST', body: encForm });
    assert.equal(encRes.status, 200);
    assert.equal(encRes.headers.get('content-type'), 'image/png');
    const stegoPng = Buffer.from(await encRes.arrayBuffer());

    const decForm = new FormData();
    decForm.append('image', new Blob([stegoPng], { type: 'image/png' }), 'cover_encrypted.png');
    decForm.append('password', 'super-secret-pass');

    const decRes = await fetch(`${baseUrl}/api/decrypt`, { method: 'POST', body: decForm });
    assert.equal(decRes.status, 200);
    const decData = await decRes.json();
    assert.equal(decData.filename, 'api_secret.txt');
    assert.equal(decData.text, 'API roundtrip secret payload!');
  });
});
