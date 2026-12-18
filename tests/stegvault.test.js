const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const sharp = require('sharp');
const { encryptPayload, decryptPayload } = require('../src/crypto');
const {
  calculateCapacity,
  packFrame,
  embedInImage,
  extractFromImage,
  inspectImage,
} = require('../src/steganography');

async function makeSyntheticPng(width, height) {
  const raw = Buffer.alloc(width * height * 4);
  for (let i = 0; i < raw.length; i += 4) {
    raw[i] = (i * 7) % 256;
    raw[i + 1] = (i * 13) % 256;
    raw[i + 2] = (i * 29) % 256;
    raw[i + 3] = 255;
  }
  return sharp(raw, { raw: { width, height, channels: 4 } }).png().toBuffer();
}

describe('StegVault Crypto & Steganography Engine', () => {
  it('encrypts, embeds into PNG, extracts, and decrypts back to exact text and filename', async () => {
    const coverPng = await makeSyntheticPng(120, 120);
    const secretText = 'Top secret launch codes: 42-99-ALPHA.\nLine 2 with unicode: 🔐✨';
    const password = 'correct-horse-battery-staple';

    const encrypted = encryptPayload(Buffer.from(secretText, 'utf8'), password, 'notes.txt');
    const frame = packFrame(encrypted);
    const { pngBuffer } = await embedInImage(coverPng, frame);

    const extracted = await extractFromImage(pngBuffer);
    const decrypted = decryptPayload(
      extracted.salt,
      extracted.iv,
      extracted.authTag,
      extracted.ciphertext,
      password
    );

    assert.equal(decrypted.filename, 'notes.txt');
    assert.equal(decrypted.textBuffer.toString('utf8'), secretText);
  });

  it('rejects wrong passphrase with INVALID_PASSWORD', async () => {
    const coverPng = await makeSyntheticPng(100, 100);
    const encrypted = encryptPayload(Buffer.from('hello world', 'utf8'), 'right-pass', 'a.txt');
    const frame = packFrame(encrypted);
    const { pngBuffer } = await embedInImage(coverPng, frame);

    const extracted = await extractFromImage(pngBuffer);
    assert.throws(
      () =>
        decryptPayload(
          extracted.salt,
          extracted.iv,
          extracted.authTag,
          extracted.ciphertext,
          'wrong-pass'
        ),
      (err) => err.code === 'INVALID_PASSWORD'
    );
  });

  it('rejects clean image with NO_HIDDEN_DATA', async () => {
    const cleanPng = await makeSyntheticPng(64, 64);
    await assert.rejects(
      () => extractFromImage(cleanPng),
      (err) => err.code === 'NO_HIDDEN_DATA'
    );
  });

  it('rejects payload exceeding image capacity with CAPACITY_EXCEEDED', async () => {
    const tinyPng = await makeSyntheticPng(20, 20); // 400 * 3 / 8 = 150 bytes total
    const largeRandomText = Buffer.from('A'.repeat(2000) + Math.random().toString(), 'utf8');
    // Force an incompressible payload > 150 bytes
    const incompressible = Buffer.from(
      Array.from({ length: 400 }, (_, i) => String.fromCharCode(33 + ((i * 37) % 90))).join(''),
      'utf8'
    );
    const encrypted = encryptPayload(incompressible, 'pass', 'big.txt');
    const frame = packFrame(encrypted);

    await assert.rejects(
      () => embedInImage(tinyPng, frame),
      (err) => err.code === 'CAPACITY_EXCEEDED'
    );
  });

  it('inspectImage reports accurate dimensions and capacity', async () => {
    const png = await makeSyntheticPng(160, 90);
    const info = await inspectImage(png);
    const expected = calculateCapacity(160, 90);

    assert.equal(info.width, 160);
    assert.equal(info.height, 90);
    assert.equal(info.format, 'png');
    assert.equal(info.totalBytes, expected.totalBytes);
    assert.equal(info.maxPayloadBytes, expected.maxPayloadBytes);
  });
});
