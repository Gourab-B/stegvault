const crypto = require('node:crypto');
const zlib = require('node:zlib');
const { StegError } = require('./errors');

const KDF_ITERATIONS = 150_000;
const KDF_KEY_LEN = 32; // AES-256
const KDF_DIGEST = 'sha256';
const SALT_BYTES = 16;
const IV_BYTES = 12;
const MAX_PASSWORD_LENGTH = 1024;
const MAX_DECOMPRESSED_BYTES = 10 * 1024 * 1024; // 10 MB gunzip bomb guard

/**
 * Compresses and encrypts a UTF-8 text payload + optional filename using PBKDF2 + AES-256-GCM.
 *
 * Inner plaintext envelope before gzip:
 *   [2B uint16BE filenameLength][filename UTF-8 bytes][text UTF-8 bytes]
 *
 * @param {Buffer} textBuffer - Raw text file bytes.
 * @param {string} password - User passphrase.
 * @param {string} [filename='secret.txt'] - Original filename to preserve.
 * @returns {{ salt: Buffer, iv: Buffer, authTag: Buffer, ciphertext: Buffer }}
 */
function encryptPayload(textBuffer, password, filename = 'secret.txt') {
  if (!password || typeof password !== 'string') {
    throw new StegError('MISSING_PASSWORD', 'A passphrase is required for encryption.');
  }
  if (password.length > MAX_PASSWORD_LENGTH) {
    throw new StegError('PASSWORD_TOO_LONG', `Passphrase must be at most ${MAX_PASSWORD_LENGTH} characters.`);
  }

  const safeName = (filename || 'secret.txt').slice(0, 255);
  const nameBuf = Buffer.from(safeName, 'utf8');
  const envelope = Buffer.allocUnsafe(2 + nameBuf.length + textBuffer.length);
  envelope.writeUInt16BE(nameBuf.length, 0);
  nameBuf.copy(envelope, 2);
  textBuffer.copy(envelope, 2 + nameBuf.length);

  const compressed = zlib.gzipSync(envelope, { level: 9 });

  const salt = crypto.randomBytes(SALT_BYTES);
  const iv = crypto.randomBytes(IV_BYTES);
  const key = crypto.pbkdf2Sync(password, salt, KDF_ITERATIONS, KDF_KEY_LEN, KDF_DIGEST);

  try {
    const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
    const ciphertext = Buffer.concat([cipher.update(compressed), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return { salt, iv, authTag, ciphertext };
  } finally {
    key.fill(0);
  }
}

/**
 * Decrypts and decompresses a payload produced by encryptPayload.
 *
 * @param {Buffer} salt
 * @param {Buffer} iv
 * @param {Buffer} authTag
 * @param {Buffer} ciphertext
 * @param {string} password
 * @returns {{ filename: string, textBuffer: Buffer }}
 */
function decryptPayload(salt, iv, authTag, ciphertext, password) {
  if (!password || typeof password !== 'string') {
    throw new StegError('MISSING_PASSWORD', 'A passphrase is required for decryption.');
  }
  if (password.length > MAX_PASSWORD_LENGTH) {
    throw new StegError('PASSWORD_TOO_LONG', `Passphrase must be at most ${MAX_PASSWORD_LENGTH} characters.`);
  }

  const key = crypto.pbkdf2Sync(password, salt, KDF_ITERATIONS, KDF_KEY_LEN, KDF_DIGEST);

  let compressed;
  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(authTag);
    compressed = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new StegError(
      'INVALID_PASSWORD',
      'Decryption failed. The passphrase is incorrect or the image was modified.',
      401
    );
  } finally {
    key.fill(0);
  }

  let envelope;
  try {
    envelope = zlib.gunzipSync(compressed, { maxOutputLength: MAX_DECOMPRESSED_BYTES });
  } catch {
    throw new StegError('CORRUPT_PAYLOAD', 'Decompression failed. Hidden payload is corrupted or oversized.');
  }

  if (envelope.length < 2) {
    throw new StegError('CORRUPT_PAYLOAD', 'Hidden payload header is malformed.');
  }

  const nameLen = envelope.readUInt16BE(0);
  if (2 + nameLen > envelope.length) {
    throw new StegError('CORRUPT_PAYLOAD', 'Hidden filename length exceeds payload bounds.');
  }

  const filename = envelope.subarray(2, 2 + nameLen).toString('utf8') || 'secret.txt';
  const textBuffer = envelope.subarray(2 + nameLen);

  return { filename, textBuffer };
}

module.exports = {
  encryptPayload,
  decryptPayload,
  SALT_BYTES,
  IV_BYTES,
};
