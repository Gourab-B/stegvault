const sharp = require('sharp');
const { StegError } = require('./errors');
const { SALT_BYTES, IV_BYTES } = require('./crypto');

const MAGIC = Buffer.from('STGV', 'ascii'); // 4 bytes
const VERSION = 1; // 1 byte
const AUTH_TAG_BYTES = 16;
const LENGTH_BYTES = 4;
const MAX_INPUT_PIXELS = 25_000_000; // 25 MP limit to prevent pixel-flood decompression bombs

// Header layout: MAGIC(4) + VERSION(1) + SALT(16) + IV(12) + TAG(16) + CIPHER_LEN(4) = 53 bytes
const HEADER_BYTES = MAGIC.length + 1 + SALT_BYTES + IV_BYTES + AUTH_TAG_BYTES + LENGTH_BYTES;

/**
 * Calculates total embeddable bytes and max ciphertext bytes for a given image resolution
 * using 1-bit LSB across the R, G, and B channels (Alpha is left untouched).
 *
 * @param {number} width
 * @param {number} height
 * @returns {{ totalBytes: number, maxPayloadBytes: number }}
 */
function calculateCapacity(width, height) {
  const totalBytes = Math.floor((width * height * 3) / 8);
  const maxPayloadBytes = Math.max(0, totalBytes - HEADER_BYTES);
  return { totalBytes, maxPayloadBytes };
}

/**
 * Packs encrypted components into a framed binary buffer.
 *
 * @param {{ salt: Buffer, iv: Buffer, authTag: Buffer, ciphertext: Buffer }} parts
 * @returns {Buffer}
 */
function packFrame({ salt, iv, authTag, ciphertext }) {
  const frame = Buffer.allocUnsafe(HEADER_BYTES + ciphertext.length);
  let offset = 0;

  MAGIC.copy(frame, offset);
  offset += MAGIC.length;

  frame.writeUInt8(VERSION, offset);
  offset += 1;

  salt.copy(frame, offset);
  offset += SALT_BYTES;

  iv.copy(frame, offset);
  offset += IV_BYTES;

  authTag.copy(frame, offset);
  offset += AUTH_TAG_BYTES;

  frame.writeUInt32BE(ciphertext.length, offset);
  offset += LENGTH_BYTES;

  ciphertext.copy(frame, offset);
  return frame;
}

/**
 * Embeds a framed byte buffer into the 1-bit LSB of RGB channels in an RGBA buffer.
 *
 * @param {Buffer} rgba - Mutable raw RGBA pixel buffer.
 * @param {number} width
 * @param {number} height
 * @param {Buffer} frame
 */
function embedBytesInRgba(rgba, width, height, frame) {
  const { totalBytes } = calculateCapacity(width, height);
  if (frame.length > totalBytes) {
    throw new StegError(
      'CAPACITY_EXCEEDED',
      `Encrypted payload (${frame.length} bytes) exceeds image capacity (${totalBytes} bytes). Use a larger image or shorter text.`,
      413
    );
  }

  let channelIdx = 0; // Index into rgba, skipping every 4th byte (Alpha)
  const nextRgbIndex = () => {
    if ((channelIdx & 3) === 3) {
      channelIdx += 1;
    }
    return channelIdx++;
  };

  for (let byteIdx = 0; byteIdx < frame.length; byteIdx += 1) {
    const byte = frame[byteIdx];
    for (let bit = 7; bit >= 0; bit -= 1) {
      const idx = nextRgbIndex();
      const bitVal = (byte >> bit) & 1;
      rgba[idx] = (rgba[idx] & 0xfe) | bitVal;
    }
  }
}

/**
 * Reads `byteCount` bytes from the 1-bit LSB of RGB channels starting at bit offset `startByte * 8`.
 *
 * @param {Buffer} rgba
 * @param {number} startByte
 * @param {number} byteCount
 * @returns {Buffer}
 */
function readBytesFromRgba(rgba, startByte, byteCount) {
  const out = Buffer.allocUnsafe(byteCount);
  const startBit = startByte * 8;

  // Map logical RGB bit index -> RGBA buffer index (3 RGB channels per 4-byte pixel)
  for (let b = 0; b < byteCount; b += 1) {
    let value = 0;
    for (let bit = 0; bit < 8; bit += 1) {
      const rgbBitIndex = startBit + b * 8 + bit;
      const pixel = Math.floor(rgbBitIndex / 3);
      const channel = rgbBitIndex % 3;
      const rgbaIdx = pixel * 4 + channel;
      value = (value << 1) | (rgba[rgbaIdx] & 1);
    }
    out[b] = value;
  }

  return out;
}

/**
 * Extracts and validates the framed encrypted payload from an RGBA pixel buffer.
 *
 * @param {Buffer} rgba
 * @param {number} width
 * @param {number} height
 * @returns {{ salt: Buffer, iv: Buffer, authTag: Buffer, ciphertext: Buffer }}
 */
function extractBytesFromRgba(rgba, width, height) {
  const { totalBytes } = calculateCapacity(width, height);
  if (totalBytes < HEADER_BYTES) {
    throw new StegError('NO_HIDDEN_DATA', 'Image is too small to contain hidden StegVault data.');
  }

  const header = readBytesFromRgba(rgba, 0, HEADER_BYTES);
  const magic = header.subarray(0, MAGIC.length);
  if (!magic.equals(MAGIC)) {
    throw new StegError(
      'NO_HIDDEN_DATA',
      'No hidden StegVault data found in this image. Make sure it is an unmodified PNG.'
    );
  }

  const version = header.readUInt8(MAGIC.length);
  if (version !== VERSION) {
    throw new StegError('UNSUPPORTED_VERSION', `Unsupported StegVault format version: ${version}.`);
  }

  let offset = MAGIC.length + 1;
  const salt = header.subarray(offset, offset + SALT_BYTES);
  offset += SALT_BYTES;

  const iv = header.subarray(offset, offset + IV_BYTES);
  offset += IV_BYTES;

  const authTag = header.subarray(offset, offset + AUTH_TAG_BYTES);
  offset += AUTH_TAG_BYTES;

  const cipherLength = header.readUInt32BE(offset);

  if (cipherLength === 0 || HEADER_BYTES + cipherLength > totalBytes) {
    throw new StegError('CORRUPT_PAYLOAD', 'Hidden payload header is corrupted or truncated.');
  }

  const ciphertext = readBytesFromRgba(rgba, HEADER_BYTES, cipherLength);
  return { salt, iv, authTag, ciphertext };
}

/**
 * Inspects an uploaded image and returns its dimensions, format, and steganography capacity.
 *
 * @param {Buffer} imageBuffer
 */
async function inspectImage(imageBuffer) {
  let metadata;
  try {
    metadata = await sharp(imageBuffer, { limitInputPixels: MAX_INPUT_PIXELS }).metadata();
  } catch {
    throw new StegError('INVALID_IMAGE', 'Could not decode the uploaded image file.');
  }

  if (!metadata.width || !metadata.height) {
    throw new StegError('INVALID_IMAGE', 'Image dimensions could not be determined.');
  }

  const { totalBytes, maxPayloadBytes } = calculateCapacity(metadata.width, metadata.height);
  return {
    width: metadata.width,
    height: metadata.height,
    format: metadata.format || 'unknown',
    totalBytes,
    maxPayloadBytes,
  };
}

/**
 * Embeds a framed payload into an image and returns a lossless PNG buffer.
 *
 * @param {Buffer} imageBuffer
 * @param {Buffer} frameBuffer
 * @returns {Promise<{ pngBuffer: Buffer, width: number, height: number, totalBytes: number }>}
 */
async function embedInImage(imageBuffer, frameBuffer) {
  let raw;
  try {
    raw = await sharp(imageBuffer, { limitInputPixels: MAX_INPUT_PIXELS })
      .rotate() // Apply EXIF orientation before reading pixels
      .ensureAlpha()
      .raw()
      .toBuffer({ resolveWithObject: true });
  } catch {
    throw new StegError('INVALID_IMAGE', 'Could not decode the cover image.');
  }

  const { data, info } = raw;
  embedBytesInRgba(data, info.width, info.height, frameBuffer);

  const pngBuffer = await sharp(data, {
    raw: { width: info.width, height: info.height, channels: 4 },
  })
    .png({ compressionLevel: 9 })
    .toBuffer();

  const { totalBytes } = calculateCapacity(info.width, info.height);
  return { pngBuffer, width: info.width, height: info.height, totalBytes };
}

/**
 * Extracts the framed encrypted payload from a PNG image buffer.
 *
 * @param {Buffer} imageBuffer
 */
async function extractFromImage(imageBuffer) {
  let raw;
  try {
    raw = await sharp(imageBuffer, { limitInputPixels: MAX_INPUT_PIXELS })
      .ensureAlpha()
      .raw()
      .toBuffer({ resolveWithObject: true });
  } catch {
    throw new StegError('INVALID_IMAGE', 'Could not decode the uploaded image.');
  }

  const { data, info } = raw;
  return extractBytesFromRgba(data, info.width, info.height);
}

module.exports = {
  HEADER_BYTES,
  calculateCapacity,
  packFrame,
  embedBytesInRgba,
  extractBytesFromRgba,
  inspectImage,
  embedInImage,
  extractFromImage,
};
