const path = require('node:path');

/**
 * Verifies that a buffer starts with a recognized image magic-byte signature
 * (PNG, JPEG, WebP, BMP, GIF, or TIFF) rather than trusting client-supplied MIME types.
 *
 * @param {Buffer} buf
 * @returns {boolean}
 */
function hasValidImageMagicBytes(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 12) return false;

  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return true;
  }

  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return true;
  }

  // WebP: RIFF....WEBP
  if (
    buf.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buf.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return true;
  }

  // BMP: BM
  if (buf[0] === 0x42 && buf[1] === 0x4d) {
    return true;
  }

  // GIF: GIF87a or GIF89a
  const gif = buf.subarray(0, 6).toString('ascii');
  if (gif === 'GIF87a' || gif === 'GIF89a') {
    return true;
  }

  // TIFF: II*\0 or MM\0*
  if (
    (buf[0] === 0x49 && buf[1] === 0x49 && buf[2] === 0x2a && buf[3] === 0x00) ||
    (buf[0] === 0x4d && buf[1] === 0x4d && buf[2] === 0x00 && buf[3] === 0x2a)
  ) {
    return true;
  }

  return false;
}

/**
 * Sanitizes a user-supplied filename to prevent path traversal or header injection.
 *
 * @param {string} name
 * @param {string} [fallback='secret.txt']
 * @returns {string}
 */
function sanitizeFilename(name, fallback = 'secret.txt') {
  if (!name || typeof name !== 'string') return fallback;
  const base = path.basename(name).replace(/[\x00-\x1f\x7f"\\/;]/g, '_').trim();
  return base.slice(0, 128) || fallback;
}

/**
 * Sets strict HTTP security headers to protect against XSS, clickjacking,
 * MIME-sniffing, and cross-origin data leaks.
 */
function securityHeadersMiddleware() {
  const csp = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' blob: data:",
    "font-src 'self'",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
    "form-action 'self'",
  ].join('; ');

  return (_req, res, next) => {
    res.setHeader('Content-Security-Policy', csp);
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  };
}

/**
 * Prevents browsers and intermediate caches from storing sensitive API payloads.
 */
function noStoreApiMiddleware() {
  return (_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
    res.setHeader('Pragma', 'no-cache');
    next();
  };
}

/**
 * In-memory sliding-window rate limiter per client IP.
 *
 * @param {{ windowMs?: number, max?: number }} [options]
 */
function createRateLimiter({ windowMs = 60_000, max = 60 } = {}) {
  const hits = new Map();

  const cleanup = setInterval(() => {
    const cutoff = Date.now() - windowMs;
    for (const [ip, timestamps] of hits.entries()) {
      const recent = timestamps.filter((t) => t > cutoff);
      if (recent.length === 0) hits.delete(ip);
      else hits.set(ip, recent);
    }
  }, windowMs);
  cleanup.unref();

  return (req, res, next) => {
    const ip = req.ip || req.socket?.remoteAddress || 'unknown';
    const now = Date.now();
    const cutoff = now - windowMs;
    const recent = (hits.get(ip) || []).filter((t) => t > cutoff);

    if (recent.length >= max) {
      const retryAfterSec = Math.max(1, Math.ceil((recent[0] + windowMs - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      return res.status(429).json({
        error: {
          code: 'RATE_LIMITED',
          message: 'Too many requests. Please wait a moment before trying again.',
        },
      });
    }

    recent.push(now);
    hits.set(ip, recent);
    next();
  };
}

module.exports = {
  hasValidImageMagicBytes,
  sanitizeFilename,
  securityHeadersMiddleware,
  noStoreApiMiddleware,
  createRateLimiter,
};
