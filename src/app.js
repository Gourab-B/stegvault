const path = require('node:path');
const express = require('express');
const multer = require('multer');
const { StegError } = require('./errors');
const { encryptPayload, decryptPayload } = require('./crypto');
const {
  inspectImage,
  packFrame,
  embedInImage,
  extractFromImage,
} = require('./steganography');
const {
  hasValidImageMagicBytes,
  sanitizeFilename,
  securityHeadersMiddleware,
  noStoreApiMiddleware,
  createRateLimiter,
} = require('./security');

const MAX_IMAGE_BYTES = 25 * 1024 * 1024; // 25 MB
const ALLOWED_IMAGE_MIME = new Set([
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/bmp',
  'image/tiff',
  'image/gif',
]);

const upload = multer({
  storage: multer.memoryStorage(),
  limits: {
    fileSize: MAX_IMAGE_BYTES,
    fieldSize: 5 * 1024 * 1024, // 5 MB max raw text field
    files: 2,
    fields: 10,
  },
});

/**
 * Extracts a single uploaded file from req.files[fieldName] safely.
 *
 * @param {import('express').Request} req
 * @param {string} fieldName
 * @returns {Express.Multer.File | undefined}
 */
function getUploadedFile(req, fieldName) {
  if (!req.files || Array.isArray(req.files)) return undefined;
  const list = req.files[fieldName];
  return Array.isArray(list) && list.length > 0 ? list[0] : undefined;
}

/**
 * Validates that an uploaded image file exists, has a supported MIME type,
 * and passes binary magic-byte inspection.
 *
 * @param {Express.Multer.File | undefined} file
 */
function assertValidImageFile(file) {
  if (!file) {
    throw new StegError('MISSING_IMAGE', 'Please upload a cover image file.');
  }
  if (file.mimetype && !ALLOWED_IMAGE_MIME.has(file.mimetype)) {
    throw new StegError(
      'UNSUPPORTED_IMAGE_TYPE',
      `Unsupported image type (${file.mimetype}). Use PNG, JPEG, WebP, or BMP.`
    );
  }
  if (!hasValidImageMagicBytes(file.buffer)) {
    throw new StegError(
      'INVALID_IMAGE',
      'File signature does not match a valid image format.'
    );
  }
}

function createApp(options = {}) {
  const { rateLimitMax = 60, rateLimitWindowMs = 60_000 } = options;
  const app = express();

  app.disable('x-powered-by');
  app.use(securityHeadersMiddleware());
  app.use('/api', noStoreApiMiddleware());
  app.use('/api', createRateLimiter({ windowMs: rateLimitWindowMs, max: rateLimitMax }));

  app.use(express.static(path.join(__dirname, '..', 'public')));

  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', service: 'stegvault' });
  });

  app.post(
    '/api/inspect',
    upload.fields([{ name: 'image', maxCount: 1 }]),
    async (req, res, next) => {
      try {
        const imageFile = getUploadedFile(req, 'image');
        assertValidImageFile(imageFile);
        const info = await inspectImage(imageFile.buffer);
        res.json(info);
      } catch (err) {
        next(err);
      }
    }
  );

  app.post(
    '/api/encrypt',
    upload.fields([
      { name: 'image', maxCount: 1 },
      { name: 'textFile', maxCount: 1 },
    ]),
    async (req, res, next) => {
      try {
        const imageFile = getUploadedFile(req, 'image');
        assertValidImageFile(imageFile);

        const textFile = getUploadedFile(req, 'textFile');
        const rawText = typeof req.body?.text === 'string' ? req.body.text : '';
        const password = typeof req.body?.password === 'string' ? req.body.password : '';

        let textBuffer;
        let filename = 'secret.txt';

        if (textFile) {
          textBuffer = textFile.buffer;
          filename = sanitizeFilename(textFile.originalname);
        } else if (rawText.length > 0) {
          textBuffer = Buffer.from(rawText, 'utf8');
          if (typeof req.body?.filename === 'string' && req.body.filename.trim()) {
            filename = sanitizeFilename(req.body.filename.trim());
          }
        } else {
          throw new StegError('MISSING_TEXT', 'Provide either a text file or text content to encrypt.');
        }

        if (textBuffer.length === 0) {
          throw new StegError('EMPTY_TEXT', 'The text payload cannot be empty.');
        }

        const encrypted = encryptPayload(textBuffer, password, filename);
        const frame = packFrame(encrypted);
        const { pngBuffer, width, height, totalBytes } = await embedInImage(imageFile.buffer, frame);

        const baseName = path
          .parse(imageFile.originalname || 'image')
          .name.replace(/[^a-zA-Z0-9_-]/g, '_')
          .slice(0, 64);
        const outputName = `${baseName || 'image'}_encrypted.png`;

        res.setHeader('Content-Type', 'image/png');
        res.setHeader('Content-Disposition', `attachment; filename="${outputName}"`);
        res.setHeader('X-Image-Width', String(width));
        res.setHeader('X-Image-Height', String(height));
        res.setHeader('X-Capacity-Total', String(totalBytes));
        res.setHeader('X-Capacity-Used', String(frame.length));
        res.setHeader('X-Output-Filename', outputName);
        res.send(pngBuffer);
      } catch (err) {
        next(err);
      }
    }
  );

  app.post(
    '/api/decrypt',
    upload.fields([{ name: 'image', maxCount: 1 }]),
    async (req, res, next) => {
      try {
        const imageFile = getUploadedFile(req, 'image');
        assertValidImageFile(imageFile);

        const password = typeof req.body?.password === 'string' ? req.body.password : '';
        const extracted = await extractFromImage(imageFile.buffer);
        const { filename, textBuffer } = decryptPayload(
          extracted.salt,
          extracted.iv,
          extracted.authTag,
          extracted.ciphertext,
          password
        );

        res.json({
          filename: sanitizeFilename(filename),
          text: textBuffer.toString('utf8'),
          sizeBytes: textBuffer.length,
        });
      } catch (err) {
        next(err);
      }
    }
  );

  // Global error handler (never expose stack traces or user data)
  app.use((err, _req, res, _next) => {
    if (err instanceof StegError) {
      return res.status(err.status).json({ error: { code: err.code, message: err.message } });
    }
    if (err instanceof multer.MulterError) {
      const message =
        err.code === 'LIMIT_FILE_SIZE'
          ? 'Uploaded file exceeds the 25 MB limit.'
          : 'Invalid upload request.';
      return res.status(400).json({ error: { code: err.code, message } });
    }
    return res.status(500).json({
      error: { code: 'INTERNAL_ERROR', message: 'An unexpected server error occurred.' },
    });
  });

  return app;
}

module.exports = { createApp };
