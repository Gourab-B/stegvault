# StegVault

**StegVault** is a full-stack web application that encrypts text or `.txt` files and hides them inside lossless PNG images using authenticated cryptography and 1-bit RGB Least Significant Bit (LSB) steganography.

---

## What It Does

1. **Encrypt & Hide**
   - Accepts a cover image (`PNG`, `JPEG`, `WebP`, or `BMP`) and either pasted text or an uploaded `.txt` file.
   - Compresses the text and original filename with `gzip`.
   - Derives a 256-bit key from your passphrase using **PBKDF2-SHA256** (150,000 iterations + 16-byte random salt).
   - Encrypts the compressed payload using **AES-256-GCM** (12-byte random IV + 16-byte authentication tag).
   - Packs a `53`-byte `STGV` binary frame and embeds it into the 1-bit LSB of the **R, G, and B** channels (leaving Alpha untouched to avoid premultiplied-alpha corruption).
   - Exports a **lossless PNG** image.

2. **Decrypt & Extract**
   - Reads the `STGV` frame from an unmodified stego PNG.
   - Verifies the passphrase and pixel integrity via **AES-256-GCM** authentication.
   - Decompresses and restores the original filename and text content.

---

## Security & Privacy Design

- **Zero Disk Storage**: Uploaded images and text are processed strictly in RAM via `multer.memoryStorage()` and never written to disk.
- **Key Material Zeroing**: Derived AES-256 key buffers are wiped (`key.fill(0)`) immediately after encryption/decryption.
- **No API Caching**: All `/api/*` responses include `Cache-Control: no-store, no-cache, must-revalidate, private`.
- **Magic-Byte Verification**: Uploaded images are validated by actual binary file signatures (PNG, JPEG, WebP, BMP, GIF, TIFF) rather than trusting client MIME types.
- **Resource & Bomb Guards**:
  - `sharp` enforces a `25,000,000` pixel limit (`limitInputPixels`) against pixel-flood decompression bombs.
  - `zlib.gunzipSync` enforces a `10 MB` decompression cap (`maxOutputLength`).
  - Passphrases are capped at `1024` characters to prevent PBKDF2 CPU exhaustion.
  - Sliding-window IP rate limiter (`60 requests/min` per IP) on `/api/*`.
- **Strict HTTP Security Headers**: `Content-Security-Policy` (self-hosted fonts & scripts, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, and `Cross-Origin-Resource-Policy: same-origin`.

---

## How to Use

### Prerequisites
- **Node.js** v20+ (tested on v24)

### Setup & Run
```bash
# 1. Install dependencies
npm install

# 2. Build the React + Vite frontend
npm run build

# 3. Start the Express server
npm start
```
Open `http://localhost:3000` in your browser.

### Development Mode
Run the backend and Vite dev server (with `/api` proxy) in two terminals:
```bash
npm run dev
npm run dev:client
```

### Run Tests
```bash
npm test
```

### Sharing Stego Images Safely
> **Important:** Always send the generated stego PNG as an uncompressed **File / Document**. Messaging and social platforms (such as WhatsApp standard photo mode, Discord, or X/Twitter) re-compress uploaded images and will destroy the hidden LSB data.

---

## API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Health check |
| `POST` | `/api/inspect` | Upload `image` to inspect dimensions and max steganography byte capacity |
| `POST` | `/api/encrypt` | Upload `image`, `password`, and `text` or `textFile`; returns lossless stego PNG |
| `POST` | `/api/decrypt` | Upload stego `image` and `password`; returns JSON `{ filename, text, sizeBytes }` |

---

## Tech Stack
- **Backend**: Node.js, Express 5, Multer, Sharp, built-in `node:crypto` & `node:zlib`
- **Frontend**: React 19, Vite, self-hosted `Darker Grotesque` & `Host Grotesk` fonts, React Bits (`CRTWarp`, `DecryptedText`, `MagicBento`)
