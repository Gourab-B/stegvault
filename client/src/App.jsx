import { useEffect, useMemo, useRef, useState } from 'react';
import CRTWarp from './components/reactbits/CRTWarp.jsx';
import DecryptedText from './components/reactbits/DecryptedText.jsx';
import MagicBento from './components/reactbits/MagicBento.jsx';

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function getStrength(val) {
  if (!val) return { pct: '0%', color: 'transparent', text: 'Enter passphrase' };
  let score = 0;
  if (val.length >= 8) score += 1;
  if (val.length >= 14) score += 1;
  if (/[A-Z]/.test(val) && /[a-z]/.test(val)) score += 1;
  if (/\d/.test(val) || /[^A-Za-z0-9]/.test(val)) score += 1;

  const levels = [
    { pct: '25%', color: '#ef4444', text: 'Weak' },
    { pct: '50%', color: '#f59e0b', text: 'Fair' },
    { pct: '75%', color: '#38bdf8', text: 'Good' },
    { pct: '100%', color: '#10b981', text: 'Strong' },
  ];
  return levels[Math.max(0, score - 1)];
}

export default function App() {
  const [mode, setMode] = useState('encrypt');
  const [alert, setAlert] = useState('');

  // Encrypt state
  const [encImage, setEncImage] = useState(null);
  const [encImageUrl, setEncImageUrl] = useState('');
  const [encMeta, setEncMeta] = useState(null);
  const [encSourceMode, setEncSourceMode] = useState('paste');
  const [encText, setEncText] = useState('');
  const [encTextFile, setEncTextFile] = useState(null);
  const [encPassword, setEncPassword] = useState('');
  const [showEncPass, setShowEncPass] = useState(false);
  const [encLoading, setEncLoading] = useState(false);
  const [encResult, setEncResult] = useState(null);
  const [encDragOver, setEncDragOver] = useState(false);
  const [txtDragOver, setTxtDragOver] = useState(false);

  // Decrypt state
  const [decImage, setDecImage] = useState(null);
  const [decImageUrl, setDecImageUrl] = useState('');
  const [decPassword, setDecPassword] = useState('');
  const [showDecPass, setShowDecPass] = useState(false);
  const [decLoading, setDecLoading] = useState(false);
  const [decResult, setDecResult] = useState(null);
  const [decDragOver, setDecDragOver] = useState(false);
  const [copied, setCopied] = useState(false);

  const encImgRef = useRef(null);
  const encTxtRef = useRef(null);
  const decImgRef = useRef(null);

  useEffect(() => {
    return () => {
      if (encImageUrl) URL.revokeObjectURL(encImageUrl);
      if (encResult?.url) URL.revokeObjectURL(encResult.url);
      if (decImageUrl) URL.revokeObjectURL(decImageUrl);
    };
  }, [encImageUrl, encResult, decImageUrl]);

  const payloadBytes = useMemo(() => {
    if (encSourceMode === 'paste') return new TextEncoder().encode(encText).length;
    return encTextFile ? encTextFile.size : 0;
  }, [encSourceMode, encText, encTextFile]);

  const capacityPct = useMemo(() => {
    if (!encMeta) return 0;
    return encMeta.maxPayloadBytes > 0
      ? Math.min(100, (payloadBytes / encMeta.maxPayloadBytes) * 100)
      : 100;
  }, [encMeta, payloadBytes]);

  const isOverCapacity = encMeta ? payloadBytes > encMeta.maxPayloadBytes : false;
  const strength = useMemo(() => getStrength(encPassword), [encPassword]);

  async function handleEncImage(file) {
    if (!file) return;
    setAlert('');
    if (!file.type.startsWith('image/')) {
      setAlert('Please select a valid image file (PNG, JPEG, WebP, or BMP).');
      return;
    }

    if (encImageUrl) URL.revokeObjectURL(encImageUrl);
    setEncImage(file);
    setEncImageUrl(URL.createObjectURL(file));

    const form = new FormData();
    form.append('image', file);
    try {
      const res = await fetch('/api/inspect', { method: 'POST', body: form });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error?.message || 'Failed to inspect image.');
      setEncMeta(data);
    } catch (err) {
      setAlert(err.message);
    }
  }

  function clearEncImage(e) {
    e.stopPropagation();
    if (encImageUrl) URL.revokeObjectURL(encImageUrl);
    setEncImage(null);
    setEncImageUrl('');
    setEncMeta(null);
    if (encImgRef.current) encImgRef.current.value = '';
  }

  async function handleEncrypt() {
    setAlert('');
    if (!encImage) return setAlert('Please upload a cover image first.');
    if (!encPassword) return setAlert('Please enter a passphrase.');

    const form = new FormData();
    form.append('image', encImage);
    form.append('password', encPassword);

    if (encSourceMode === 'file') {
      if (!encTextFile) return setAlert('Please select a .txt file to encrypt.');
      form.append('textFile', encTextFile);
    } else {
      if (!encText.length) return setAlert('Please enter some text to encrypt.');
      form.append('text', encText);
      form.append('filename', 'secret.txt');
    }

    setEncLoading(true);
    try {
      const res = await fetch('/api/encrypt', { method: 'POST', body: form });
      if (!res.ok) {
        const errData = await res.json().catch(() => ({}));
        throw new Error(errData.error?.message || 'Encryption failed.');
      }

      const blob = await res.blob();
      if (encResult?.url) URL.revokeObjectURL(encResult.url);

      const url = URL.createObjectURL(blob);
      const filename = res.headers.get('X-Output-Filename') || 'encrypted.png';
      const used = Number(res.headers.get('X-Capacity-Used') || 0);
      const total = Number(res.headers.get('X-Capacity-Total') || 0);

      setEncResult({ url, filename, used, total });
    } catch (err) {
      setAlert(err.message);
    } finally {
      setEncLoading(false);
    }
  }

  function handleDecImage(file) {
    if (!file) return;
    setAlert('');
    if (file.type && file.type !== 'image/png') {
      setAlert('Stego images must be lossless PNG files.');
      return;
    }
    if (decImageUrl) URL.revokeObjectURL(decImageUrl);
    setDecImage(file);
    setDecImageUrl(URL.createObjectURL(file));
  }

  function clearDecImage(e) {
    e.stopPropagation();
    if (decImageUrl) URL.revokeObjectURL(decImageUrl);
    setDecImage(null);
    setDecImageUrl('');
    if (decImgRef.current) decImgRef.current.value = '';
  }

  async function handleDecrypt() {
    setAlert('');
    if (!decImage) return setAlert('Please upload a stego PNG image.');
    if (!decPassword) return setAlert('Please enter the decryption passphrase.');

    const form = new FormData();
    form.append('image', decImage);
    form.append('password', decPassword);

    setDecLoading(true);
    try {
      const res = await fetch('/api/decrypt', { method: 'POST', body: form });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error?.message || 'Decryption failed.');
      setDecResult({
        filename: data.filename || 'secret.txt',
        text: data.text || '',
        sizeBytes: data.sizeBytes || 0,
      });
    } catch (err) {
      setDecResult(null);
      setAlert(err.message);
    } finally {
      setDecLoading(false);
    }
  }

  async function handleCopy() {
    if (!decResult?.text) return;
    await navigator.clipboard.writeText(decResult.text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  function handleDownloadTxt() {
    if (!decResult) return;
    const blob = new Blob([decResult.text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = decResult.filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  const encryptBentoItems = [
    {
      id: 'enc-cover',
      content: (
        <>
          <div className="card-header">
            <h2>Cover Image</h2>
            <span className="hint">PNG, JPEG, WebP, BMP</span>
          </div>

          <div
            className={`dropzone ${encDragOver ? 'drag-over' : ''}`}
            tabIndex={0}
            role="button"
            aria-label="Upload cover image"
            onClick={(e) => {
              if (e.target.tagName !== 'BUTTON') encImgRef.current?.click();
            }}
            onDragOver={(e) => {
              e.preventDefault();
              setEncDragOver(true);
            }}
            onDragLeave={() => setEncDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setEncDragOver(false);
              handleEncImage(e.dataTransfer.files?.[0]);
            }}
          >
            <input
              ref={encImgRef}
              type="file"
              accept="image/png,image/jpeg,image/webp,image/bmp"
              hidden
              onChange={(e) => handleEncImage(e.target.files?.[0])}
            />
            {!encImageUrl ? (
              <div className="drop-empty">
                <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6">
                  <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
                  <polyline points="17 8 12 3 7 8" />
                  <line x1="12" y1="3" x2="12" y2="15" />
                </svg>
                <p><strong>Drop cover image</strong> or click to browse</p>
                <span>Max 25 MB, lossless PNG output</span>
              </div>
            ) : (
              <div className="preview-wrap">
                <img src={encImageUrl} alt="Cover image preview" />
                <button type="button" className="btn-ghost btn-sm" onClick={clearEncImage}>
                  Change image
                </button>
              </div>
            )}
          </div>

          {encMeta && (
            <div className="meta-grid">
              <div className="meta-item">
                <span className="meta-label">Resolution</span>
                <span className="meta-value tabular">
                  {encMeta.width} × {encMeta.height} ({encMeta.format.toUpperCase()})
                </span>
              </div>
              <div className="meta-item">
                <span className="meta-label">Max Capacity</span>
                <span className="meta-value tabular accent">{formatBytes(encMeta.maxPayloadBytes)}</span>
              </div>
            </div>
          )}
        </>
      ),
    },
    {
      id: 'enc-secret',
      content: (
        <>
          <div className="card-header">
            <h2>Secret Text &amp; Passphrase</h2>
            <div className="input-toggle" role="group" aria-label="Text input method">
              <button
                type="button"
                className={`toggle-chip ${encSourceMode === 'paste' ? 'active' : ''}`}
                onClick={() => setEncSourceMode('paste')}
              >
                Type / Paste
              </button>
              <button
                type="button"
                className={`toggle-chip ${encSourceMode === 'file' ? 'active' : ''}`}
                onClick={() => setEncSourceMode('file')}
              >
                Upload .txt
              </button>
            </div>
          </div>

          {encSourceMode === 'paste' ? (
            <textarea
              className="textarea"
              rows={4}
              placeholder="Paste or type the secret text you want to encrypt and hide..."
              value={encText}
              onChange={(e) => setEncText(e.target.value)}
            />
          ) : (
            <div
              className={`dropzone dropzone-compact ${txtDragOver ? 'drag-over' : ''}`}
              tabIndex={0}
              role="button"
              onClick={() => encTxtRef.current?.click()}
              onDragOver={(e) => {
                e.preventDefault();
                setTxtDragOver(true);
              }}
              onDragLeave={() => setTxtDragOver(false)}
              onDrop={(e) => {
                e.preventDefault();
                setTxtDragOver(false);
                if (e.dataTransfer.files?.[0]) setEncTextFile(e.dataTransfer.files[0]);
              }}
            >
              <input
                ref={encTxtRef}
                type="file"
                accept=".txt,.md,.json,.csv,.log,text/plain"
                hidden
                onChange={(e) => {
                  if (e.target.files?.[0]) setEncTextFile(e.target.files[0]);
                }}
              />
              <p>
                {encTextFile ? (
                  <>
                    <strong>{encTextFile.name}</strong> ({formatBytes(encTextFile.size)})
                  </>
                ) : (
                  <>
                    <strong>Drop a .txt file</strong> or click to select
                  </>
                )}
              </p>
            </div>
          )}

          <div className="capacity-meter">
            <div className="capacity-row">
              <span>
                Payload size: <strong className="tabular">{formatBytes(payloadBytes)}</strong>
              </span>
              <span className="tabular">
                {!encMeta
                  ? 'Select an image'
                  : isOverCapacity
                  ? `Exceeds raw limit (${formatBytes(encMeta.maxPayloadBytes)})`
                  : `${capacityPct.toFixed(1)}% of ${formatBytes(encMeta.maxPayloadBytes)}`}
              </span>
            </div>
            <div className="progress-track">
              <div
                className={`progress-fill ${isOverCapacity ? 'over' : ''}`}
                style={{ width: `${capacityPct.toFixed(1)}%` }}
              />
            </div>
          </div>

          <div className="field">
            <label htmlFor="enc-password">Passphrase</label>
            <div className="password-wrap">
              <input
                id="enc-password"
                type={showEncPass ? 'text' : 'password'}
                className="input"
                placeholder="Enter a strong passphrase"
                autoComplete="new-password"
                value={encPassword}
                onChange={(e) => setEncPassword(e.target.value)}
              />
              <button
                type="button"
                className="eye-btn"
                onClick={() => setShowEncPass((v) => !v)}
              >
                {showEncPass ? 'Hide' : 'Show'}
              </button>
            </div>
            <div className="strength-row">
              <div className="strength-track">
                <div
                  className="strength-fill"
                  style={{ width: strength.pct, background: strength.color }}
                />
              </div>
              <span className="strength-text">{strength.text}</span>
            </div>
          </div>

          <button type="button" className="btn-primary" disabled={encLoading} onClick={handleEncrypt}>
            {encLoading ? 'Encrypting & Embedding...' : 'Encrypt & Embed into PNG'}
          </button>
        </>
      ),
    },
  ];

  const decryptBentoItems = [
    {
      id: 'dec-image',
      content: (
        <>
          <div className="card-header">
            <h2>Stego Image</h2>
            <span className="hint">Unmodified PNG</span>
          </div>

          <div
            className={`dropzone ${decDragOver ? 'drag-over' : ''}`}
            tabIndex={0}
            role="button"
            aria-label="Upload stego PNG"
            onClick={(e) => {
              if (e.target.tagName !== 'BUTTON') decImgRef.current?.click();
            }}
            onDragOver={(e) => {
              e.preventDefault();
              setDecDragOver(true);
            }}
            onDragLeave={() => setDecDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDecDragOver(false);
              handleDecImage(e.dataTransfer.files?.[0]);
            }}
          >
            <input
              ref={decImgRef}
              type="file"
              accept="image/png"
              hidden
              onChange={(e) => handleDecImage(e.target.files?.[0])}
            />
            {!decImageUrl ? (
              <div className="drop-empty">
                <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6">
                  <rect x="3" y="3" width="18" height="18" rx="3" />
                  <path d="M9 12l2 2 4-4" />
                </svg>
                <p><strong>Drop stego PNG</strong> or click to browse</p>
                <span>Must be the original lossless PNG</span>
              </div>
            ) : (
              <div className="preview-wrap">
                <img src={decImageUrl} alt="Stego image preview" />
                <button type="button" className="btn-ghost btn-sm" onClick={clearDecImage}>
                  Change image
                </button>
              </div>
            )}
          </div>
        </>
      ),
    },
    {
      id: 'dec-passphrase',
      content: (
        <>
          <div className="card-header">
            <h2>Passphrase</h2>
          </div>

          <div className="field">
            <label htmlFor="dec-password">Decryption Passphrase</label>
            <div className="password-wrap">
              <input
                id="dec-password"
                type={showDecPass ? 'text' : 'password'}
                className="input"
                placeholder="Enter the passphrase used to encrypt"
                autoComplete="current-password"
                value={decPassword}
                onChange={(e) => setDecPassword(e.target.value)}
              />
              <button
                type="button"
                className="eye-btn"
                onClick={() => setShowDecPass((v) => !v)}
              >
                {showDecPass ? 'Hide' : 'Show'}
              </button>
            </div>
          </div>

          <p className="helper-note">
            AES-256-GCM verifies both your passphrase and pixel integrity. If even a single bit
            was altered by lossy compression, decryption will safely fail.
          </p>

          <button type="button" className="btn-primary" disabled={decLoading} onClick={handleDecrypt}>
            {decLoading ? 'Extracting & Decrypting...' : 'Extract & Decrypt'}
          </button>
        </>
      ),
    },
  ];

  return (
    <>
      <div className="crt-bg-layer" aria-hidden="true">
        <CRTWarp
          color="#10b981"
          backgroundColor="#0b0f17"
          brightness={0.42}
          scanlineStrength={0.45}
          curvature={0.18}
          vignette={0.42}
          noise={0.08}
          flicker={0.08}
          interference={0.12}
          mouseReact={true}
          changeOnClick={false}
        />
      </div>

      <div className="app-shell">
        <header className="topbar">
          <div className="brand">
            <img src="/logo-icon.png" alt="StegVault logo" className="brand-logo" />
            <div>
              <h1>
                <DecryptedText
                  text="StegVault"
                  animateOn="view"
                  sequential={true}
                  speed={45}
                />
              </h1>
              <p className="subtitle">AES-256-GCM encrypted text inside lossless PNG pixels</p>
            </div>
          </div>

          <div className="tech-pills" aria-label="Security specifications">
            <span className="pill">PBKDF2-SHA256</span>
            <span className="pill">AES-256-GCM</span>
            <span className="pill">RGB 1-Bit LSB</span>
          </div>
        </header>

        <main className="main-content">
          <div className="mode-switcher" role="tablist" aria-label="Operation mode">
            <button
              type="button"
              className={`mode-btn ${mode === 'encrypt' ? 'active' : ''}`}
              role="tab"
              aria-selected={mode === 'encrypt'}
              onClick={() => {
                setMode('encrypt');
                setAlert('');
              }}
            >
              Encrypt &amp; Hide
            </button>
            <button
              type="button"
              className={`mode-btn ${mode === 'decrypt' ? 'active' : ''}`}
              role="tab"
              aria-selected={mode === 'decrypt'}
              onClick={() => {
                setMode('decrypt');
                setAlert('');
              }}
            >
              Decrypt &amp; Extract
            </button>
          </div>

          {alert && (
            <div className="alert" role="alert">
              <span>{alert}</span>
              <button type="button" className="alert-close" aria-label="Dismiss alert" onClick={() => setAlert('')}>
                &times;
              </button>
            </div>
          )}

          {mode === 'encrypt' ? (
            <section className="panel" role="tabpanel">
              <MagicBento
                key="bento-encrypt"
                className="steg-bento"
                items={encryptBentoItems}
                columns={2}
                gap={12}
                radius={28}
                glowColor="#10b981"
                enableSpotlight={true}
                enableBorderGlow={false}
                enableStars={true}
                particleCount={16}
                spotlightRadius={320}
                clickEffect={true}
                textAutoHide={false}
              />

              {encResult && (
                <MagicBento
                  key="bento-enc-result"
                  className="steg-bento steg-bento-result"
                  columns={1}
                  gap={12}
                  radius={28}
                  glowColor="#10b981"
                  enableSpotlight={true}
                  enableBorderGlow={false}
                  enableStars={true}
                  particleCount={16}
                  spotlightRadius={360}
                  clickEffect={true}
                  textAutoHide={false}
                  items={[
                    {
                      id: 'enc-res',
                      content: (
                        <>
                          <div className="result-header">
                            <div>
                              <h3>Your Stego PNG is Ready</h3>
                              <p className="status-note">Encrypted and embedded into lossless PNG</p>
                            </div>
                            <a
                              href={encResult.url}
                              download={encResult.filename}
                              className="btn-primary btn-auto"
                            >
                              Download Stego PNG
                            </a>
                          </div>

                          <div className="result-body">
                            <img src={encResult.url} className="result-thumb" alt="Generated stego PNG preview" />
                            <div className="result-details">
                              <p className="detail-line">
                                Output file: <strong className="tabular">{encResult.filename}</strong>
                              </p>
                              <p className="detail-line">
                                Capacity used:{' '}
                                <strong className="tabular">
                                  {encResult.total
                                    ? `${formatBytes(encResult.used)} / ${formatBytes(encResult.total)} (${(
                                        (encResult.used / encResult.total) *
                                        100
                                      ).toFixed(1)}%)`
                                    : formatBytes(encResult.used)}
                                </strong>
                              </p>
                              <div className="callout-warning">
                                <strong>Important:</strong> Always share this PNG as an uncompressed{' '}
                                <strong>File / Document</strong>. Apps like WhatsApp (standard photo), Discord,
                                or X/Twitter re-compress images and will destroy the hidden data.
                              </div>
                            </div>
                          </div>
                        </>
                      ),
                    },
                  ]}
                />
              )}
            </section>
          ) : (
            <section className="panel" role="tabpanel">
              <MagicBento
                key="bento-decrypt"
                className="steg-bento"
                items={decryptBentoItems}
                columns={2}
                gap={12}
                radius={28}
                glowColor="#10b981"
                enableSpotlight={true}
                enableBorderGlow={false}
                enableStars={true}
                particleCount={16}
                spotlightRadius={320}
                clickEffect={true}
                textAutoHide={false}
              />

              {decResult && (
                <MagicBento
                  key="bento-dec-result"
                  className="steg-bento steg-bento-result"
                  columns={1}
                  gap={12}
                  radius={28}
                  glowColor="#10b981"
                  enableSpotlight={true}
                  enableBorderGlow={false}
                  enableStars={true}
                  particleCount={16}
                  spotlightRadius={360}
                  clickEffect={true}
                  textAutoHide={false}
                  items={[
                    {
                      id: 'dec-res',
                      content: (
                        <>
                          <div className="result-header">
                            <div>
                              <h3>{decResult.filename}</h3>
                              <p className="detail-line">
                                Integrity verified, recovered <strong className="tabular">{formatBytes(decResult.sizeBytes)}</strong>
                              </p>
                            </div>
                            <div className="result-actions">
                              <button type="button" className="btn-ghost" onClick={handleCopy}>
                                {copied ? 'Copied!' : 'Copy Text'}
                              </button>
                              <button type="button" className="btn-primary btn-auto" onClick={handleDownloadTxt}>
                                Download .txt
                              </button>
                            </div>
                          </div>

                          <pre className="code-output">{decResult.text}</pre>
                        </>
                      ),
                    },
                  ]}
                />
              )}
            </section>
          )}
        </main>

        <footer className="footer">
          <span>StegVault uses 150,000-round PBKDF2, AES-256-GCM, gzip, and 1-bit RGB LSB</span>
        </footer>
      </div>
    </>
  );
}
