'use strict';

(function (global) {
  // -------------------------------------------------------------------------
  // 1. Safe Constants, State & Session Isolation Pipeline
  // -------------------------------------------------------------------------
  const ALLOWED_DEMO_PUBKEYS_B64 = Object.freeze({
    sender: 'bcPkG+mikIXZOl+1RJNdJRBVx4EgPkrUwxUMy9TR4es=',
    receiver: '7JM50XE29Ne2G0YOPHYh1x44IDFuMNr/daqlQxQ3yPo=',
    merchant: '6yU3hHVabtuPp6PzxBKsiO0qip2EqGdH19bufzfKnX0=',
    admin: 'BjgLHg4Lrh5UJZDjdlMo+Rl8uXHhXPi6B4hOPfSyR/0=',
    rishi: 'tzWqAVjhU9ylCq7j3ij+BHIDRz63VCuRKU07tlCZxdI=',
  });

  const PBKDF2_ITERATIONS = 310000;
  const MAX_PIN_FAILURES = 5;
  const PIN_LOCK_MS = 30000;
  const VOUCHER_EXPIRY_SECONDS_DEFAULT = 300;
  const OFFLINE_PER_VOUCHER_CAP_DEFAULT = 5000;
  const OFFLINE_SPENDING_LIMIT_DEFAULT = 10000;
  const IDB_NAME = 'airupi_secure_store';
  const IDB_VERSION = 2;

  const TERMINAL_STATES = new Set([
    'settled',
    'rejected',
    'rejected_insufficient_funds',
    'failed_insufficient_funds',
    'rejected_superseded',
    'conflict',
    'double_spend',
    'expired',
    'cancelled',
  ]);
  const PROTECTED_PENDING_STATES = new Set([
    'pending',
    'pending_lock',
    'voucher_issued',
    'merchant_accepted',
    'receipt_issued',
    'pending_settlement',
    'uploaded_awaiting_bank',
    'verified offline',
    'received',
    'awaiting_recipient',
    'awaiting_payer',
    'reconciled',
    'failed_insufficient_funds',
    'rejected_insufficient_funds',
  ]);

  // Isolated in-memory session pipeline (never expose private seeds or passwords globally)
  let currentUser = safeJsonParse(localStorage.getItem('airupi_auth_user'), null);
  let csrfToken = null;
  let sessionAesKey = null; // Non-extractable WebCrypto AES-GCM key handle kept strictly in closure memory
  let signingKeyState = currentUser ? 'unknown' : 'unauthenticated';
  let signingKeyError = '';
  let enrollBusy = false;
  const BLOCKING_SIGNING_KEY_STATES = new Set([
    'missing_bound_key',
    'key_mismatch',
    'enrollment_failed',
    'storage_error',
    'legacy_plaintext',
    'locked_passphrase_mismatch',
  ]);
  let verifiedMerchant = null;
  let latestMerchantReceipt = null;
  let pendingReceiptVoucher = null;
  let pendingReserveIdemKey = null;
  let qrExpiryTimer = null;
  let sessionGeneration = 0;
  let balanceRefreshSeq = 0;
  let sessionAbortController = new AbortController();
  let balanceVisible = false;
  let lastRevealedPendingOut = 0;
  let lastRevealedPendingIn = 0;
  let histFilter = 'a';
  let currentActiveView = 'home';
  let latestMintedVoucher = null;
  let activePendingLock = null;
  let serverTxList = [];
  let lastSendErrorReason = null;
  let mintBusy = false;
  let scannerStream = null;
  let isScanningLocked = false;
  let scanCooldownTimer = null;
  let modalCountdownTimer = null;
  let cachedLedgers = { payer: [], merchant: [] };
  let knownNonces = new Set();
  let currentNonce = 0;
  const syncBusy = { payer: false, merchant: false, pkg: false };
  const pendingPkgRetry = { payer: false, merchant: false };
  const syncRetryAfter = { payer: 0, merchant: 0, pkg: 0 };

  function apiFetch(url, options = {}) {
    const opts = { ...options };
    const method = String(opts.method || 'GET').toUpperCase();
    const headers = { ...(opts.headers || {}) };
    if (method !== 'GET' && method !== 'HEAD' && csrfToken && !headers['X-CSRF-Token']) {
      headers['X-CSRF-Token'] = csrfToken;
    }
    opts.headers = headers;
    return fetch(url, opts);
  }

  function isValidUpiPinFormat(pin) {
    return typeof pin === 'string' && /^\d{4,6}$/.test(pin);
  }

  function generateIdempotencyKey() {
    const arr = crypto.getRandomValues(new Uint8Array(16));
    return 'idem_' + Array.from(arr).map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  function getCachedMerchants() {
    return safeJsonParse(localStorage.getItem('airupi_merchant_pubs_v1'), {});
  }

  function cacheMerchantInfo(info) {
    if (!info || !info.vpa || !info.pub_key) return;
    const all = getCachedMerchants();
    all[String(info.vpa).toLowerCase()] = {
      name: info.name || info.vpa,
      vpa: info.vpa,
      role: info.role || 'merchant',
      is_merchant: Boolean(info.is_merchant || info.role === 'merchant'),
      pub_key: info.pub_key,
    };
    localStorage.setItem('airupi_merchant_pubs_v1', JSON.stringify(all));
  }

  function safeJsonParse(raw, fallback) {
    if (!raw || typeof raw !== 'string') return fallback;
    try {
      const parsed = JSON.parse(raw);
      return parsed ?? fallback;
    } catch (_) {
      return fallback;
    }
  }

  function sanitizeUserForStorage(user) {
    if (!user || typeof user !== 'object') return null;
    return {
      id: user.id,
      username: user.username,
      name: user.name,
      vpa: user.vpa,
      role: user.role,
      balance: user.balance,
      pub_key: user.pub_key,
      key_bound: Boolean(user.key_bound),
      has_upi_pin: user.has_upi_pin !== undefined ? Boolean(user.has_upi_pin) : undefined,
      is_flagged: Boolean(user.is_flagged),
      flag_reason: user.flag_reason || null,
      offline_limit: user.offline_limit || OFFLINE_SPENDING_LIMIT_DEFAULT,
      per_voucher_cap: user.per_voucher_cap || OFFLINE_PER_VOUCHER_CAP_DEFAULT,
      voucher_expiry_seconds: user.voucher_expiry_seconds || VOUCHER_EXPIRY_SECONDS_DEFAULT,
    };
  }

  // -------------------------------------------------------------------------
  // 2. Safe DOM Construction Helpers (Zero dynamic innerHTML)
  // -------------------------------------------------------------------------
  function el(tag, opts = {}, children = []) {
    const node = document.createElement(tag);
    if (opts.className) node.className = opts.className;
    if (opts.id) node.id = opts.id;
    if (opts.type) node.type = opts.type;
    if (opts.text !== undefined) node.textContent = String(opts.text);
    if (opts.style) {
      for (const [k, v] of Object.entries(opts.style)) {
        node.style[k] = v;
      }
    }
    if (opts.dataset) {
      for (const [k, v] of Object.entries(opts.dataset)) {
        node.dataset[k] = v;
      }
    }
    if (opts.attrs) {
      for (const [k, v] of Object.entries(opts.attrs)) {
        node.setAttribute(k, v);
      }
    }
    if (opts.onClick) node.addEventListener('click', opts.onClick);
    for (const child of Array.isArray(children) ? children : [children]) {
      if (child === null || child === undefined) continue;
      node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return node;
  }

  function clearChildren(node) {
    if (!node) return;
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showBanner(text, kind = 'danger', timeoutMs = 2800) {
    const banner = document.getElementById('verdictBanner');
    if (!banner) return;
    banner.textContent = String(text);
    banner.classList.remove('hidden');
    if (kind === 'ok') {
      banner.style.background = 'rgba(52, 211, 153, 0.14)';
      banner.style.color = 'var(--ok)';
      banner.style.border = '1px solid var(--ok)';
    } else if (kind === 'warn') {
      banner.style.background = 'rgba(245, 158, 11, 0.14)';
      banner.style.color = 'var(--warn)';
      banner.style.border = '1px solid var(--warn)';
    } else {
      banner.style.background = 'var(--danger-bg)';
      banner.style.color = 'var(--danger)';
      banner.style.border = '1px solid var(--danger)';
    }
    if (timeoutMs > 0) {
      clearTimeout(scanCooldownTimer);
      scanCooldownTimer = setTimeout(() => {
        banner.classList.add('hidden');
        isScanningLocked = false;
      }, timeoutMs);
    }
  }

  // -------------------------------------------------------------------------
  // 3. Encoding, Canonical Hashes & Sound
  // -------------------------------------------------------------------------
  function b64ToUint8(b64) {
    if (typeof b64 !== 'string') throw new Error('Invalid base64');
    const bin = atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  function uint8ToB64(arr) {
    let bin = '';
    for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
    return btoa(bin);
  }

  function isCanonicalBase64Bytes(str, expectedLen) {
    if (typeof str !== 'string') return false;
    try {
      const bytes = b64ToUint8(str);
      return bytes.length === expectedLen && uint8ToB64(bytes) === str;
    } catch (_) {
      return false;
    }
  }

  async function computeTxId(v) {
    const payload = v.v === '2'
      ? `2|${v.payer}|${v.payee}|${v.amt}|${v.n}|${v.t}|${v.exp}|${v.pub}|${v.sig}`
      : `${v.v}|${v.payer}|${v.payee}|${v.amt}|${v.n}|${v.t}|${v.pub}|${v.sig}`;
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload));
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }

  function playSuccessChime() {
    try {
      const AudioCtx = window.AudioContext || window.webkitAudioContext;
      if (!AudioCtx) return;
      const ctx = new AudioCtx();
      const osc = ctx.createOscillator();
      const gain = ctx.createGain();
      osc.connect(gain);
      gain.connect(ctx.destination);
      osc.type = 'sine';
      osc.frequency.setValueAtTime(587.33, ctx.currentTime);
      osc.frequency.setValueAtTime(880.0, ctx.currentTime + 0.1);
      gain.gain.setValueAtTime(0.2, ctx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.01, ctx.currentTime + 0.35);
      osc.start();
      osc.stop(ctx.currentTime + 0.35);
    } catch (_) {}
  }

  // -------------------------------------------------------------------------
  // 4. Encrypted Keystore & Durable Scoped Storage (IndexedDB + Scoped LS)
  // -------------------------------------------------------------------------
  let idbPromise = null;

  function openSecureStore() {
    if (typeof indexedDB === 'undefined') return Promise.resolve(null);
    if (idbPromise) return idbPromise;
    idbPromise = new Promise((resolve) => {
      try {
        const req = indexedDB.open(IDB_NAME, IDB_VERSION);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains('keys')) {
            db.createObjectStore('keys', { keyPath: 'username' });
          }
          if (!db.objectStoreNames.contains('ledgers')) {
            db.createObjectStore('ledgers', { keyPath: 'id' });
          }
          if (!db.objectStoreNames.contains('replay')) {
            db.createObjectStore('replay', { keyPath: 'id' });
          }
          if (!db.objectStoreNames.contains('pending_locks')) {
            db.createObjectStore('pending_locks', { keyPath: 'vpa' });
          }
        };
        req.onsuccess = () => {
          const db = req.result;
          try {
            db.onclose = () => { idbPromise = null; };
            db.onversionchange = () => {
              try { db.close(); } catch (_) {}
              idbPromise = null;
            };
          } catch (_) {}
          resolve(db);
        };
        req.onerror = () => {
          idbPromise = null;
          resolve(null);
        };
        req.onblocked = () => {
          idbPromise = null;
          resolve(null);
        };
      } catch (_) {
        idbPromise = null;
        resolve(null);
      }
    });
    return idbPromise;
  }

  async function idbGet(storeName, key) {
    const db = await openSecureStore();
    if (!db) return null;
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(storeName, 'readonly');
        const req = tx.objectStore(storeName).get(key);
        req.onsuccess = () => resolve(req.result || null);
        req.onerror = () => resolve(null);
      } catch (_) {
        resolve(null);
      }
    });
  }

  async function idbPut(storeName, value) {
    const db = await openSecureStore();
    if (!db) return false;
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(storeName, 'readwrite');
        tx.objectStore(storeName).put(value);
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => resolve(false);
      } catch (_) {
        resolve(false);
      }
    });
  }

  async function idbDelete(storeName, key) {
    const db = await openSecureStore();
    if (!db) return false;
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(storeName, 'readwrite');
        tx.objectStore(storeName).delete(key);
        tx.oncomplete = () => resolve(true);
        tx.onerror = () => resolve(false);
      } catch (_) {
        resolve(false);
      }
    });
  }

  async function deriveAesKey(password, salt) {
    const material = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(password),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: PBKDF2_ITERATIONS },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  async function sealSeedEnvelope(username, pubKeyB64, seedBytes, password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aesKey = await deriveAesKey(password, salt);
    const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, seedBytes);
    return {
      username: username.toLowerCase(),
      v: 2,
      pub_key: pubKeyB64,
      kdf: 'PBKDF2-SHA256',
      iterations: PBKDF2_ITERATIONS,
      salt: uint8ToB64(salt),
      iv: uint8ToB64(iv),
      ciphertext: uint8ToB64(new Uint8Array(cipherBuf)),
    };
  }

  async function unsealSeedEnvelope(envelope, password, expectedPubKey) {
    if (!envelope || !envelope.salt || !envelope.iv || !envelope.ciphertext) {
      throw new Error('Missing encrypted wallet key');
    }
    const aesKey = await deriveAesKey(password, b64ToUint8(envelope.salt));
    const pair = await unsealPairWithAesKey(envelope, aesKey, expectedPubKey);
    return { pair, aesKey };
  }

  async function unsealPairWithAesKey(envelope, aesKey, expectedPubKey) {
    if (!envelope || !envelope.iv || !envelope.ciphertext || !aesKey) {
      throw new Error('Missing encrypted wallet key or unlock handle');
    }
    const plainBuf = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64ToUint8(envelope.iv) },
      aesKey,
      b64ToUint8(envelope.ciphertext)
    );
    const seed = new Uint8Array(plainBuf);
    try {
      const pair = nacl.sign.keyPair.fromSeed(seed);
      const derivedPub = uint8ToB64(pair.publicKey);
      if (expectedPubKey && derivedPub !== expectedPubKey) {
        pair.secretKey.fill(0);
        throw new Error('Wallet key does not match bound account identity');
      }
      return pair;
    } finally {
      seed.fill(0);
    }
  }

  function encryptedStorageKey(username) {
    return 'airupi_keybox_v2_' + String(username || '').toLowerCase();
  }

  async function storeKeyEnvelope(envelope) {
    const savedIdb = await idbPut('keys', envelope);
    if (!savedIdb) {
      try {
        localStorage.setItem(encryptedStorageKey(envelope.username), JSON.stringify(envelope));
      } catch (_) {
        return {
          ok: false,
          error: 'Browser blocked local encrypted key storage (IndexedDB and localStorage unavailable). Disable private-mode storage restrictions and retry.',
        };
      }
    } else {
      try { localStorage.removeItem(encryptedStorageKey(envelope.username)); } catch (_) {}
    }
    const readBack = await loadKeyEnvelope(envelope.username);
    if (!readBack || readBack.pub_key !== envelope.pub_key || readBack.ciphertext !== envelope.ciphertext) {
      return {
        ok: false,
        error: 'Encrypted signing key could not be verified in local storage. Check browser storage permissions and retry.',
      };
    }
    return { ok: true, backend: savedIdb ? 'indexeddb' : 'localStorage' };
  }

  async function loadKeyEnvelope(username) {
    const uname = String(username || '').toLowerCase();
    if (!uname) return null;
    const idbRec = await idbGet('keys', uname);
    if (idbRec) return idbRec;
    return safeJsonParse(localStorage.getItem(encryptedStorageKey(uname)), null);
  }

  function signEnrollmentProof(vpa, pubB64, secretKey) {
    const challenge = `ENROLL:${vpa}:${pubB64}`;
    const sigBytes = nacl.sign.detached(new TextEncoder().encode(challenge), secretKey);
    return uint8ToB64(sigBytes);
  }

  async function verifyOrEnrollKeyOnServer(user, password, pairObj) {
    const pubB64 = uint8ToB64(pairObj.publicKey);
    const sigB64 = signEnrollmentProof(user.vpa, pubB64, pairObj.secretKey);
    const res = await apiFetch('/api/auth/enroll-key', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pub_key: pubB64, password, sig: sigB64 }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.status !== 'ok' || data.pub_key !== pubB64 || data.key_bound === false) {
      return {
        ok: false,
        status: res.status,
        error: data.error || 'Server did not confirm signing key binding.',
      };
    }
    return {
      ok: true,
      pub_key: data.pub_key,
      already_bound: Boolean(data.already_bound),
      key_bound: true,
    };
  }

  async function enrollDeviceKeyWithServer(user, password, providedPairOpt = null) {
    if (!user || !user.username || !user.vpa) {
      return { ok: false, state: 'enrollment_failed', error: 'Sign in first before enrolling a device signing key.' };
    }
    if (!navigator.onLine) {
      return { ok: false, state: 'enrollment_failed', error: 'Connect to the internet once to enroll and verify your device signing key.' };
    }
    if (!password) {
      return { ok: false, state: 'enrollment_failed', error: 'Enter your account password to enroll this device signing key.' };
    }
    if (user.key_bound && !providedPairOpt) {
      return {
        ok: false,
        state: 'missing_bound_key',
        error: 'This account already has a bound signing key on the server. Automatic replacement is blocked for security.',
      };
    }

    const uname = user.username.toLowerCase();
    let activePair = providedPairOpt;
    let seedBytes = null;
    let ownsPair = false;
    let reusableAesKey = null;

    try {
      // Reuse a previously generated local envelope on unbound retry to avoid churning keys
      if (!activePair && !user.key_bound) {
        const existingEnv = await loadKeyEnvelope(uname);
        if (existingEnv) {
          try {
            const unsealed = await unsealSeedEnvelope(existingEnv, password, existingEnv.pub_key);
            activePair = unsealed.pair;
            reusableAesKey = unsealed.aesKey;
            ownsPair = true;
          } catch (_) {
            // Existing local envelope cannot unlock with current password; generate fresh key for unbound account
          }
        }
      }
      if (!activePair) {
        activePair = nacl.sign.keyPair();
        ownsPair = true;
      }

      const pubB64 = uint8ToB64(activePair.publicKey);
      seedBytes = new Uint8Array(activePair.secretKey.slice(0, 32));
      const envelope = await sealSeedEnvelope(uname, pubB64, seedBytes, password);
      const { pair: verifyPair, aesKey } = await unsealSeedEnvelope(envelope, password, pubB64);
      verifyPair.secretKey.fill(0);

      const storeRes = await storeKeyEnvelope(envelope);
      if (!storeRes.ok) {
        return { ok: false, state: 'storage_error', error: storeRes.error };
      }

      const srvRes = await verifyOrEnrollKeyOnServer(user, password, activePair);
      if (!srvRes.ok) {
        return { ok: false, state: 'enrollment_failed', error: srvRes.error };
      }

      sessionAesKey = aesKey || reusableAesKey;
      signingKeyState = 'ready';
      signingKeyError = '';
      if (currentUser && currentUser.vpa && currentUser.vpa.toLowerCase() === user.vpa.toLowerCase()) {
        currentUser.pub_key = pubB64;
        currentUser.key_bound = true;
        localStorage.setItem('airupi_auth_user', JSON.stringify(sanitizeUserForStorage(currentUser)));
      }
      return {
        ok: true,
        state: 'ready',
        status: srvRes.already_bound ? 'verified' : 'enrolled',
        pub_key: pubB64,
      };
    } catch (_) {
      return {
        ok: false,
        state: 'enrollment_failed',
        error: 'Could not reach server to enroll your device signing key. Check your connection and retry.',
      };
    } finally {
      if (seedBytes) seedBytes.fill(0);
      if (ownsPair && activePair && activePair.secretKey) activePair.secretKey.fill(0);
    }
  }

  function describeKeyState(state, userObj = currentUser) {
    const pubPrefix = userObj && userObj.pub_key ? String(userObj.pub_key).substring(0, 12) + '…' : 'unknown';
    switch (state) {
      case 'ready':
        return { title: 'Bound & Ready ✓', detail: `Device signing key matches bound key (${pubPrefix}).`, label: 'Bound & Ready ✓', color: 'var(--ok)' };
      case 'locked':
        return { title: 'Signing Key Locked (Password Required)', detail: `Bound key (${pubPrefix}) is stored encrypted on this device. Enter your account password once below (separate from your UPI PIN) to unlock signing after reload.`, label: 'Bound (Locked)', color: 'var(--warn)' };
      case 'missing_bound_key':
        return { title: 'Receive-Only Device — Bound Key Missing', detail: `This account already has a server-bound key (${pubPrefix}) enrolled on another device, browser, or tunnel URL. For security, Air-UPI will NOT overwrite that key automatically. Open your original browser/URL where you registered, or use authorized account recovery / a new account for this device.`, label: 'Receive-Only (Different Device)', color: 'var(--danger)' };
      case 'key_mismatch':
        return { title: 'Signing Key Mismatch (Payments Disabled)', detail: `The local key on this device does not match the server-bound key (${pubPrefix}). Automatic key replacement is blocked. Open the original device/browser or complete authorized recovery.`, label: 'Key Mismatch', color: 'var(--danger)' };
      case 'legacy_plaintext':
        return { title: 'Legacy Key Needs Encryption', detail: 'A legacy plaintext key matching this account was found. Sign out and sign in online once with your account password to encrypt it into IndexedDB.', label: 'Needs Migration', color: 'var(--warn)' };
      case 'locked_passphrase_mismatch':
        return { title: 'Encrypted Key Password Mismatch', detail: `A matching encrypted key (${pubPrefix}) exists on this device, but could not be unlocked with the password entered. Try again or return to the original password used when sealing it.`, label: 'Unlock Failed', color: 'var(--danger)' };
      case 'storage_error':
        return { title: 'Browser Storage Blocked', detail: signingKeyError || 'Cannot securely save your encrypted signing key in IndexedDB or localStorage. Disable private-mode restrictions and retry.', label: 'Storage Blocked', color: 'var(--danger)' };
      case 'enrollment_failed':
        return { title: 'Device Key Not Yet Enrolled', detail: signingKeyError || 'This account does not have a verified device signing key bound on the server yet. Enter your account password below and click Enroll Device Key.', label: 'Not Enrolled', color: 'var(--danger)' };
      default:
        return { title: 'Sign In Required', detail: 'Sign in or register to enable your device signing key.', label: '—', color: 'var(--mu)' };
    }
  }

  async function refreshSigningKeyStateFromStorage() {
    if (!currentUser || !currentUser.username) {
      signingKeyState = 'unauthenticated';
      signingKeyError = '';
      renderSendLockState();
      updateProfileView();
      return signingKeyState;
    }
    if (currentUser.role === 'admin') {
      signingKeyState = 'ready';
      signingKeyError = '';
      renderSendLockState();
      updateProfileView();
      return signingKeyState;
    }
    const uname = currentUser.username.toLowerCase();
    const expectedPub = currentUser.pub_key;
    const isBound = Boolean(currentUser.key_bound);

    if (!isBound) {
      if (signingKeyState !== 'storage_error') {
        signingKeyState = 'enrollment_failed';
      }
      renderSendLockState();
      updateProfileView();
      return signingKeyState;
    }

    const env = await loadKeyEnvelope(uname);
    if (env && env.pub_key === expectedPub) {
      signingKeyState = sessionAesKey ? 'ready' : (signingKeyState === 'locked_passphrase_mismatch' ? 'locked_passphrase_mismatch' : 'locked');
      if (signingKeyState === 'ready') signingKeyError = '';
      renderSendLockState();
      updateProfileView();
      return signingKeyState;
    }
    if (env && env.pub_key !== expectedPub) {
      signingKeyState = 'key_mismatch';
      signingKeyError = '';
      renderSendLockState();
      updateProfileView();
      return signingKeyState;
    }
    const legacyB64 = localStorage.getItem('airupi_privkey_' + uname);
    if (legacyB64 && !legacyB64.startsWith('{')) {
      try {
        const candidate = b64ToUint8(legacyB64);
        if (candidate.length === 32) {
          const pair = nacl.sign.keyPair.fromSeed(candidate);
          const pub = uint8ToB64(pair.publicKey);
          pair.secretKey.fill(0);
          candidate.fill(0);
          if (pub === expectedPub) {
            signingKeyState = 'legacy_plaintext';
            renderSendLockState();
            updateProfileView();
            return signingKeyState;
          }
        }
      } catch (_) {}
    }
    signingKeyState = signingKeyState === 'storage_error' ? 'storage_error' : 'missing_bound_key';
    renderSendLockState();
    updateProfileView();
    return signingKeyState;
  }

  async function syncAndSealUserKeyOnAuth(user, password, rawSeedBytesOpt = null, opts = {}) {
    if (!user || user.role === 'admin') {
      return { status: 'ready' };
    }
    const uname = (user.username || '').toLowerCase();
    let seed = rawSeedBytesOpt;
    let fromLegacy = false;

    // Phase 2: Existing account with NO server-bound key -> automatic first-time enrollment
    if (!user.key_bound) {
      if (opts.skipEnroll) {
        return { status: opts.forcedKeyState || 'enrollment_failed', error: opts.forcedKeyError || '' };
      }
      const enrollRes = await enrollDeviceKeyWithServer(user, password, null);
      if (enrollRes.ok) {
        return { status: 'enrolled', pub_key: enrollRes.pub_key };
      }
      return { status: enrollRes.state || 'enrollment_failed', error: enrollRes.error };
    }

    const existingEnv = await loadKeyEnvelope(uname);
    if (existingEnv && existingEnv.pub_key === user.pub_key) {
      try {
        const { pair, aesKey } = await unsealSeedEnvelope(existingEnv, password, user.pub_key);
        pair.secretKey.fill(0);
        sessionAesKey = aesKey;
        localStorage.removeItem('airupi_privkey_' + uname);
        return { status: 'ready' };
      } catch (_) {
        return { status: 'locked_passphrase_mismatch' };
      }
    }

    if (!seed) {
      const legacyB64 = localStorage.getItem('airupi_privkey_' + uname);
      if (legacyB64 && !legacyB64.startsWith('{')) {
        try {
          const candidate = b64ToUint8(legacyB64);
          if (candidate.length === 32) {
            const pair = nacl.sign.keyPair.fromSeed(candidate);
            const pub = uint8ToB64(pair.publicKey);
            pair.secretKey.fill(0);
            if (pub === user.pub_key) {
              seed = candidate;
              fromLegacy = true;
            } else {
              candidate.fill(0);
            }
          }
        } catch (_) {}
      }
    }

    if (!seed) {
      return { status: existingEnv ? 'key_mismatch' : 'missing_bound_key' };
    }

    try {
      const envelope = await sealSeedEnvelope(uname, user.pub_key, seed, password);
      // Verify decrypt round-trip BEFORE deleting any legacy backup
      const { pair: verifyPair, aesKey } = await unsealSeedEnvelope(envelope, password, user.pub_key);
      verifyPair.secretKey.fill(0);
      const storeRes = await storeKeyEnvelope(envelope);
      if (!storeRes.ok) {
        return { status: 'storage_error', error: storeRes.error };
      }
      sessionAesKey = aesKey;
      if (fromLegacy) {
        localStorage.removeItem('airupi_privkey_' + uname);
      }
      return { status: fromLegacy ? 'migrated' : 'sealed' };
    } finally {
      seed.fill(0);
    }
  }

  // Signing password throttling (temporary cooldown, never permanent demo lockout)
  function getThrottleKey(username) {
    return 'airupi_pin_throttle_' + String(username || '').toLowerCase();
  }

  function getPinThrottle(username) {
    return safeJsonParse(localStorage.getItem(getThrottleKey(username)), { fails: 0, lockedUntil: 0 });
  }

  function recordPinFailure(username) {
    const cur = getPinThrottle(username);
    const nextFails = (cur.fails || 0) + 1;
    const lockedUntil = nextFails >= MAX_PIN_FAILURES ? Date.now() + PIN_LOCK_MS : 0;
    const next = { fails: nextFails, lockedUntil };
    localStorage.setItem(getThrottleKey(username), JSON.stringify(next));
    return next;
  }

  function resetPinThrottle(username) {
    localStorage.removeItem(getThrottleKey(username));
  }

  // -------------------------------------------------------------------------
  // 5. Account-Scoped Ledgers, Replay Tracking & Recovery
  // -------------------------------------------------------------------------
  const txIdentity = (tx) => `${tx.pub || tx.pub_key}:${tx.n !== undefined ? tx.n : tx.nonce}`;

  function getOrCreateDeviceId() {
    let devId = localStorage.getItem('airupi_device_id');
    if (!devId) {
      const rand = crypto.getRandomValues(new Uint8Array(4));
      devId = 'DEV-' + Array.from(rand).map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
      localStorage.setItem('airupi_device_id', devId);
    }
    return devId;
  }
  const CURRENT_DEVICE_ID = getOrCreateDeviceId();

  function scopedLedgerLsKey(vpa, role) {
    return `airupi_ledger_v2_${role}_${String(vpa || '').toLowerCase()}`;
  }

  function scopedReplayLsKey(vpa) {
    return `airupi_seen_v2_${String(vpa || '').toLowerCase()}`;
  }

  function scopedPendingLockLsKey(vpa) {
    return `airupi_pending_lock_v1_${String(vpa || '').toLowerCase()}`;
  }

  function lockIdentity(lock) {
    if (!lock) return '';
    return `${lock.pub_key || lock.pub}:${lock.nonce !== undefined ? lock.nonce : lock.n}`;
  }

  async function persistPendingLockDurable(vpa, lockObj) {
    const normVpa = String(vpa || '').toLowerCase();
    if (!normVpa) return;
    if (!lockObj) {
      if (activePendingLock && (activePendingLock.vpa || '').toLowerCase() === normVpa) {
        activePendingLock = null;
      }
      localStorage.removeItem(scopedPendingLockLsKey(normVpa));
      await idbDelete('pending_locks', normVpa);
      return;
    }
    const clean = {
      vpa: normVpa,
      payer_vpa: lockObj.payer_vpa || normVpa,
      payee_vpa: lockObj.payee_vpa || lockObj.payee || '',
      tx_id: lockObj.tx_id || '',
      pub_key: lockObj.pub_key || lockObj.pub || '',
      nonce: lockObj.nonce !== undefined ? lockObj.nonce : lockObj.n,
      amount: lockObj.amount !== undefined ? lockObj.amount : lockObj.amt,
      created_at: lockObj.created_at || lockObj.t || Math.floor(Date.now() / 1000),
      expires_at: lockObj.expires_at !== undefined ? lockObj.expires_at : (lockObj.voucher?.exp || null),
      state: lockObj.state || 'VOUCHER_ISSUED',
      has_receipt: Boolean(lockObj.has_receipt || lockObj.receipt),
      status: 'PENDING',
      source: lockObj.source || 'local',
      voucher: lockObj.voucher || null,
    };
    if (currentUser && currentUser.vpa && currentUser.vpa.toLowerCase() === normVpa) {
      activePendingLock = clean;
    }
    localStorage.setItem(scopedPendingLockLsKey(normVpa), JSON.stringify(clean));
    await idbPut('pending_locks', clean);
  }

  function getActivePendingPayment() {
    if (!currentUser || !currentUser.vpa || currentUser.role === 'admin') return null;
    const myVpa = currentUser.vpa.toLowerCase();
    if (activePendingLock && (activePendingLock.vpa || '').toLowerCase() === myVpa && activePendingLock.status === 'PENDING') {
      return activePendingLock;
    }
    const lsLock = safeJsonParse(localStorage.getItem(scopedPendingLockLsKey(myVpa)), null);
    if (lsLock && lsLock.status === 'PENDING') {
      activePendingLock = lsLock;
      return lsLock;
    }
    const localSettledIds = new Set(
      getLocalLedger('payer')
        .filter((tx) => String(tx.status || tx.syncStatus || '').toLowerCase() === 'settled')
        .map(txIdentity)
    );
    for (const tx of serverTxList || []) {
      if ((tx.payer || '').toLowerCase() !== myVpa) continue;
      if (localSettledIds.has(txIdentity(tx))) continue;
      const st = (tx.status || 'pending').toLowerCase();
      if (!TERMINAL_STATES.has(st)) {
        return {
          vpa: myVpa,
          payer_vpa: tx.payer,
          payee_vpa: tx.payee,
          tx_id: tx.tx_id || '',
          pub_key: tx.pub_key || tx.pub,
          nonce: tx.nonce !== undefined ? tx.nonce : tx.n,
          amount: tx.amount !== undefined ? tx.amount : tx.amt,
          created_at: tx.timestamp || tx.t,
          status: 'PENDING',
          source: 'server',
        };
      }
    }
    for (const tx of getLocalLedger('payer')) {
      if ((tx.payer || '').toLowerCase() !== myVpa) continue;
      const st = (tx.status || tx.syncStatus || 'pending').toLowerCase();
      if (!TERMINAL_STATES.has(st)) {
        return {
          vpa: myVpa,
          payer_vpa: tx.payer,
          payee_vpa: tx.payee,
          tx_id: tx.tx_id || '',
          pub_key: tx.pub || tx.pub_key,
          nonce: tx.n !== undefined ? tx.n : tx.nonce,
          amount: tx.amt !== undefined ? tx.amt : tx.amount,
          created_at: tx.t || tx.timestamp,
          status: 'PENDING',
          source: tx.synced ? 'server' : 'local',
          voucher: tx,
        };
      }
    }
    return null;
  }

  function toCanonicalVoucher(v) {
    if (!v || typeof v !== 'object') return null;
    const ver = v.v || '1';
    const out = {
      v: ver,
      payer: v.payer,
      payee: v.payee,
      amt: v.amt !== undefined ? v.amt : v.amount,
      n: v.n !== undefined ? v.n : v.nonce,
      t: v.t !== undefined ? v.t : v.timestamp,
      pub: v.pub || v.pub_key,
      sig: v.sig || v.signature,
    };
    if (ver === '2' && v.exp !== undefined) out.exp = v.exp;
    if (v.devId || v.device_id) out.devId = v.devId || v.device_id;
    if (v.tx_id || v.txId) out.tx_id = v.tx_id || v.txId;
    return out;
  }

  function formatCountdown(secLeft) {
    const clamped = Math.max(0, Math.floor(secLeft));
    const m = String(Math.floor(clamped / 60)).padStart(2, '0');
    const s = String(clamped % 60).padStart(2, '0');
    return `${m}:${s}`;
  }

  function stopQrCountdown() {
    if (qrExpiryTimer) {
      clearInterval(qrExpiryTimer);
      qrExpiryTimer = null;
    }
  }

  function startQrCountdown(expSec) {
    stopQrCountdown();
    const bannerBadge = document.getElementById('qrExpiryCountdown');
    const qrBadge = document.getElementById('voucherExpiryBadge');
    if (!expSec) {
      if (bannerBadge) bannerBadge.textContent = 'NO EXP';
      if (qrBadge) qrBadge.textContent = 'Awaiting server confirmation';
      return;
    }
    const tick = () => {
      const left = expSec - Math.floor(Date.now() / 1000);
      const expired = left <= 0;
      const text = expired ? 'EXPIRED' : `Expires in ${formatCountdown(left)}`;
      if (bannerBadge) {
        bannerBadge.textContent = expired ? 'EXPIRED' : formatCountdown(left);
        bannerBadge.style.color = expired ? 'var(--danger)' : (left <= 60 ? 'var(--warn)' : 'var(--ok)');
        bannerBadge.style.borderColor = expired ? 'var(--danger)' : (left <= 60 ? 'var(--warn)' : 'var(--ok)');
      }
      if (qrBadge) {
        qrBadge.textContent = text;
        qrBadge.style.color = expired ? 'var(--danger)' : (left <= 60 ? 'var(--warn)' : 'var(--ok)');
        qrBadge.style.borderColor = expired ? 'var(--danger)' : (left <= 60 ? 'var(--warn)' : 'var(--ok)');
      }
      const qrBox = document.getElementById('qrcode-display');
      if (qrBox) qrBox.style.opacity = expired ? '0.28' : '1';
      if (expired && navigator.onLine) {
        stopQrCountdown();
        void refreshUserBalances();
      }
    };
    tick();
    qrExpiryTimer = setInterval(tick, 1000);
  }

  function renderSendLockState() {
    const banner = document.getElementById('sendPendingLockBanner');
    const bannerText = document.getElementById('sendPendingLockDetails');
    const btn = document.getElementById('btnMintVoucher');
    const qrContainer = document.getElementById('voucherQrContainer');
    const qrEl = document.getElementById('qrcode-display');
    const cancelBtn = document.getElementById('btnCancelReservation');
    const scanRecBtn = document.getElementById('btnScanReceiptQr');
    const keyPwdWrap = document.getElementById('sendKeyPasswordWrap');
    const keyBanner = document.getElementById('signingKeyStatusBanner');
    const keyTitle = document.getElementById('signingKeyStatusTitle');
    const keyDetails = document.getElementById('signingKeyStatusDetails');
    const retryWrap = document.getElementById('retryEnrollWrap');
    const lock = getActivePendingPayment();
    const keyBlocked = Boolean(currentUser && currentUser.role !== 'admin' && BLOCKING_SIGNING_KEY_STATES.has(signingKeyState));

    if (keyBanner) {
      const showKeyBanner = Boolean(currentUser && currentUser.role !== 'admin' && signingKeyState !== 'ready' && signingKeyState !== 'unknown' && signingKeyState !== 'unauthenticated');
      keyBanner.classList.toggle('hidden', !showKeyBanner);
      if (showKeyBanner) {
        const info = describeKeyState(signingKeyState, currentUser);
        if (keyTitle) {
          keyTitle.textContent = info.title;
          keyTitle.style.color = info.color;
        }
        if (keyDetails) keyDetails.textContent = info.detail;
        keyBanner.style.borderColor = info.color;
      }
    }
    if (retryWrap) {
      const canRetryEnroll = Boolean(currentUser && currentUser.role !== 'admin' && !currentUser.key_bound && (signingKeyState === 'enrollment_failed' || signingKeyState === 'storage_error'));
      retryWrap.classList.toggle('hidden', !canRetryEnroll);
    }

    if (keyPwdWrap) {
      keyPwdWrap.classList.toggle('hidden', Boolean(!currentUser || sessionAesKey || keyBlocked));
    }
    if (btn && !mintBusy) {
      btn.disabled = Boolean(lock || keyBlocked);
    }
    if (!lock) {
      stopQrCountdown();
      banner?.classList.add('hidden');
      if (!mintBusy && latestMintedVoucher) {
        const matched = getLocalLedger('payer').find((tx) => txIdentity(tx) === txIdentity(latestMintedVoucher));
        if (matched && TERMINAL_STATES.has(String(matched.status || matched.syncStatus || '').toLowerCase())) {
          latestMintedVoucher = null;
          qrContainer?.classList.add('hidden');
          if (qrEl) clearChildren(qrEl);
        }
      }
      return;
    }

    if (banner) banner.classList.remove('hidden');
    if (bannerText) {
      const stateLabel = lock.has_receipt ? 'Receipt Verified — Pending Bank Settlement' : (lock.state || 'VOUCHER_ISSUED');
      bannerText.textContent =
        `Payment of ₹${(lock.amount || 0).toLocaleString('en-IN')} to ${lock.payee_vpa || 'recipient'} ` +
        `(Nonce #${lock.nonce}, ${stateLabel}) is reserved. ` +
        `Generating a new QR is locked (even across reloads or QR expiry) until server SETTLED/REJECTED/EXPIRED confirmation.`;
    }
    if (cancelBtn) {
      cancelBtn.classList.toggle('hidden', Boolean(lock.has_receipt || lock.source !== 'server'));
    }
    if (scanRecBtn) {
      scanRecBtn.classList.toggle('hidden', Boolean(lock.has_receipt));
    }
    const rawV = lock.voucher || getLocalLedger('payer').find((tx) => txIdentity(tx) === lockIdentity(lock));
    const v = toCanonicalVoucher(rawV);
    const expSec = lock.expires_at || (v && v.exp) || null;
    startQrCountdown(expSec);

    // Preserve active pending QR across reloads using strictly canonical QR fields
    if (v && v.sig && qrEl && qrEl.childElementCount === 0 && typeof QRCode !== 'undefined') {
      latestMintedVoucher = v;
      clearChildren(qrEl);
      new QRCode(qrEl, {
        text: JSON.stringify(v),
        width: 240,
        height: 240,
        correctLevel: QRCode.CorrectLevel.L,
      });
      qrContainer?.classList.remove('hidden');
      setText('voucherDetailsPreview', `Payer: ${v.payer} | Nonce #${v.n} | ₹${v.amt}${v.exp ? ' | v2' : ''}`);
    }
  }

  function getLocalLedger(role) {
    if (!currentUser || !currentUser.vpa) return [];
    const scoped = safeJsonParse(localStorage.getItem(scopedLedgerLsKey(currentUser.vpa, role)), null);
    if (Array.isArray(scoped)) {
      cachedLedgers[role] = scoped;
      return scoped;
    }
    return Array.isArray(cachedLedgers[role]) ? cachedLedgers[role] : [];
  }

  function saveLocalLedger(role, ledger) {
    if (!currentUser || !currentUser.vpa) return;
    const vpa = currentUser.vpa.toLowerCase();
    const copy = Array.isArray(ledger) ? ledger : [];
    cachedLedgers[role] = copy;
    localStorage.setItem(scopedLedgerLsKey(vpa, role), JSON.stringify(copy));
    void idbPut('ledgers', { id: `${vpa}:${role}`, vpa, role, records: copy });
  }

  async function persistLedgerDurable(role, ledger) {
    if (!currentUser || !currentUser.vpa) return;
    const vpa = currentUser.vpa.toLowerCase();
    const copy = Array.isArray(ledger) ? ledger : [];
    cachedLedgers[role] = copy;
    localStorage.setItem(scopedLedgerLsKey(vpa, role), JSON.stringify(copy));
    await idbPut('ledgers', { id: `${vpa}:${role}`, vpa, role, records: copy });
  }

  async function persistNoncesDurable() {
    if (!currentUser || !currentUser.vpa) return;
    const vpa = currentUser.vpa.toLowerCase();
    const arr = [...knownNonces];
    localStorage.setItem(scopedReplayLsKey(vpa), JSON.stringify(arr));
    await idbPut('replay', { id: vpa, vpa, seenIds: arr });
  }

  function persistNonces() {
    void persistNoncesDurable();
  }

  function mergeLedgerRecords(primary, secondary) {
    const map = new Map();
    for (const item of [...(secondary || []), ...(primary || [])]) {
      const id = txIdentity(item);
      const prev = map.get(id);
      if (!prev) {
        map.set(id, item);
      } else {
        const prevStatus = String(prev.status || prev.syncStatus || '').toLowerCase();
        const itemStatus = String(item.status || item.syncStatus || '').toLowerCase();
        const prevSettled = prevStatus === 'settled';
        const itemSettled = itemStatus === 'settled';
        const prevTerminal = TERMINAL_STATES.has(prevStatus);
        const itemTerminal = TERMINAL_STATES.has(itemStatus);
        const mergedReceipt = item.receipt || prev.receipt || null;
        const mergedV = item.v || prev.v;
        const mergedExp = item.exp !== undefined ? item.exp : prev.exp;
        const mergedTxId = item.tx_id || prev.tx_id || item.txId || prev.txId;
        const isV2 = mergedV === '2';
        let mergedStatus;
        let mergedSynced;
        let mergedState = item.state || prev.state;
        if (prevSettled || itemSettled) {
          mergedStatus = 'settled';
          mergedSynced = true;
          mergedState = 'SETTLED';
        } else if (itemTerminal) {
          mergedStatus = item.status || item.syncStatus;
          mergedSynced = true;
        } else if (prevTerminal) {
          mergedStatus = prev.status || prev.syncStatus;
          mergedSynced = true;
          mergedState = prev.state || mergedState;
        } else if (isV2 && mergedReceipt) {
          // Receipted non-terminal v2 package must ALWAYS stay unsynced until server confirms terminal state
          mergedStatus = (prevStatus === 'receipt_issued' || itemStatus === 'receipt_issued')
            ? 'receipt_issued'
            : 'pending_settlement';
          mergedSynced = false;
          if (!mergedState || mergedState === 'VOUCHER_ISSUED' || mergedState === 'MERCHANT_ACCEPTED') {
            mergedState = mergedStatus === 'receipt_issued' ? 'RECEIPT_ISSUED' : 'PENDING_SETTLEMENT';
          }
        } else {
          mergedStatus = item.status || prev.status;
          mergedSynced = Boolean(prev.synced || item.synced);
        }
        map.set(id, {
          ...prev,
          ...item,
          ...(mergedV ? { v: mergedV } : {}),
          ...(mergedExp !== undefined ? { exp: mergedExp } : {}),
          ...(mergedTxId ? { tx_id: mergedTxId } : {}),
          ...(mergedState ? { state: mergedState } : {}),
          receipt: mergedReceipt,
          synced: mergedSynced,
          status: mergedStatus,
          syncStatus: mergedStatus,
        });
      }
    }
    return Array.from(map.values()).sort((a, b) => (b.t || b.timestamp || 0) - (a.t || a.timestamp || 0));
  }

  async function hydrateAccountScopedStorage(user) {
    if (!user || !user.vpa) {
      cachedLedgers = { payer: [], merchant: [] };
      knownNonces = new Set();
      return;
    }
    const vpa = user.vpa.toLowerCase();
    const expectedGen = sessionGeneration;

    // 1. Hydrate payer and merchant ledgers from IndexedDB + scoped LS + non-destructive legacy migration
    const legacyPayerAll = safeJsonParse(localStorage.getItem('airupi_payer_ledger'), []);
    const legacyMerchAll = safeJsonParse(localStorage.getItem('airupi_merchant_ledger'), []);
    const legacyPayerForUser = legacyPayerAll.filter((tx) => (tx.payer || '').toLowerCase() === vpa);
    const legacyMerchForUser = legacyMerchAll.filter((tx) => (tx.payee || '').toLowerCase() === vpa);

    const [idbPayer, idbMerch, idbReplay, idbLock] = await Promise.all([
      idbGet('ledgers', `${vpa}:payer`),
      idbGet('ledgers', `${vpa}:merchant`),
      idbGet('replay', vpa),
      idbGet('pending_locks', vpa),
    ]);
    if (expectedGen !== sessionGeneration || !currentUser || currentUser.vpa.toLowerCase() !== vpa) {
      return;
    }

    const lsLock = safeJsonParse(localStorage.getItem(scopedPendingLockLsKey(vpa)), null);
    const chosenLock = (idbLock && idbLock.status === 'PENDING') ? idbLock : (lsLock && lsLock.status === 'PENDING' ? lsLock : null);
    if (chosenLock) {
      await persistPendingLockDurable(vpa, chosenLock);
    } else {
      activePendingLock = null;
    }

    const lsPayer = safeJsonParse(localStorage.getItem(scopedLedgerLsKey(vpa, 'payer')), []);
    const lsMerch = safeJsonParse(localStorage.getItem(scopedLedgerLsKey(vpa, 'merchant')), []);

    const mergedPayer = mergeLedgerRecords(idbPayer?.records || [], [...lsPayer, ...legacyPayerForUser]);
    const mergedMerch = mergeLedgerRecords(idbMerch?.records || [], [...lsMerch, ...legacyMerchForUser]);

    cachedLedgers = { payer: mergedPayer, merchant: mergedMerch };
    localStorage.setItem(scopedLedgerLsKey(vpa, 'payer'), JSON.stringify(mergedPayer));
    localStorage.setItem(scopedLedgerLsKey(vpa, 'merchant'), JSON.stringify(mergedMerch));
    await Promise.all([
      idbPut('ledgers', { id: `${vpa}:payer`, vpa, role: 'payer', records: mergedPayer }),
      idbPut('ledgers', { id: `${vpa}:merchant`, vpa, role: 'merchant', records: mergedMerch }),
    ]);

    // Remove migrated rows for this VPA from shared legacy arrays without touching other users' unmigrated legacy rows
    if (legacyPayerForUser.length > 0) {
      const remaining = legacyPayerAll.filter((tx) => (tx.payer || '').toLowerCase() !== vpa);
      if (remaining.length === 0) localStorage.removeItem('airupi_payer_ledger');
      else localStorage.setItem('airupi_payer_ledger', JSON.stringify(remaining));
    }
    if (legacyMerchForUser.length > 0) {
      const remaining = legacyMerchAll.filter((tx) => (tx.payee || '').toLowerCase() !== vpa);
      if (remaining.length === 0) localStorage.removeItem('airupi_merchant_ledger');
      else localStorage.setItem('airupi_merchant_ledger', JSON.stringify(remaining));
    }

    // 2. Hydrate replay tracking (preserve legacy global seenIds too so old receipts stay blocked)
    const lsSeen = safeJsonParse(localStorage.getItem(scopedReplayLsKey(vpa)), []);
    const legacySeen = safeJsonParse(localStorage.getItem('airupi_seen_full_ids'), []);
    const seenMerged = new Set([
      ...(idbReplay?.seenIds || []),
      ...lsSeen,
      ...legacySeen,
      ...mergedMerch.map(txIdentity),
    ]);
    knownNonces = seenMerged;
    await persistNoncesDurable();

    // Update nonce floor safely
    const storedNonce = parseInt(localStorage.getItem('airupi_nonce_' + (user.username || '')) || '0', 10);
    const maxLocalNonce = mergedPayer.reduce((max, t) => Math.max(max, t.n || t.nonce || 0), 0);
    currentNonce = Math.max(0, storedNonce, maxLocalNonce);
    localStorage.setItem('airupi_nonce_' + user.username, String(currentNonce));

    renderBalance();
    renderSendLockState();
    renderHomeActivity();
    if (currentActiveView === 'hist') renderFullLedger();
    if (currentActiveView === 'receive') updateReceiveQrDisplay();
  }

  function clearCurrentRoleLedger() {
    if (!currentUser) return;
    const pLedger = getLocalLedger('payer');
    const mLedger = getLocalLedger('merchant');
    const isProtected = (tx) => {
      const st = (tx.status || tx.syncStatus || 'pending').toLowerCase();
      return !tx.synced || PROTECTED_PENDING_STATES.has(st);
    };
    const pProtected = pLedger.filter(isProtected);
    const mProtected = mLedger.filter(isProtected);
    const settledRemovable = (pLedger.length - pProtected.length) + (mLedger.length - mProtected.length);

    if (settledRemovable === 0) {
      if (pProtected.length + mProtected.length > 0) {
        showBanner(
          `🛡️ ${pProtected.length + mProtected.length} pending/unsynced record(s) preserved. Sync online before clearing settled display history.`,
          'warn',
          4000
        );
      } else {
        showBanner('No cached settled records to clear.', 'ok', 2500);
      }
      return;
    }

    const ok = global.confirm(
      `Clear ${settledRemovable} settled local record(s) from local cache? ` +
      `${pProtected.length + mProtected.length} pending/unsynced record(s) will be preserved.`
    );
    if (!ok) return;

    saveLocalLedger('payer', pProtected);
    saveLocalLedger('merchant', mProtected);
    renderBalance();
    renderFullLedger();
    renderHomeActivity();
    showBanner(
      `✓ Cleared ${settledRemovable} settled cache entry(s); preserved ${pProtected.length + mProtected.length} pending/unsynced record(s).`,
      'ok',
      3500
    );
  }

  async function recoverPendingTransactions() {
    if (!currentUser) return;
    const gen = sessionGeneration;
    const ownerVpa = currentUser.vpa.toLowerCase();
    syncRetryAfter.payer = 0;
    syncRetryAfter.merchant = 0;
    syncRetryAfter.pkg = 0;
    await hydrateAccountScopedStorage(currentUser);
    if (gen !== sessionGeneration || !currentUser || currentUser.vpa.toLowerCase() !== ownerVpa) return;
    if (navigator.onLine) {
      await triggerAutoSync('payer');
      await triggerAutoSync('merchant');
      await refreshUserBalances();
    }
  }

  // -------------------------------------------------------------------------
  // 6. Navigation & UI Reset on Account Transitions
  // -------------------------------------------------------------------------
  function stopScanner() {
    if (scannerStream) {
      scannerStream.getTracks().forEach((t) => t.stop());
      scannerStream = null;
    }
    const video = document.getElementById('webcamVideo');
    if (video) video.srcObject = null;
    const btn = document.getElementById('btnToggleCam');
    const camStatus = document.getElementById('camStatus');
    if (btn) btn.textContent = 'START CAMERA SCANNER';
    if (camStatus) {
      camStatus.textContent = 'STANDBY';
      camStatus.style.color = 'var(--mu)';
    }
  }

  function resetSessionPipeline() {
    sessionGeneration += 1;
    balanceRefreshSeq += 1;
    try {
      sessionAbortController.abort();
    } catch (_) {}
    sessionAbortController = new AbortController();
    csrfToken = null;
    sessionAesKey = null;
    signingKeyState = 'unauthenticated';
    signingKeyError = '';
    enrollBusy = false;
    verifiedMerchant = null;
    latestMerchantReceipt = null;
    pendingReceiptVoucher = null;
    pendingReserveIdemKey = null;
    stopQrCountdown();
    syncBusy.payer = false;
    syncBusy.merchant = false;
    syncBusy.pkg = false;
    pendingPkgRetry.payer = false;
    pendingPkgRetry.merchant = false;
    syncRetryAfter.payer = 0;
    syncRetryAfter.merchant = 0;
    syncRetryAfter.pkg = 0;
    serverTxList = [];
    latestMintedVoucher = null;
    activePendingLock = null;
    lastSendErrorReason = null;
    cachedLedgers = { payer: [], merchant: [] };
    knownNonces = new Set();
    currentNonce = 0;
    isScanningLocked = false;
    clearTimeout(scanCooldownTimer);
    clearInterval(modalCountdownTimer);
    stopScanner();

    clearChildren(document.getElementById('qrcode-display'));
    clearChildren(document.getElementById('staticReceiveQr'));
    clearChildren(document.getElementById('merchantReceiptQr'));
    document.getElementById('merchantReceiptQrWrap')?.classList.add('hidden');
    document.getElementById('receiptUnlockWrap')?.classList.add('hidden');
    document.getElementById('voucherQrContainer')?.classList.add('hidden');
    document.getElementById('signingKeyStatusBanner')?.classList.add('hidden');
    document.getElementById('retryEnrollWrap')?.classList.add('hidden');
    const enrollPwd = document.getElementById('enrollKeyPassword');
    if (enrollPwd) enrollPwd.value = '';
    document.getElementById('verifiedMerchantCard')?.classList.add('hidden');
    document.getElementById('riskFlagBanner')?.classList.add('hidden');
    const vPrev = document.getElementById('voucherDetailsPreview');
    if (vPrev) vPrev.textContent = '';
    const sendRes = document.getElementById('sendResultMsg');
    if (sendRes) sendRes.textContent = '';
    const sendRecip = document.getElementById('sendRecipient');
    if (sendRecip) sendRecip.value = '';
    const sendAmt = document.getElementById('sendAmount');
    if (sendAmt) sendAmt.value = '150';
    const sendNote = document.getElementById('sendNote');
    if (sendNote) sendNote.value = '';
    const sendUpiPin = document.getElementById('sendUpiPin');
    if (sendUpiPin) sendUpiPin.value = '';
    const sendKeyPwd = document.getElementById('sendKeyPassword');
    if (sendKeyPwd) sendKeyPwd.value = '';
    balanceVisible = false;
    lastRevealedPendingOut = 0;
    lastRevealedPendingIn = 0;
    document.getElementById('pinBalanceForm')?.classList.add('hidden');
    setText('btnToggleBalance', 'View Balance');
    const pinBalInp = document.getElementById('pinBalInput');
    if (pinBalInp) pinBalInp.value = '';
    const pinBalRes = document.getElementById('pinBalanceResult');
    if (pinBalRes) pinBalRes.textContent = '';
    document.getElementById('verdictBanner')?.classList.add('hidden');
    document.getElementById('successModal')?.classList.add('hidden');
  }

  function navGo(view) {
    if (view === 'qr') view = 'scan';
    if (view === 'admin' && (!currentUser || currentUser.role !== 'admin')) {
      showBanner('🔒 Access Denied: Administrator role required.', 'danger', 3000);
      view = 'home';
    }
    if (view !== 'home') {
      hideWalletBalance();
    }
    if (currentActiveView === 'scan' && view !== 'scan') {
      stopScanner();
    }
    if (view === 'scan') {
      isScanningLocked = false;
    }
    currentActiveView = view;
    document.querySelectorAll('.v').forEach((s) => s.classList.add('hidden'));
    document.getElementById('v-' + view)?.classList.remove('hidden');

    document.querySelectorAll('#bottomNav button').forEach((b) => {
      b.classList.toggle('on', b.dataset.v === view);
    });

    const navAdmin = document.getElementById('navAdminBtn');
    if (navAdmin) navAdmin.classList.toggle('hidden', !currentUser || currentUser.role !== 'admin');

    if (view === 'hist') renderFullLedger();
    if (view === 'admin') void refreshAdminData();
    if (view === 'home') {
      renderHomeActivity();
      void refreshUserBalances();
    }
    if (view === 'receive') updateReceiveQrDisplay();
    if (view === 'profile') updateProfileView();
    if (view === 'send') updateSendView();
    window.scrollTo(0, 0);
  }

  // -------------------------------------------------------------------------
  // 7. Profile, Balance & Spendable Reservations
  // -------------------------------------------------------------------------
  function getPendingOutgoingAmount() {
    if (!currentUser || !currentUser.vpa) return 0;
    const myVpa = currentUser.vpa.toLowerCase();
    const merged = new Map();
    for (const tx of serverTxList || []) {
      if ((tx.payer || '').toLowerCase() !== myVpa) continue;
      merged.set(txIdentity(tx), { amt: tx.amount || tx.amt || 0, status: (tx.status || 'pending').toLowerCase() });
    }
    for (const tx of getLocalLedger('payer')) {
      if ((tx.payer || '').toLowerCase() !== myVpa) continue;
      const id = txIdentity(tx);
      if (!merged.has(id)) {
        merged.set(id, { amt: tx.amt || tx.amount || 0, status: (tx.status || tx.syncStatus || 'pending').toLowerCase() });
      }
    }
    let pending = 0;
    for (const item of merged.values()) {
      if (!TERMINAL_STATES.has(item.status)) pending += item.amt;
    }
    const lock = getActivePendingPayment();
    if (lock && !merged.has(lockIdentity(lock))) {
      pending += Number(lock.amount || 0);
    }
    return pending;
  }

  function getSpendableBalance() {
    if (!currentUser) return 0;
    return Math.max(0, (currentUser.balance || 0) - getPendingOutgoingAmount());
  }

  function hideWalletBalance() {
    balanceVisible = false;
    const pinForm = document.getElementById('pinBalanceForm');
    if (pinForm) pinForm.classList.add('hidden');
    const pinInp = document.getElementById('pinBalInput');
    if (pinInp) pinInp.value = '';
    const pinRes = document.getElementById('pinBalanceResult');
    if (pinRes) pinRes.textContent = '';
    setText('btnToggleBalance', 'View Balance');
    renderBalance();
  }

  function renderBalance() {
    const elBal = document.getElementById('heroBalance');
    const statAvail = document.getElementById('statAvailableBal');
    const statOut = document.getElementById('statPendingOut');
    const statIn = document.getElementById('statPendingIn');
    const btnToggle = document.getElementById('btnToggleBalance');
    if (!elBal) return;
    if (!currentUser) {
      elBal.textContent = 'Balance Hidden';
      if (statAvail) statAvail.textContent = '••••••';
      if (statOut) statOut.textContent = '••••••';
      if (statIn) statIn.textContent = '••••••';
      if (btnToggle) btnToggle.textContent = 'View Balance';
      setText('sendAvailableNotice', 'Available: ••••••');
      return;
    }
    if (!balanceVisible) {
      elBal.textContent = '••••••';
      if (statAvail) statAvail.textContent = '••••••';
      if (statOut) statOut.textContent = '••••••';
      if (statIn) statIn.textContent = '••••••';
      if (btnToggle) btnToggle.textContent = 'View Balance';
      setText('sendAvailableNotice', 'Available: ••••••');
      return;
    }
    const balStr = '₹' + (currentUser.balance || 0).toLocaleString('en-IN');
    const availStr = '₹' + getSpendableBalance().toLocaleString('en-IN');
    elBal.textContent = balStr;
    if (statAvail) statAvail.textContent = availStr;
    if (statOut) statOut.textContent = '₹' + (lastRevealedPendingOut || 0).toLocaleString('en-IN');
    if (statIn) statIn.textContent = '₹' + (lastRevealedPendingIn || 0).toLocaleString('en-IN');
    if (btnToggle) btnToggle.textContent = 'Hide Balance';
    setText('sendAvailableNotice', `Available: ${availStr}`);
  }

  function toggleBalanceVisibility() {
    if (!currentUser) {
      toggleAccountModal(true);
      return;
    }
    if (balanceVisible) {
      hideWalletBalance();
      return;
    }
    const pinForm = document.getElementById('pinBalanceForm');
    const pinRes = document.getElementById('pinBalanceResult');
    if (pinForm) {
      pinForm.classList.remove('hidden');
      const inp = document.getElementById('pinBalInput');
      if (inp) {
        inp.value = '';
        if (typeof inp.focus === 'function') inp.focus();
      }
    }
    if (pinRes) {
      pinRes.style.color = 'var(--mu)';
      pinRes.textContent = 'Enter your 4–6 digit UPI PIN to view your balance.';
    }
  }

  function setText(id, val) {
    const node = document.getElementById(id);
    if (node) node.textContent = String(val);
  }

  function renderSignedOutUI() {
    setText('topUserName', 'Sign In');
    document.getElementById('signedOutLandingCard')?.classList.remove('hidden');
    setText('heroBalance', 'Balance Hidden');
    setText('heroVpa', 'Not signed in');
    setText('walletRoleLabel', 'SIMULATED WALLET · ZERO-RF OPTICAL');
    setText('statAvailableBal', '••••••');
    setText('statPendingOut', '••••••');
    setText('statPendingIn', '••••••');
    setText('btnToggleBalance', 'View Balance');
    document.getElementById('navAdminBtn')?.classList.add('hidden');

    setText('profileName', 'Guest (Signed Out)');
    setText('profileVpa', 'Not signed in');
    setText('profileRole', 'GUEST');
    setText('profileBalance', '••••••');
    setText('profileDeviceId', CURRENT_DEVICE_ID);
    setText('profilePubKey', '—');
    setText('profileKeyStatus', '—');
    setText('profileAvatar', '👤');
    document.getElementById('adminAccessBtnWrap')?.classList.add('hidden');
    document.getElementById('profilePinCard')?.classList.add('hidden');
    document.getElementById('profileSignOutBtn')?.classList.add('hidden');
    setText('profileSignInBtn', 'Sign In / Register');

    setText('staticQrVpa', 'Not signed in');
    setText('staticQrPubPreview', '—');
    const receiveQrEl = document.getElementById('staticReceiveQr');
    if (receiveQrEl) {
      clearChildren(receiveQrEl);
      receiveQrEl.appendChild(
        el('div', { style: { padding: '24px 10px', color: 'var(--mu)', textAlign: 'center' } }, [
          el('p', { text: 'Sign in to generate your personal Receive QR', style: { marginBottom: '10px', fontSize: '13px' } }),
          el('button', {
            type: 'button',
            className: 'btn btn-sm',
            text: 'Sign In',
            onClick: () => {
              toggleAccountModal(true);
              switchAuthTab('login');
            },
          }),
        ])
      );
    }

    setText('sendAvailableNotice', 'Available: ••••••');
    setText('sendResultMsg', '');
    document.getElementById('voucherQrContainer')?.classList.add('hidden');
    renderSendLockState();
    renderHomeActivity();
    renderFullLedger();
  }

  function updateProfileView() {
    if (!currentUser) {
      renderSignedOutUI();
      return;
    }
    setText('profileName', currentUser.name || currentUser.username);
    setText('profileVpa', currentUser.vpa);
    setText('profileRole', (currentUser.role || 'USER').toUpperCase());
    setText('profileBalance', balanceVisible ? ('₹' + (getSpendableBalance() || 0).toLocaleString('en-IN')) : '••••••');
    setText('profileDeviceId', CURRENT_DEVICE_ID);
    setText('profilePubKey', (currentUser.pub_key || '').substring(0, 24) + '...');
    const pKeyStatus = document.getElementById('profileKeyStatus');
    if (pKeyStatus) {
      const kInfo = describeKeyState(signingKeyState, currentUser);
      pKeyStatus.textContent = kInfo.label;
      pKeyStatus.style.color = kInfo.color;
    }
    setText('profileAvatar', (currentUser.name || currentUser.username)[0].toUpperCase());
    document.getElementById('adminAccessBtnWrap')?.classList.toggle('hidden', currentUser.role !== 'admin');
    document.getElementById('profilePinCard')?.classList.toggle('hidden', currentUser.role === 'admin');
  }

  function updateProfileUI() {
    if (!currentUser) {
      renderSignedOutUI();
      return;
    }
    document.getElementById('signedOutLandingCard')?.classList.add('hidden');
    document.getElementById('profileSignOutBtn')?.classList.remove('hidden');
    setText('profileSignInBtn', 'Switch Account');

    const storedNonce = parseInt(localStorage.getItem('airupi_nonce_' + (currentUser.username || '')) || '0', 10);
    currentNonce = Math.max(0, storedNonce);
    setText('topUserName', (currentUser.name || currentUser.username).split(' ')[0]);
    setText('heroVpa', currentUser.vpa);
    setText('heroDeviceId', CURRENT_DEVICE_ID);
    setText('walletRoleLabel', `${(currentUser.role || 'user').toUpperCase()} WALLET · ZERO-RF OPTICAL`);
    document.getElementById('navAdminBtn')?.classList.toggle('hidden', currentUser.role !== 'admin');

    const riskBanner = document.getElementById('riskFlagBanner');
    if (riskBanner) {
      if (currentUser.is_flagged) {
        riskBanner.textContent = `⚠ RISK FLAG: ${currentUser.flag_reason || 'Suspicious double-spend activity detected on this account.'}`;
        riskBanner.classList.remove('hidden');
      } else {
        riskBanner.classList.add('hidden');
      }
    }
    const limitsNotice = document.getElementById('sendLimitsNotice');
    if (limitsNotice) {
      const cap = currentUser.per_voucher_cap || OFFLINE_PER_VOUCHER_CAP_DEFAULT;
      const lim = currentUser.offline_limit || OFFLINE_SPENDING_LIMIT_DEFAULT;
      limitsNotice.textContent = `Offline cap: ₹${cap.toLocaleString('en-IN')}/voucher · 24h limit: ₹${lim.toLocaleString('en-IN')}`;
    }
    renderBalance();
    updateReceiveQrDisplay();
    updateProfileView();
    void populatePublicRecipients();
    void refreshUserBalances();
  }

  // -------------------------------------------------------------------------
  // 8. Authentication Engine
  // -------------------------------------------------------------------------
  function toggleAccountModal(forceOpen) {
    const modal = document.getElementById('accountModal');
    if (!modal) return;
    if (typeof forceOpen === 'boolean') modal.classList.toggle('hidden', !forceOpen);
    else modal.classList.toggle('hidden');
    setText('loginErrorMsg', '');
    setText('regErrorMsg', '');
  }

  function switchAuthTab(tab) {
    document.getElementById('authTabBtnLogin')?.classList.toggle('on', tab === 'login');
    document.getElementById('authTabBtnRegister')?.classList.toggle('on', tab === 'register');
    document.getElementById('authFormLogin')?.classList.toggle('hidden', tab !== 'login');
    document.getElementById('authFormRegister')?.classList.toggle('hidden', tab !== 'register');
    setText('loginErrorMsg', '');
    setText('regErrorMsg', '');
  }

  function updateRegVpaPreview(val) {
    const u = String(val || '').trim().toLowerCase();
    setText('regVpaPreview', u ? `VPA: ${u}@airupi` : 'VPA: <username>@airupi');
  }

  async function finalizeAuthenticatedUser(userData, password, rawDemoSeedB64 = null, serverPendingLock = null, serverCsrfToken = null, opts = {}) {
    resetSessionPipeline();
    csrfToken = serverCsrfToken || null;
    const safeUser = sanitizeUserForStorage(userData);
    currentUser = safeUser;
    localStorage.setItem('airupi_auth_user', JSON.stringify(safeUser));
    resetPinThrottle(safeUser.username);

    let seedBytes = null;
    if (rawDemoSeedB64) {
      try {
        seedBytes = b64ToUint8(rawDemoSeedB64);
      } catch (_) {}
    }
    const keyState = await syncAndSealUserKeyOnAuth(safeUser, password, seedBytes, opts);
    if (keyState.status === 'ready' || keyState.status === 'sealed' || keyState.status === 'migrated' || keyState.status === 'enrolled') {
      signingKeyState = 'ready';
      signingKeyError = '';
    } else {
      signingKeyState = keyState.status || 'missing_bound_key';
      signingKeyError = keyState.error || '';
    }
    await hydrateAccountScopedStorage(safeUser);
    if (serverPendingLock) {
      await persistPendingLockDurable(safeUser.vpa, { ...serverPendingLock, source: 'server' });
    }
    updateProfileUI();
    renderSendLockState();
    toggleAccountModal(false);
    if (keyState.status === 'enrolled') {
      showBanner('✓ First-time device signing key enrolled and verified!', 'ok', 4000);
    } else if (BLOCKING_SIGNING_KEY_STATES.has(signingKeyState)) {
      const info = describeKeyState(signingKeyState, currentUser);
      showBanner(`⚠ ${info.title}: ${info.detail}`, 'warn', 6500);
    }
    void triggerAutoSync('payer');
    void triggerAutoSync('merchant');
    return keyState;
  }

  async function handleCustomLogin(e) {
    e.preventDefault();
    const u = document.getElementById('loginUsername').value.trim();
    const p = document.getElementById('loginPassword').value.trim();
    setText('loginErrorMsg', '');
    const gen = sessionGeneration;

    try {
      const res = await apiFetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: u, password: p }),
      });
      const data = await res.json();
      if (res.ok && data.user) {
        if (gen !== sessionGeneration) return;
        document.getElementById('loginPassword').value = '';
        await finalizeAuthenticatedUser(data.user, p, data.user.demo_seed || null, data.pending_lock || null, data.csrf_token || null);
        navGo(currentUser.role === 'admin' ? 'admin' : 'home');
      } else {
        setText('loginErrorMsg', data.error || 'Invalid credentials');
      }
    } catch (_) {
      setText('loginErrorMsg', 'Server unreachable (offline)');
    }
  }

  async function handleSignUp(e) {
    e.preventDefault();
    const name = document.getElementById('regName').value.trim();
    const username = document.getElementById('regUsername').value.trim().toLowerCase();
    const password = document.getElementById('regPassword').value.trim();
    const upiPinEl = document.getElementById('regUpiPin');
    const upiPin = upiPinEl ? upiPinEl.value.trim() : '';
    setText('regErrorMsg', '');

    if (username === 'admin') {
      setText('regErrorMsg', 'Username "admin" is reserved');
      return;
    }
    if (upiPin && !isValidUpiPinFormat(upiPin)) {
      setText('regErrorMsg', 'UPI PIN must be 4 to 6 numeric digits');
      return;
    }

    const keyPair = nacl.sign.keyPair();
    const pubB64 = uint8ToB64(keyPair.publicKey);
    const seedBytes = new Uint8Array(keyPair.secretKey.slice(0, 32));

    try {
      const envelope = await sealSeedEnvelope(username, pubB64, seedBytes, password);
      // Verify local round-trip before registering so we never create an unsignable account
      const { pair: verifyPair } = await unsealSeedEnvelope(envelope, password, pubB64);
      verifyPair.secretKey.fill(0);

      const payload = { name, username, password, pub_key: pubB64 };
      if (upiPin) payload.upi_pin = upiPin;
      const res = await apiFetch('/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (res.ok && data.user) {
        if (data.csrf_token) csrfToken = data.csrf_token;
        const storeRes = await storeKeyEnvelope(envelope);
        if (!storeRes.ok) {
          document.getElementById('regPassword').value = '';
          if (upiPinEl) upiPinEl.value = '';
          await finalizeAuthenticatedUser(data.user, password, null, null, data.csrf_token || null, {
            skipEnroll: true,
            forcedKeyState: 'storage_error',
            forcedKeyError: storeRes.error,
          });
          navGo('send');
          return;
        }
        // Explicitly confirm server-side binding via /api/auth/enroll-key with proof-of-possession
        if (data.user.pub_key && data.user.pub_key !== pubB64) {
          document.getElementById('regPassword').value = '';
          if (upiPinEl) upiPinEl.value = '';
          await finalizeAuthenticatedUser(data.user, password, null, null, data.csrf_token || null, {
            skipEnroll: true,
            forcedKeyState: 'key_mismatch',
            forcedKeyError: 'Server returned a different public key than the one generated on this device.',
          });
          navGo('send');
          return;
        }
        const enrollVerify = await verifyOrEnrollKeyOnServer(data.user, password, keyPair);
        document.getElementById('regPassword').value = '';
        if (upiPinEl) upiPinEl.value = '';
        if (!enrollVerify.ok) {
          const unboundUser = { ...data.user, key_bound: false };
          await finalizeAuthenticatedUser(unboundUser, password, null, null, data.csrf_token || null, {
            skipEnroll: true,
            forcedKeyState: 'enrollment_failed',
            forcedKeyError: enrollVerify.error,
          });
          navGo('send');
          return;
        }
        const verifiedUser = { ...data.user, pub_key: enrollVerify.pub_key, key_bound: true };
        await finalizeAuthenticatedUser(verifiedUser, password, null, null, data.csrf_token || null, {
          skipEnroll: true,
        });
        showBanner('✓ Account created & device signing key enrolled and verified!', 'ok', 4200);
        navGo('home');
      } else {
        setText('regErrorMsg', data.error || 'Registration failed');
      }
    } catch (_) {
      setText('regErrorMsg', 'Server unreachable (offline)');
    } finally {
      seedBytes.fill(0);
      keyPair.secretKey.fill(0);
    }
  }

  async function handleRetryEnrollKey() {
    if (enrollBusy || !currentUser) return;
    const pwdEl = document.getElementById('enrollKeyPassword');
    const password = pwdEl ? pwdEl.value.trim() : '';
    if (pwdEl) pwdEl.value = '';
    if (!password) {
      signingKeyError = 'Enter your account password to enroll this device signing key.';
      renderSendLockState();
      return;
    }
    if (currentUser.key_bound) {
      signingKeyState = 'missing_bound_key';
      signingKeyError = 'Account already has a bound key on the server. Automatic replacement is disabled.';
      renderSendLockState();
      return;
    }
    enrollBusy = true;
    const btn = document.getElementById('btnRetryEnrollKey');
    if (btn) btn.disabled = true;
    try {
      const res = await enrollDeviceKeyWithServer(currentUser, password, null);
      if (res.ok) {
        signingKeyState = 'ready';
        signingKeyError = '';
        showBanner('✓ Device signing key enrolled and verified! Payments are now enabled.', 'ok', 4200);
      } else {
        signingKeyState = res.state || 'enrollment_failed';
        signingKeyError = res.error || 'Key enrollment failed.';
        showBanner(`⚠ ${signingKeyError}`, 'danger', 4500);
      }
      renderSendLockState();
      updateProfileView();
    } finally {
      enrollBusy = false;
      if (btn) btn.disabled = false;
    }
  }

  async function handleSignOut() {
    try {
      await apiFetch('/api/auth/logout', { method: 'POST' });
    } catch (_) {}
    currentUser = null;
    localStorage.removeItem('airupi_auth_user');
    resetSessionPipeline();
    updateProfileUI();
    navGo('home');
    toggleAccountModal(true);
    switchAuthTab('login');
  }

  async function checkAuthSession() {
    if (!navigator.onLine) return;
    const gen = sessionGeneration;
    const signal = sessionAbortController.signal;
    try {
      const res = await fetch('/api/auth/me', { signal });
      if (gen !== sessionGeneration) return;
      if (res.ok) {
        const data = await res.json();
        if (gen !== sessionGeneration) return;
        if (data && data.user) {
          if (data.csrf_token) csrfToken = data.csrf_token;
          const safeUser = sanitizeUserForStorage(data.user);
          const switched = !currentUser || currentUser.vpa.toLowerCase() !== safeUser.vpa.toLowerCase();
          currentUser = safeUser;
          localStorage.setItem('airupi_auth_user', JSON.stringify(safeUser));
          if (switched) await hydrateAccountScopedStorage(safeUser);
          if (data.pending_lock) {
            await persistPendingLockDurable(safeUser.vpa, { ...data.pending_lock, source: 'server' });
          } else if (data.has_pending_payment === false && activePendingLock && activePendingLock.source === 'server') {
            await persistPendingLockDurable(safeUser.vpa, null);
          }
          updateProfileUI();
          await refreshSigningKeyStateFromStorage();
          renderSendLockState();
        }
      } else {
        try { await res.text(); } catch (_) {}
        if (res.status === 401 && currentUser) {
          currentUser = null;
          localStorage.removeItem('airupi_auth_user');
          resetSessionPipeline();
          updateProfileUI();
        }
      }
    } catch (_) {}
  }

  async function quickLogin(username, password) {
    try {
      const res = await apiFetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json();
      if (res.ok && data.user) {
        await finalizeAuthenticatedUser(data.user, password, data.user.demo_seed || null, data.pending_lock || null, data.csrf_token || null);
        navGo(currentUser.role === 'admin' ? 'admin' : 'home');
      }
    } catch (_) {}
  }

  async function handleSetUpiPin() {
    if (!currentUser) return;
    const pwdEl = document.getElementById('setPinPassword');
    const pinEl = document.getElementById('setPinNew');
    const msgEl = document.getElementById('setPinMsg');
    const password = pwdEl ? pwdEl.value.trim() : '';
    const upiPin = pinEl ? pinEl.value.trim() : '';
    if (pwdEl) pwdEl.value = '';
    if (pinEl) pinEl.value = '';
    if (!password || !isValidUpiPinFormat(upiPin)) {
      if (msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = '⚠ Enter account password and a 4–6 digit numeric UPI PIN.';
      }
      return;
    }
    try {
      const res = await apiFetch('/api/auth/set-pin', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password, upi_pin: upiPin }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        currentUser.has_upi_pin = true;
        localStorage.setItem('airupi_auth_user', JSON.stringify(sanitizeUserForStorage(currentUser)));
        if (msgEl) {
          msgEl.style.color = 'var(--ok)';
          msgEl.textContent = '✓ Hashed UPI PIN updated on server.';
        }
      } else if (msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = `⚠ ${data.error || 'Could not update UPI PIN'}`;
      }
    } catch (_) {
      if (msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = '⚠ Server unreachable (offline).';
      }
    }
  }

  async function handlePinBalanceCheck(e) {
    if (e && typeof e.preventDefault === 'function') e.preventDefault();
    const inp = document.getElementById('pinBalInput');
    const resEl = document.getElementById('pinBalanceResult');
    if (!currentUser) {
      toggleAccountModal(true);
      return;
    }
    const upiPin = inp ? inp.value.trim() : '';
    if (inp) inp.value = '';
    if (!isValidUpiPinFormat(upiPin)) {
      balanceVisible = false;
      renderBalance();
      if (resEl) {
        resEl.style.color = 'var(--danger)';
        resEl.textContent = '⚠ Enter your 4–6 digit numeric UPI PIN.';
      }
      return;
    }
    if (!navigator.onLine) {
      balanceVisible = false;
      renderBalance();
      if (resEl) {
        resEl.style.color = 'var(--warn)';
        resEl.textContent = '⚠ Connect online to verify your UPI PIN and view balance.';
      }
      return;
    }
    try {
      const res = await apiFetch('/api/wallet/balance', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ upi_pin: upiPin }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        currentUser.balance = data.settled_balance;
        currentUser.is_flagged = Boolean(data.is_flagged);
        currentUser.flag_reason = data.flag_reason || null;
        currentUser.offline_limit = data.offline_limit || currentUser.offline_limit;
        currentUser.per_voucher_cap = data.per_voucher_cap || currentUser.per_voucher_cap;
        localStorage.setItem('airupi_auth_user', JSON.stringify(sanitizeUserForStorage(currentUser)));
        lastRevealedPendingOut = typeof data.reserved_balance === 'number' ? data.reserved_balance : getPendingOutgoingAmount();
        balanceVisible = true;
        document.getElementById('pinBalanceForm')?.classList.add('hidden');
        renderBalance();
        if (resEl) {
          resEl.style.color = data.is_flagged ? 'var(--danger)' : 'var(--ok)';
          resEl.textContent =
            `✓ Settled: ₹${data.settled_balance.toLocaleString('en-IN')} · ` +
            `Reserved: ₹${data.reserved_balance.toLocaleString('en-IN')} · ` +
            `Available: ₹${data.available_balance.toLocaleString('en-IN')} · ` +
            `24h Used: ₹${(data.offline_spent_24h || 0).toLocaleString('en-IN')}/₹${data.offline_limit.toLocaleString('en-IN')}` +
            (data.is_flagged ? ' · FLAGGED' : '');
        }
      } else {
        balanceVisible = false;
        renderBalance();
        if (resEl) {
          resEl.style.color = 'var(--danger)';
          resEl.textContent = `⚠ ${data.error || 'UPI PIN check failed'}`;
        }
      }
    } catch (_) {
      balanceVisible = false;
      renderBalance();
      if (resEl) {
        resEl.style.color = 'var(--danger)';
        resEl.textContent = '⚠ Server unreachable.';
      }
    }
  }

  // -------------------------------------------------------------------------
  // 9. Authoritative Server Refresh & Merged Pending Totals
  // -------------------------------------------------------------------------
  async function refreshUserBalances() {
    if (!currentUser) return;
    const gen = sessionGeneration;
    const reqSeq = ++balanceRefreshSeq;
    const ownerVpa = currentUser.vpa.toLowerCase();
    const signal = sessionAbortController.signal;
    try {
      const res = await fetch('/api/user/transactions', { signal });
      if (reqSeq !== balanceRefreshSeq || gen !== sessionGeneration || !currentUser || currentUser.vpa.toLowerCase() !== ownerVpa) return;
      if (!res.ok) return;
      const data = await res.json();
      if (reqSeq !== balanceRefreshSeq || gen !== sessionGeneration || !currentUser || currentUser.vpa.toLowerCase() !== ownerVpa) return;

      if (typeof data.balance === 'number') {
        currentUser.balance = data.balance;
      }
      if (data.is_flagged !== undefined) {
        currentUser.is_flagged = Boolean(data.is_flagged);
        currentUser.flag_reason = data.flag_reason || null;
      }
      if (data.offline_limit) currentUser.offline_limit = data.offline_limit;
      if (data.per_voucher_cap) currentUser.per_voucher_cap = data.per_voucher_cap;
      if (data.voucher_expiry_seconds) currentUser.voucher_expiry_seconds = data.voucher_expiry_seconds;
      if (data.has_upi_pin !== undefined) currentUser.has_upi_pin = Boolean(data.has_upi_pin);
      localStorage.setItem('airupi_auth_user', JSON.stringify(sanitizeUserForStorage(currentUser)));

      const riskBanner = document.getElementById('riskFlagBanner');
      if (riskBanner) {
        if (currentUser.is_flagged) {
          riskBanner.textContent = `⚠ RISK FLAG: ${currentUser.flag_reason || 'Suspicious double-spend activity detected on this account.'}`;
          riskBanner.classList.remove('hidden');
        } else {
          riskBanner.classList.add('hidden');
        }
      }
      const limitsNotice = document.getElementById('sendLimitsNotice');
      if (limitsNotice) {
        const cap = currentUser.per_voucher_cap || OFFLINE_PER_VOUCHER_CAP_DEFAULT;
        const lim = currentUser.offline_limit || OFFLINE_SPENDING_LIMIT_DEFAULT;
        limitsNotice.textContent = `Offline cap: ₹${cap.toLocaleString('en-IN')}/voucher · 24h limit: ₹${lim.toLocaleString('en-IN')}` +
          (typeof data.offline_spent_24h === 'number' ? ` · 24h used: ₹${data.offline_spent_24h.toLocaleString('en-IN')}` : '');
      }

      const pLedger = getLocalLedger('payer');
      const mLedger = getLocalLedger('merchant');
      const localSettledIds = new Set(
        [...pLedger, ...mLedger]
          .filter((t) => String(t.status || t.syncStatus || '').toLowerCase() === 'settled')
          .map(txIdentity)
      );
      serverTxList = (data.transactions || []).map((t) =>
        localSettledIds.has(txIdentity(t)) ? { ...t, status: 'settled' } : t
      );
      const serverStatusMap = new Map(serverTxList.map((t) => [txIdentity(t), t.status]));

      const maxServerNonce = serverTxList
        .filter((t) => (t.payer || '').toLowerCase() === ownerVpa)
        .reduce((max, t) => Math.max(max, t.nonce || t.n || 0), 0);
      const maxLocalNonce = pLedger
        .filter((t) => (t.payer || '').toLowerCase() === ownerVpa)
        .reduce((max, t) => Math.max(max, t.nonce || t.n || 0), 0);
      const storedNonce = parseInt(localStorage.getItem('airupi_nonce_' + (currentUser.username || '')) || '0', 10);
      currentNonce = Math.max(currentNonce, storedNonce, maxServerNonce, maxLocalNonce);
      localStorage.setItem('airupi_nonce_' + currentUser.username, String(currentNonce));

      let pUpdated = false;
      for (const tx of pLedger) {
        const st = serverStatusMap.get(txIdentity(tx));
        if (st) {
          const localSt = String(tx.status || tx.syncStatus || '').toLowerCase();
          const serverSt = String(st).toLowerCase();
          if (localSt === 'settled') continue;
          if (TERMINAL_STATES.has(localSt) && !TERMINAL_STATES.has(serverSt)) continue;
          if (tx.v === '2' && tx.receipt && !TERMINAL_STATES.has(serverSt)) {
            // Keep pending_settlement + unsynced so payer uploads the {voucher, receipt} package
            continue;
          }
          if (tx.status !== st) {
            tx.status = st;
            tx.syncStatus = st;
            if (st === 'settled' || st === 'reconciled' || st === 'awaiting_recipient' || TERMINAL_STATES.has(serverSt)) {
              tx.synced = true;
            }
            pUpdated = true;
          }
        }
      }
      if (pUpdated) await persistLedgerDurable('payer', pLedger);
      if (reqSeq !== balanceRefreshSeq || gen !== sessionGeneration || !currentUser || currentUser.vpa.toLowerCase() !== ownerVpa) return;

      let mUpdated = false;
      for (const tx of mLedger) {
        const st = serverStatusMap.get(txIdentity(tx));
        if (st) {
          const localSt = String(tx.status || tx.syncStatus || '').toLowerCase();
          const serverSt = String(st).toLowerCase();
          if (localSt === 'settled') continue;
          if (TERMINAL_STATES.has(localSt) && !TERMINAL_STATES.has(serverSt)) continue;
          if (tx.v === '2' && tx.receipt && !TERMINAL_STATES.has(serverSt)) {
            continue;
          }
          if (tx.status !== st) {
            tx.status = st;
            tx.syncStatus = st;
            if (st === 'settled' || st === 'reconciled' || st === 'awaiting_payer' || TERMINAL_STATES.has(serverSt)) {
              tx.synced = true;
            }
            mUpdated = true;
          }
        }
      }
      if (mUpdated) await persistLedgerDurable('merchant', mLedger);
      if (reqSeq !== balanceRefreshSeq || gen !== sessionGeneration || !currentUser || currentUser.vpa.toLowerCase() !== ownerVpa) return;

      // Authoritative reconciliation of single-pending-payment lock:
      // Never clear an unsynced local offline lock until server explicitly confirms SETTLED or REJECTED.
      if (data.pending_lock) {
        const prevMatch = (activePendingLock && lockIdentity(activePendingLock) === lockIdentity(data.pending_lock))
          ? activePendingLock
          : null;
        await persistPendingLockDurable(ownerVpa, {
          ...data.pending_lock,
          source: 'server',
          voucher: prevMatch?.voucher || null,
          has_receipt: Boolean(data.pending_lock.has_receipt || prevMatch?.has_receipt),
        });
      } else if (data.has_pending_payment === false) {
        const currentLock = getActivePendingPayment();
        if (currentLock) {
          const idKey = lockIdentity(currentLock);
          const srvStatus = serverStatusMap.get(idKey);
          if (srvStatus && TERMINAL_STATES.has(String(srvStatus).toLowerCase())) {
            await persistPendingLockDurable(ownerVpa, null);
          } else if (currentLock.source === 'server') {
            await persistPendingLockDurable(ownerVpa, null);
          }
        }
      }

      const pendingOut = (typeof data.pending_outgoing === 'number')
        ? Math.max(data.pending_outgoing, getPendingOutgoingAmount())
        : getPendingOutgoingAmount();

      const pendingInMap = new Map();
      for (const tx of serverTxList) {
        if ((tx.payee || '').toLowerCase() !== ownerVpa) continue;
        pendingInMap.set(txIdentity(tx), { amt: tx.amount || tx.amt || 0, status: (tx.status || 'pending').toLowerCase() });
      }
      for (const tx of mLedger) {
        if ((tx.payee || '').toLowerCase() !== ownerVpa) continue;
        const id = txIdentity(tx);
        if (!pendingInMap.has(id)) {
          pendingInMap.set(id, { amt: tx.amt || tx.amount || 0, status: (tx.status || tx.syncStatus || 'verified offline').toLowerCase() });
        }
      }
      let pendingIn = 0;
      for (const item of pendingInMap.values()) {
        if (!TERMINAL_STATES.has(item.status)) pendingIn += item.amt;
      }

      lastRevealedPendingOut = pendingOut;
      lastRevealedPendingIn = pendingIn;
      renderBalance();
      renderSendLockState();
      renderHomeActivity();
      if (currentActiveView === 'hist') renderFullLedger();
      if (currentActiveView === 'receive') updateReceiveQrDisplay();
      if (currentActiveView === 'profile') updateProfileView();
    } catch (_) {}
  }

  // -------------------------------------------------------------------------
  // 10. Send Money, Password-Sealed Signing & Voucher Minting
  // -------------------------------------------------------------------------
  function isSafeVpa(value) {
    if (typeof value !== 'string' || value.length < 1 || value.length > 100) return false;
    for (let i = 0; i < value.length; i++) {
      const code = value.charCodeAt(i);
      if (code < 32 || /\s/.test(value[i]) || '|<>\"\'`'.includes(value[i])) return false;
    }
    return value.includes('@');
  }

  function updateSendReview() {
    const revEl = document.getElementById('sendReviewSummary');
    if (!revEl) return;
    const payee = (document.getElementById('sendRecipient')?.value || '').trim();
    const amt = (document.getElementById('sendAmount')?.value || '').trim() || '0';
    const mName = (verifiedMerchant && verifiedMerchant.vpa.toLowerCase() === payee.toLowerCase())
      ? `${verifiedMerchant.name} (${verifiedMerchant.vpa})`
      : (payee || 'recipient');
    revEl.textContent = `Review: Pay ₹${amt} to ${mName}`;
  }

  async function verifyMerchantUpiId(silent = false) {
    const payeeEl = document.getElementById('sendRecipient');
    const card = document.getElementById('verifiedMerchantCard');
    const vpa = payeeEl ? payeeEl.value.trim() : '';
    if (!currentUser) {
      if (!silent && card) {
        card.textContent = '⚠ Sign in to verify UPI IDs.';
        card.style.color = 'var(--danger)';
        card.style.borderColor = 'var(--danger)';
        card.classList.remove('hidden');
      }
      return null;
    }
    if (!isSafeVpa(vpa) || vpa.toLowerCase() === currentUser.vpa.toLowerCase()) {
      verifiedMerchant = null;
      if (!silent && card) {
        card.textContent = '⚠ Enter a valid recipient UPI ID different from your own.';
        card.style.color = 'var(--danger)';
        card.style.borderColor = 'var(--danger)';
        card.classList.remove('hidden');
      }
      updateSendReview();
      return null;
    }
    if (navigator.onLine) {
      try {
        const res = await fetch('/api/merchants/lookup?vpa=' + encodeURIComponent(vpa));
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.merchant) {
          verifiedMerchant = data.merchant;
          cacheMerchantInfo(data.merchant);
          if (card) {
            card.textContent = `✓ Verified ${data.merchant.is_merchant ? 'Merchant' : 'User'}: ${data.merchant.name} (${data.merchant.vpa})`;
            card.style.color = 'var(--ok)';
            card.style.borderColor = 'var(--ok)';
            card.classList.remove('hidden');
          }
          updateSendReview();
          return data.merchant;
        }
        verifiedMerchant = null;
        if (card) {
          card.textContent = `✕ ${data.error || 'UPI ID not found'}`;
          card.style.color = 'var(--danger)';
          card.style.borderColor = 'var(--danger)';
          card.classList.remove('hidden');
        }
        updateSendReview();
        return null;
      } catch (_) {}
    }
    const cached = getCachedMerchants()[vpa.toLowerCase()];
    if (cached) {
      verifiedMerchant = cached;
      if (card) {
        card.textContent = `ℹ Offline cached recipient: ${cached.name} (${cached.vpa})`;
        card.style.color = 'var(--warn)';
        card.style.borderColor = 'var(--warn)';
        card.classList.remove('hidden');
      }
      updateSendReview();
      return cached;
    }
    if (!silent && card) {
      card.textContent = 'ℹ Offline: UPI ID will be verified by bank on sync.';
      card.style.color = 'var(--warn)';
      card.style.borderColor = 'var(--warn)';
      card.classList.remove('hidden');
    }
    updateSendReview();
    return null;
  }

  async function handleCancelReservation() {
    if (!currentUser) return;
    const lock = getActivePendingPayment();
    if (!lock) return;
    if (!navigator.onLine) {
      showBanner('⚠ Must be online to cancel a reservation on the bank switch.', 'warn', 3000);
      return;
    }
    if (lock.has_receipt) {
      showBanner('⚠ Merchant receipt already verified — cannot cancel.', 'danger', 3000);
      return;
    }
    try {
      const res = await apiFetch('/api/payments/cancel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ tx_id: lock.tx_id }),
      });
      const data = await res.json().catch(() => ({}));
      if (res.ok) {
        const pLedger = getLocalLedger('payer').map((tx) =>
          txIdentity(tx) === lockIdentity(lock)
            ? { ...tx, status: 'cancelled', syncStatus: 'cancelled', state: 'CANCELLED', synced: true }
            : tx
        );
        await persistLedgerDurable('payer', pLedger);
        await persistPendingLockDurable(currentUser.vpa, null);
        latestMintedVoucher = null;
        pendingReserveIdemKey = null;
        document.getElementById('voucherQrContainer')?.classList.add('hidden');
        clearChildren(document.getElementById('qrcode-display'));
        showBanner('✓ Reservation cancelled and funds released.', 'ok', 3000);
        renderBalance();
        renderSendLockState();
        renderHomeActivity();
        void refreshUserBalances();
      } else {
        showBanner(`⚠ ${data.error || 'Could not cancel reservation.'}`, 'danger', 3200);
      }
    } catch (_) {
      showBanner('⚠ Network error cancelling reservation.', 'danger', 3000);
    }
  }

  function validateSendForm(silent = false) {
    const msgEl = document.getElementById('sendResultMsg');
    const payeeEl = document.getElementById('sendRecipient');
    const amtEl = document.getElementById('sendAmount');
    const upiPinEl = document.getElementById('sendUpiPin');
    const keyPwdEl = document.getElementById('sendKeyPassword');

    const payee = payeeEl ? payeeEl.value.trim() : '';
    const rawAmt = amtEl ? amtEl.value.trim() : '';
    const upiPin = upiPinEl ? upiPinEl.value.trim() : '';
    const keyPwd = keyPwdEl ? keyPwdEl.value.trim() : '';

    if (!currentUser) {
      if (!silent && msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = '⚠ Please sign in to send simulated offline payments.';
      }
      return { valid: false, reason: 'unauthenticated' };
    }
    const lock = getActivePendingPayment();
    if (lock) {
      if (!silent && msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = `🔒 Payment #${lock.nonce} (₹${lock.amount}) is still awaiting server SETTLED/REJECTED/EXPIRED confirmation.`;
      }
      return { valid: false, reason: 'pending_payment_locked' };
    }
    if (BLOCKING_SIGNING_KEY_STATES.has(signingKeyState)) {
      const info = describeKeyState(signingKeyState, currentUser);
      if (!silent && msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = `⚠ ${info.title}: ${info.detail}`;
      }
      return { valid: false, reason: signingKeyState };
    }
    if (!payee) {
      if (!silent && msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = '⚠ Recipient UPI ID is required.';
      }
      return { valid: false, reason: 'payee_required' };
    }
    if (!isSafeVpa(payee) || payee.toLowerCase() === currentUser.vpa.toLowerCase()) {
      if (!silent && msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = '⚠ Enter a valid recipient UPI ID different from your own.';
      }
      return { valid: false, reason: 'payee_invalid' };
    }
    if (rawAmt === '') {
      if (!silent && msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = '⚠ Amount is required.';
      }
      return { valid: false, reason: 'amount_required' };
    }

    const numAmt = Number(rawAmt);
    if (Number.isNaN(numAmt) || !Number.isInteger(numAmt)) {
      if (!silent && msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = '⚠ Enter valid whole rupee amount.';
      }
      return { valid: false, reason: 'amount_invalid' };
    }
    if (numAmt <= 0) {
      if (!silent && msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = '⚠ Amount must be greater than ₹0.';
      }
      return { valid: false, reason: 'amount_zero_or_negative' };
    }
    const voucherCap = currentUser.per_voucher_cap || OFFLINE_PER_VOUCHER_CAP_DEFAULT;
    if (numAmt > voucherCap) {
      if (!silent && msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = `⚠ Amount exceeds offline per-voucher limit of ₹${voucherCap.toLocaleString('en-IN')}.`;
      }
      return { valid: false, reason: 'amount_exceeds_limit' };
    }

    const spendable = getSpendableBalance();
    if (numAmt > spendable) {
      if (!silent && msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = `⚠ Insufficient simulated funds (Available: ₹${spendable.toLocaleString('en-IN')})`;
      }
      return { valid: false, reason: 'insufficient_funds' };
    }

    if (!isValidUpiPinFormat(upiPin)) {
      if (!silent && msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = '⚠ Enter your 4–6 digit numeric UPI PIN.';
      }
      return { valid: false, reason: 'pin_required' };
    }
    if (!sessionAesKey && !keyPwd) {
      if (!silent && msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = '⚠ Enter your account password once to unlock your signing key after reload.';
      }
      return { valid: false, reason: 'key_password_required' };
    }

    return { valid: true, payee, amount: numAmt, upiPin, keyPwd };
  }

  function onSendInputChanged(field) {
    updateSendReview();
    if (field === 'payee') {
      const val = (document.getElementById('sendRecipient')?.value || '').trim().toLowerCase();
      if (verifiedMerchant && verifiedMerchant.vpa.toLowerCase() !== val) {
        verifiedMerchant = null;
        document.getElementById('signingKeyStatusBanner')?.classList.add('hidden');
    document.getElementById('retryEnrollWrap')?.classList.add('hidden');
    const enrollPwd = document.getElementById('enrollKeyPassword');
    if (enrollPwd) enrollPwd.value = '';
    document.getElementById('verifiedMerchantCard')?.classList.add('hidden');
      }
    }
    const msgEl = document.getElementById('sendResultMsg');
    if (!msgEl) return;
    if (!lastSendErrorReason && !msgEl.textContent.startsWith('⚠')) return;

    if (field === 'amount') {
      const raw = (document.getElementById('sendAmount')?.value || '').trim();
      const isAmtErr = ['insufficient_funds', 'amount_zero_or_negative', 'amount_invalid', 'amount_required', 'amount_exceeds_limit'].includes(lastSendErrorReason);
      if (isAmtErr) {
        if (raw === '') {
          msgEl.textContent = '';
          lastSendErrorReason = null;
        } else {
          const num = Number(raw);
          if (Number.isNaN(num) || !Number.isInteger(num)) {
            msgEl.style.color = 'var(--danger)';
            msgEl.textContent = '⚠ Enter valid whole rupee amount.';
            lastSendErrorReason = 'amount_invalid';
          } else if (num <= 0) {
            msgEl.style.color = 'var(--danger)';
            msgEl.textContent = '⚠ Amount must be greater than ₹0.';
            lastSendErrorReason = 'amount_zero_or_negative';
          } else if (currentUser && num > getSpendableBalance()) {
            msgEl.style.color = 'var(--danger)';
            msgEl.textContent = `⚠ Insufficient simulated funds (Available: ₹${getSpendableBalance().toLocaleString('en-IN')})`;
            lastSendErrorReason = 'insufficient_funds';
          } else {
            msgEl.textContent = '';
            lastSendErrorReason = null;
          }
        }
      }
    } else if (field === 'payee' && (lastSendErrorReason === 'payee_required' || lastSendErrorReason === 'payee_invalid')) {
      const payeeVal = (document.getElementById('sendRecipient')?.value || '').trim();
      if (payeeVal) {
        msgEl.textContent = '';
        lastSendErrorReason = null;
      }
    } else if (field === 'pin' && ['pin_required', 'pin_incorrect', 'key_password_required'].includes(lastSendErrorReason)) {
      const pinVal = (document.getElementById('sendUpiPin')?.value || '').trim();
      if (pinVal) {
        msgEl.textContent = '';
        lastSendErrorReason = null;
      }
    }
  }

  function setSendRecipient(vpa) {
    const inp = document.getElementById('sendRecipient');
    if (inp) {
      inp.value = vpa;
      onSendInputChanged('payee');
      void verifyMerchantUpiId(true);
    }
  }

  function adjustAmount(delta) {
    const inp = document.getElementById('sendAmount');
    if (!inp) return;
    inp.value = Math.max(1, (parseInt(inp.value, 10) || 0) + delta);
    onSendInputChanged('amount');
  }

  function updateSendView() {
    renderBalance();
    void refreshSigningKeyStateFromStorage();
    renderSendLockState();
    updateSendReview();
  }

  async function populatePublicRecipients() {
    if (!currentUser) return;
    const gen = sessionGeneration;
    const signal = sessionAbortController.signal;
    try {
      const res = await fetch('/api/auth/users/public', { signal });
      if (gen !== sessionGeneration || !res.ok) return;
      const data = await res.json();
      if (gen !== sessionGeneration || !data.users) return;
      const wrap = document.getElementById('recipientPillContainer');
      if (!wrap) return;
      const otherUsers = data.users.filter((u) => !currentUser || (u.vpa || '').toLowerCase() !== currentUser.vpa.toLowerCase());
      if (otherUsers.length > 0) {
        const nodes = otherUsers.slice(0, 5).map((u) =>
          el('button', {
            type: 'button',
            className: 'pill btn-sm',
            text: `${u.role === 'merchant' ? '🏪 ' : '👤 '}${String(u.name || u.vpa).split(' ')[0]}`,
            onClick: () => setSendRecipient(u.vpa),
          })
        );
        wrap.replaceChildren(...nodes);
      }
    } catch (_) {}
  }

  async function handleMintPayment(e) {
    e.preventDefault();
    if (mintBusy) return;
    const qrContainer = document.getElementById('voucherQrContainer');
    const msgEl = document.getElementById('sendResultMsg');
    const btn = document.getElementById('btnMintVoucher');

    const check = validateSendForm(false);
    if (!check.valid) {
      lastSendErrorReason = check.reason;
      qrContainer?.classList.add('hidden');
      if (check.reason === 'unauthenticated') toggleAccountModal(true);
      return;
    }

    const gen = sessionGeneration;
    const ownerUser = currentUser;
    const throttle = getPinThrottle(ownerUser.username);
    if (throttle.lockedUntil && Date.now() < throttle.lockedUntil) {
      const waitSec = Math.ceil((throttle.lockedUntil - Date.now()) / 1000);
      lastSendErrorReason = 'pin_incorrect';
      msgEl.style.color = 'var(--danger)';
      msgEl.textContent = `⚠ Too many invalid signing password attempts. Retry in ${waitSec}s.`;
      return;
    }

    mintBusy = true;
    if (btn) btn.disabled = true;
    qrContainer?.classList.add('hidden');
    if (msgEl) {
      msgEl.style.color = 'var(--mu)';
      msgEl.textContent = '⏳ Verifying UPI PIN, signing v2 voucher & reserving funds...';
    }
    const upiPinEl = document.getElementById('sendUpiPin');
    const keyPwdEl = document.getElementById('sendKeyPassword');
    if (upiPinEl) upiPinEl.value = '';
    if (keyPwdEl) keyPwdEl.value = '';

    let unlockedPair = null;
    try {
      if (!ownerUser.key_bound) {
        signingKeyState = 'enrollment_failed';
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = '⚠ This account has no verified signing key bound on the server yet. Enroll your device key in the banner above before paying.';
        renderSendLockState();
        return;
      }
      const envelope = await loadKeyEnvelope(ownerUser.username);
      if (!envelope) {
        const hasLegacy = Boolean(localStorage.getItem('airupi_privkey_' + ownerUser.username.toLowerCase()));
        signingKeyState = hasLegacy ? 'legacy_plaintext' : 'missing_bound_key';
        lastSendErrorReason = signingKeyState;
        const info = describeKeyState(signingKeyState, ownerUser);
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = `⚠ ${info.title}: ${info.detail}`;
        renderSendLockState();
        return;
      }
      if (envelope.pub_key !== ownerUser.pub_key) {
        signingKeyState = 'key_mismatch';
        lastSendErrorReason = 'key_mismatch';
        const info = describeKeyState('key_mismatch', ownerUser);
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = `⚠ ${info.title}: ${info.detail}`;
        renderSendLockState();
        return;
      }

      if (sessionAesKey) {
        try {
          unlockedPair = await unsealPairWithAesKey(envelope, sessionAesKey, ownerUser.pub_key);
        } catch (_) {
          sessionAesKey = null;
        }
      }
      if (!unlockedPair) {
        if (!check.keyPwd) {
          signingKeyState = 'locked';
          lastSendErrorReason = 'key_password_required';
          msgEl.style.color = 'var(--danger)';
          msgEl.textContent = '⚠ Enter your account password once to unlock your local signing key.';
          renderSendLockState();
          return;
        }
        try {
          const res = await unsealSeedEnvelope(envelope, check.keyPwd, ownerUser.pub_key);
          unlockedPair = res.pair;
          sessionAesKey = res.aesKey;
          signingKeyState = 'ready';
          signingKeyError = '';
        } catch (_) {
          const nextThrottle = recordPinFailure(ownerUser.username);
          lastSendErrorReason = 'pin_incorrect';
          msgEl.style.color = 'var(--danger)';
          msgEl.textContent = nextThrottle.lockedUntil
            ? `⚠ Incorrect account password. Unlock paused for ${Math.ceil(PIN_LOCK_MS / 1000)}s.`
            : `⚠ Incorrect account password (attempt ${nextThrottle.fails}/${MAX_PIN_FAILURES}).`;
          qrContainer?.classList.add('hidden');
          return;
        }
      }

      if (uint8ToB64(unlockedPair.publicKey) !== ownerUser.pub_key) {
        signingKeyState = 'key_mismatch';
        lastSendErrorReason = 'key_mismatch';
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = `⚠ ${describeKeyState('key_mismatch', ownerUser).detail}`;
        renderSendLockState();
        return;
      }

      if (gen !== sessionGeneration || !currentUser || currentUser.vpa !== ownerUser.vpa) {
        return;
      }
      if (check.amount > getSpendableBalance()) {
        lastSendErrorReason = 'insufficient_funds';
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = `⚠ Insufficient simulated funds (Available: ₹${getSpendableBalance().toLocaleString('en-IN')})`;
        return;
      }

      // Auto-verify merchant UPI ID when online before locking reservation
      let targetVpa = check.payee;
      if (navigator.onLine) {
        const lookup = await verifyMerchantUpiId(true);
        if (!lookup) {
          msgEl.style.color = 'var(--danger)';
          msgEl.textContent = `⚠ UPI ID '${check.payee}' is not a registered recipient.`;
          return;
        }
        targetVpa = lookup.vpa;
      }

      resetPinThrottle(ownerUser.username);
      lastSendErrorReason = null;

      const storedNonce = parseInt(localStorage.getItem('airupi_nonce_' + (ownerUser.username || '')) || '0', 10);
      const nextNonce = Math.max(currentNonce, storedNonce) + 1;
      const timestamp = Math.floor(Date.now() / 1000);
      const expirySec = ownerUser.voucher_expiry_seconds || VOUCHER_EXPIRY_SECONDS_DEFAULT;
      const exp = timestamp + expirySec;
      const canonical = `2|${ownerUser.vpa}|${targetVpa}|${check.amount}|${nextNonce}|${timestamp}|${exp}`;
      const sigBytes = nacl.sign.detached(new TextEncoder().encode(canonical), unlockedPair.secretKey);

      const voucher = {
        v: '2',
        payer: ownerUser.vpa,
        payee: targetVpa,
        amt: check.amount,
        n: nextNonce,
        t: timestamp,
        exp,
        devId: CURRENT_DEVICE_ID,
        pub: ownerUser.pub_key,
        sig: uint8ToB64(sigBytes),
      };
      voucher.tx_id = await computeTxId(voucher);

      // Strictly enforce single unresolved payment BEFORE exposing QR or adding to local ledger.
      const preCheckLock = getActivePendingPayment();
      if (preCheckLock) {
        lastSendErrorReason = 'pending_payment_locked';
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = `🔒 Active payment #${preCheckLock.nonce} is unresolved. Wait until server confirms SETTLED, REJECTED, or EXPIRED.`;
        renderSendLockState();
        return;
      }

      const idemKey = pendingReserveIdemKey || generateIdempotencyKey();
      pendingReserveIdemKey = idemKey;

      let serverLocked = false;
      let voucherSyncedOnLock = false;
      let lockVoucherStatus = 'pending';
      if (navigator.onLine) {
        try {
          const lockRes = await apiFetch('/api/payments/reserve', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              deviceId: CURRENT_DEVICE_ID,
              voucher,
              upi_pin: check.upiPin,
              idempotency_key: idemKey,
            }),
            signal: sessionAbortController.signal,
          });
          if (gen !== sessionGeneration || !currentUser || currentUser.vpa !== ownerUser.vpa) {
            return;
          }
          const lockData = await lockRes.json().catch(() => ({}));
          if (lockRes.status === 409) {
            if (lockData.active_reservation) {
              await persistPendingLockDurable(ownerUser.vpa, { ...lockData.active_reservation, source: 'server' });
            }
            lastSendErrorReason = 'pending_payment_locked';
            msgEl.style.color = 'var(--danger)';
            msgEl.textContent = `🔒 ${lockData.error || 'Another active payment is unresolved. Await server confirmation.'}`;
            qrContainer?.classList.add('hidden');
            renderSendLockState();
            void refreshUserBalances();
            return;
          }
          if (!lockRes.ok) {
            if (lockData.code === 'PIN_ERROR') lastSendErrorReason = 'pin_incorrect';
            msgEl.style.color = 'var(--danger)';
            msgEl.textContent = `⚠ ${lockData.error || 'Payment rejected by server.'}`;
            qrContainer?.classList.add('hidden');
            return;
          }
          serverLocked = true;
          voucherSyncedOnLock = true;
          lockVoucherStatus = 'awaiting_recipient';
          pendingReserveIdemKey = null;
        } catch (_) {
          // Connectivity dropped mid-request: fall through cleanly to durable local offline reservation
          updateNetworkBadge(false);
        }
      }

      // Persist durable single-pending-payment lock & ledger BEFORE exposing QR
      const pLedger = getLocalLedger('payer').slice();
      pLedger.unshift({
        ...voucher,
        synced: voucherSyncedOnLock,
        status: lockVoucherStatus,
        syncStatus: lockVoucherStatus,
        state: 'VOUCHER_ISSUED',
      });
      await persistLedgerDurable('payer', pLedger);
      await persistPendingLockDurable(ownerUser.vpa, {
        payer_vpa: voucher.payer,
        payee_vpa: voucher.payee,
        tx_id: voucher.tx_id,
        pub_key: voucher.pub,
        nonce: voucher.n,
        amount: voucher.amt,
        created_at: voucher.t,
        expires_at: voucher.exp,
        state: 'VOUCHER_ISSUED',
        status: 'PENDING',
        source: serverLocked ? 'server' : 'local',
        voucher,
      });

      currentNonce = nextNonce;
      localStorage.setItem('airupi_nonce_' + ownerUser.username, String(currentNonce));
      latestMintedVoucher = voucher;
      if (!serverLocked) pendingReserveIdemKey = null;

      const qrEl = document.getElementById('qrcode-display');
      clearChildren(qrEl);
      qrEl.style.opacity = '1';
      new QRCode(qrEl, {
        text: JSON.stringify(voucher),
        width: 240,
        height: 240,
        correctLevel: QRCode.CorrectLevel.L,
      });

      qrContainer?.classList.remove('hidden');
      setText('voucherDetailsPreview', `Payer: ${voucher.payer} | To: ${voucher.payee} | Nonce #${voucher.n} | ₹${voucher.amt} | v2`);
      msgEl.style.color = 'var(--ok)';
      msgEl.textContent = serverLocked
        ? `✓ Reserved ₹${voucher.amt} (#${voucher.n}) on switch · Scan receipt or await merchant sync.`
        : `✓ Offline — Pending: Signed v2 voucher #${voucher.n} (₹${voucher.amt}) · Valid until expiry.`;

      renderBalance();
      renderSendLockState();
      renderHomeActivity();
      void refreshUserBalances();
      if (!voucherSyncedOnLock) void triggerAutoSync('payer');
    } finally {
      if (unlockedPair && unlockedPair.secretKey) unlockedPair.secretKey.fill(0);
      mintBusy = false;
      renderSendLockState();
    }
  }

  // -------------------------------------------------------------------------
  // 11. Receive QR & Strict Offline Recipient Verification
  // -------------------------------------------------------------------------
  function updateReceiveQrDisplay() {
    const qrEl = document.getElementById('staticReceiveQr');
    const inList = document.getElementById('receiveIncomingList');

    if (!currentUser) {
      renderSignedOutUI();
      return;
    }
    setText('staticQrVpa', currentUser.vpa);
    setText('staticQrPubPreview', (currentUser.pub_key || '').substring(0, 24) + '...');

    if (qrEl) {
      clearChildren(qrEl);
      const uri = `upi://pay?pa=${encodeURIComponent(currentUser.vpa)}&pn=${encodeURIComponent(currentUser.name)}&cu=INR`;
      new QRCode(qrEl, { text: uri, width: 196, height: 196, correctLevel: QRCode.CorrectLevel.M });
    }

    if (inList) {
      const incomingTxs = getMergedTransactions().filter((tx) => getTxDirection(tx).isIncoming);
      if (incomingTxs.length === 0) {
        inList.replaceChildren(el('li', {}, el('small', { text: 'No incoming vouchers recorded yet' })));
      } else {
        inList.replaceChildren(...incomingTxs.slice(0, 6).map((tx) => renderTxRow(tx)));
      }
    }
  }

  async function toggleScanner() {
    const btn = document.getElementById('btnToggleCam');
    const camStatus = document.getElementById('camStatus');
    if (scannerStream) {
      stopScanner();
    } else {
      const camGen = sessionGeneration;
      isScanningLocked = false;
      try {
        const stream = await navigator.mediaDevices.getUserMedia({
          video: {
            facingMode: { ideal: 'environment' },
            width: { ideal: 1280 },
            height: { ideal: 720 },
          },
        });
        if (camGen !== sessionGeneration || currentActiveView !== 'scan') {
          stream.getTracks().forEach((t) => t.stop());
          return;
        }
        scannerStream = stream;
        const video = document.getElementById('webcamVideo');
        video.srcObject = scannerStream;
        if (typeof video.play === 'function') {
          try { await video.play(); } catch (_) {}
        }
        if (btn) btn.textContent = 'STOP CAMERA SCANNER';
        if (camStatus) {
          camStatus.textContent = 'SCANNING...';
          camStatus.style.color = 'var(--ok)';
        }
        requestAnimationFrame(scanTick);
      } catch (_) {
        if (camStatus && camGen === sessionGeneration) {
          camStatus.textContent = 'UNAVAILABLE';
          camStatus.style.color = 'var(--warn)';
        }
        if (camGen === sessionGeneration && currentActiveView === 'scan' && !isScanningLocked) {
          showBanner('Camera access denied or unavailable on this device.', 'danger', 3000);
        }
      }
    }
  }

  function scanTick() {
    if (!scannerStream) return;
    const video = document.getElementById('webcamVideo');
    if (video && video.readyState >= video.HAVE_CURRENT_DATA && video.videoWidth > 0 && !isScanningLocked) {
      const canvas = document.getElementById('qrCanvas');
      const ctx = canvas.getContext('2d', { willReadFrequently: true });
      canvas.width = video.videoWidth;
      canvas.height = video.videoHeight;
      ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
      const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(imgData.data, imgData.width, imgData.height, { inversionAttempts: 'attemptBoth' });
      if (code && code.data) void processScannedQr(code.data);
    }
    requestAnimationFrame(scanTick);
  }

  function simulateScanLatestVoucher() {
    let v = latestMintedVoucher;
    if (!v) {
      const pLedger = getLocalLedger('payer');
      if (pLedger && pLedger.length > 0) v = pLedger[0];
    }
    const cleanV = toCanonicalVoucher(v);
    if (!cleanV || !cleanV.sig) {
      showBanner("No voucher minted yet. Go to 'Send' tab and mint one first!", 'warn', 2500);
      return;
    }
    void processScannedQr(JSON.stringify(cleanV));
  }

  function signMerchantReceiptWithPair(voucher, pair) {
    const t = Math.max(voucher.t, Math.min(voucher.exp, Math.floor(Date.now() / 1000)));
    const canonical = `RECEIPT|2|${voucher.tx_id}|${voucher.payer}|${voucher.payee}|${voucher.amt}|${voucher.n}|${t}|${voucher.exp}`;
    const sigBytes = nacl.sign.detached(new TextEncoder().encode(canonical), pair.secretKey);
    return {
      v: '2',
      type: 'receipt',
      tx_id: voucher.tx_id,
      payer: voucher.payer,
      payee: voucher.payee,
      amt: voucher.amt,
      n: voucher.n,
      t,
      voucher_t: voucher.t,
      exp: voucher.exp,
      merchant_pub: currentUser.pub_key,
      sig: uint8ToB64(sigBytes),
    };
  }

  function renderReceiptQrInModal(receipt) {
    const wrap = document.getElementById('merchantReceiptQrWrap');
    const qrEl = document.getElementById('merchantReceiptQr');
    const unlockWrap = document.getElementById('receiptUnlockWrap');
    if (unlockWrap) unlockWrap.classList.add('hidden');
    if (!wrap || !qrEl || !receipt) return;
    latestMerchantReceipt = receipt;
    clearChildren(qrEl);
    if (typeof QRCode !== 'undefined') {
      try {
        new QRCode(qrEl, {
          text: JSON.stringify(receipt),
          width: 260,
          height: 260,
          correctLevel: QRCode.CorrectLevel.L,
        });
      } catch (_) {
        qrEl.textContent = 'Unable to render receipt QR on this screen.';
      }
    }
    wrap.classList.remove('hidden');
  }

  function openMerchantReceiptModal(tx) {
    if (!tx || !currentUser) return;
    const amt = tx.amt || tx.amount || 0;
    setText('modalAmount', Number(amt).toLocaleString('en-IN'));
    setText('modalPayer', tx.payer || '--');
    setText('modalNonce', '#' + (tx.n || tx.nonce || '--'));
    setText('modalTime', new Date((tx.t || tx.timestamp || Date.now() / 1000) * 1000).toLocaleTimeString());

    const recWrap = document.getElementById('merchantReceiptQrWrap');
    const unlockWrap = document.getElementById('receiptUnlockWrap');
    const msgEl = document.getElementById('receiptUnlockMsg');
    if (msgEl) msgEl.textContent = '';

    if (tx.receipt) {
      pendingReceiptVoucher = null;
      renderReceiptQrInModal(tx.receipt);
    } else if (tx.v === '2') {
      pendingReceiptVoucher = tx;
      if (recWrap) recWrap.classList.add('hidden');
      if (unlockWrap) unlockWrap.classList.remove('hidden');
      if (sessionAesKey) {
        void (async () => {
          let mPair = null;
          try {
            const mEnv = await loadKeyEnvelope(currentUser.username);
            if (!mEnv || mEnv.pub_key !== currentUser.pub_key) return;
            mPair = await unsealPairWithAesKey(mEnv, sessionAesKey, currentUser.pub_key);
            const receipt = signMerchantReceiptWithPair(tx, mPair);
            const targetId = txIdentity(tx);
            const updated = getLocalLedger('merchant').map((item) =>
              txIdentity(item) === targetId
                ? { ...item, receipt, state: item.status === 'settled' ? 'SETTLED' : 'RECEIPT_ISSUED', status: item.status === 'settled' ? 'settled' : 'receipt_issued', syncStatus: item.status === 'settled' ? 'settled' : 'receipt_issued', synced: item.status === 'settled' }
                : item
            );
            await persistLedgerDurable('merchant', updated);
            pendingReceiptVoucher = null;
            renderReceiptQrInModal(receipt);
            renderHomeActivity();
            if (currentActiveView === 'receive') updateReceiveQrDisplay();
            syncRetryAfter.pkg = 0;
            void submitSettlementPackagesForRole('merchant');
          } catch (_) {
            // Keep unlock prompt open if cached key handle failed
          } finally {
            if (mPair && mPair.secretKey) mPair.secretKey.fill(0);
          }
        })();
      }
    }

    clearInterval(modalCountdownTimer);
    const nextBtn = document.getElementById('modalNextBtn');
    if (nextBtn) {
      nextBtn.disabled = false;
      nextBtn.textContent = 'CLOSE';
    }
    document.getElementById('successModal')?.classList.remove('hidden');
  }

  async function handleUnlockSignReceipt() {
    if (!currentUser || !pendingReceiptVoucher) return;
    const pwdEl = document.getElementById('receiptUnlockPwd');
    const msgEl = document.getElementById('receiptUnlockMsg');
    const password = pwdEl ? pwdEl.value.trim() : '';
    if (pwdEl) pwdEl.value = '';
    if (!password) {
      if (msgEl) msgEl.textContent = 'Enter your account password.';
      return;
    }
    let pair = null;
    try {
      const env = await loadKeyEnvelope(currentUser.username);
      if (!env) {
        const st = currentUser.key_bound ? 'missing_bound_key' : 'enrollment_failed';
        if (msgEl) msgEl.textContent = describeKeyState(st, currentUser).detail;
        return;
      }
      if (env.pub_key !== currentUser.pub_key) {
        if (msgEl) msgEl.textContent = describeKeyState('key_mismatch', currentUser).detail;
        return;
      }
      const res = await unsealSeedEnvelope(env, password, currentUser.pub_key);
      pair = res.pair;
      sessionAesKey = res.aesKey;
      signingKeyState = 'ready';
      signingKeyError = '';
      const receipt = signMerchantReceiptWithPair(pendingReceiptVoucher, pair);
      const targetId = txIdentity(pendingReceiptVoucher);
      const updated = getLocalLedger('merchant').map((tx) => {
        if (txIdentity(tx) !== targetId) return tx;
        const alreadySettled = String(tx.status || tx.syncStatus || '').toLowerCase() === 'settled';
        return {
          ...tx,
          receipt,
          state: alreadySettled ? 'SETTLED' : 'RECEIPT_ISSUED',
          status: alreadySettled ? 'settled' : 'receipt_issued',
          syncStatus: alreadySettled ? 'settled' : 'receipt_issued',
          synced: alreadySettled,
        };
      });
      await persistLedgerDurable('merchant', updated);
      pendingReceiptVoucher = null;
      if (msgEl) msgEl.textContent = '';
      renderReceiptQrInModal(receipt);
      renderHomeActivity();
      if (currentActiveView === 'receive') updateReceiveQrDisplay();
      syncRetryAfter.pkg = 0;
      void submitSettlementPackagesForRole('merchant');
      void triggerAutoSync('merchant');
    } catch (_) {
      if (msgEl) msgEl.textContent = 'Incorrect password.';
    } finally {
      if (pair && pair.secretKey) pair.secretKey.fill(0);
    }
  }

  async function handleScannedReceipt(r) {
    const reqStrs = ['tx_id', 'payer', 'payee', 'merchant_pub', 'sig'];
    if (
      r.v !== '2' ||
      reqStrs.some((k) => typeof r[k] !== 'string' || !r[k]) ||
      !isSafeVpa(r.payer) ||
      !isSafeVpa(r.payee) ||
      !Number.isSafeInteger(r.amt) ||
      r.amt <= 0 ||
      !Number.isSafeInteger(r.n) ||
      r.n <= 0 ||
      !Number.isSafeInteger(r.t) ||
      !Number.isSafeInteger(r.voucher_t) ||
      !Number.isSafeInteger(r.exp) ||
      !isCanonicalBase64Bytes(r.merchant_pub, 32) ||
      !isCanonicalBase64Bytes(r.sig, 64)
    ) {
      isScanningLocked = true;
      showBanner('⚠ INVALID MERCHANT RECEIPT SCHEMA', 'danger', 2500);
      return;
    }

    const myVpaNorm = currentUser.vpa.trim().toLowerCase();
    if (r.payer.trim().toLowerCase() !== myVpaNorm) {
      isScanningLocked = true;
      showBanner(`⚠ RECEIPT MISMATCH: Addressed to payer ${r.payer}, signed in as ${currentUser.vpa}`, 'danger', 2800);
      return;
    }
    let pLedger = getLocalLedger('payer').slice();
    let matchIdx = pLedger.findIndex(
      (tx) =>
        (tx.tx_id === r.tx_id) &&
        ((tx.payee || '').toLowerCase() === r.payee.toLowerCase()) &&
        ((tx.amt || tx.amount) === r.amt) &&
        ((tx.n || tx.nonce) === r.n) &&
        (tx.exp === r.exp)
    );
    if (matchIdx < 0) {
      const activeLock = getActivePendingPayment();
      if (
        activeLock &&
        activeLock.voucher &&
        activeLock.voucher.tx_id === r.tx_id &&
        ((activeLock.voucher.payee || '').toLowerCase() === r.payee.toLowerCase()) &&
        ((activeLock.voucher.amt || activeLock.voucher.amount) === r.amt) &&
        ((activeLock.voucher.n || activeLock.voucher.nonce) === r.n) &&
        (activeLock.voucher.exp === r.exp)
      ) {
        pLedger.unshift({ ...activeLock.voucher });
        matchIdx = 0;
      }
    }
    if (matchIdx < 0) {
      isScanningLocked = true;
      showBanner('⚠ RECEIPT DOES NOT MATCH ANY LOCAL PENDING PAYMENT', 'danger', 2800);
      return;
    }

    const payeeNorm = r.payee.trim().toLowerCase();
    const payeeUname = payeeNorm.split('@')[0];
    const cachedM = getCachedMerchants()[payeeNorm];
    const knownKey = (cachedM && cachedM.pub_key) || (payeeNorm === `${payeeUname}@airupi` ? ALLOWED_DEMO_PUBKEYS_B64[payeeUname] : null);
    if (knownKey && r.merchant_pub !== knownKey) {
      isScanningLocked = true;
      showBanner(`⚠ RECEIPT KEY MISMATCH: Unauthorized merchant key for ${r.payee}`, 'danger', 2800);
      return;
    }

    const canonical = `RECEIPT|2|${r.tx_id}|${r.payer}|${r.payee}|${r.amt}|${r.n}|${r.t}|${r.exp}`;
    const validSig = nacl.sign.detached.verify(
      new TextEncoder().encode(canonical),
      b64ToUint8(r.sig),
      b64ToUint8(r.merchant_pub)
    );
    if (!validSig) {
      isScanningLocked = true;
      showBanner('⚠ INVALID MERCHANT RECEIPT SIGNATURE!', 'danger', 2800);
      return;
    }

    isScanningLocked = true;
    const prev = pLedger[matchIdx];
    const nextStatus = prev.status === 'settled' ? 'settled' : 'pending_settlement';
    pLedger[matchIdx] = {
      ...prev,
      receipt: r,
      state: prev.status === 'settled' ? 'SETTLED' : 'PENDING_SETTLEMENT',
      status: nextStatus,
      syncStatus: nextStatus,
      synced: prev.status === 'settled',
    };
    await persistLedgerDurable('payer', pLedger);
    const curLock = getActivePendingPayment();
    if (curLock && curLock.tx_id === r.tx_id) {
      await persistPendingLockDurable(myVpaNorm, {
        ...curLock,
        has_receipt: true,
        state: 'PENDING_SETTLEMENT',
      });
    }
    syncRetryAfter.pkg = 0;
    stopScanner();
    showBanner(`✓ Offline — Pending: Merchant receipt verified for Nonce #${r.n}. ${navigator.onLine ? 'Settling with bank...' : 'Will settle when online.'}`, 'ok', 3200);
    renderHomeActivity();
    renderSendLockState();
    void submitSettlementPackagesForRole('payer');
  }

  async function processScannedQr(text) {
    if (isScanningLocked) return;
    const banner = document.getElementById('verdictBanner');

    if (!currentUser || !currentUser.vpa) {
      isScanningLocked = true;
      showBanner('⚠ Sign in before scanning QR codes.', 'danger', 2500);
      return;
    }
    if (currentUser.role === 'admin') {
      isScanningLocked = true;
      showBanner('⚠ Admin accounts cannot accept payment vouchers.', 'danger', 2500);
      return;
    }

    let v;
    try {
      v = JSON.parse(text);
    } catch (_) {
      isScanningLocked = true;
      showBanner('⚠ MALFORMED QR VOUCHER PAYLOAD', 'danger', 2000);
      return;
    }

    if (!v || typeof v !== 'object' || Array.isArray(v)) {
      isScanningLocked = true;
      showBanner('⚠ MALFORMED QR VOUCHER PAYLOAD', 'danger', 2000);
      return;
    }

    const allowedKeys = new Set([
      'v', 'type', 'payer', 'payee', 'amt', 'n', 't', 'voucher_t', 'exp',
      'pub', 'merchant_pub', 'sig', 'devId', 'tx_id', 'txId',
    ]);
    if (Object.keys(v).some((k) => !allowedKeys.has(k))) {
      isScanningLocked = true;
      showBanner('⚠ UNEXPECTED QR PAYLOAD FIELDS', 'danger', 2200);
      return;
    }

    // Branch A: Payer scanning a Merchant Signed Receipt QR
    if (v.type === 'receipt') {
      await handleScannedReceipt(v);
      return;
    }

    // Branch B: Merchant scanning a Payment Voucher QR (supports v1 and MC-2 v2)
    const isV2 = v.v === '2';
    if (
      (v.v !== '1' && !isV2) ||
      !isSafeVpa(v.payer) ||
      !isSafeVpa(v.payee) ||
      !Number.isSafeInteger(v.amt) ||
      v.amt <= 0 ||
      v.amt > 1000000 ||
      !Number.isSafeInteger(v.n) ||
      v.n <= 0 ||
      !Number.isSafeInteger(v.t) ||
      v.t <= 0 ||
      (isV2 && (!Number.isSafeInteger(v.exp) || v.exp <= v.t || v.exp > v.t + 3600)) ||
      !isCanonicalBase64Bytes(v.pub, 32) ||
      !isCanonicalBase64Bytes(v.sig, 64)
    ) {
      isScanningLocked = true;
      showBanner('⚠ INVALID OR MALFORMED VOUCHER FIELDS', 'danger', 2200);
      return;
    }

    const voucherCap = currentUser.per_voucher_cap || OFFLINE_PER_VOUCHER_CAP_DEFAULT;
    if (isV2 && v.amt > voucherCap) {
      isScanningLocked = true;
      showBanner(`⚠ EXCEEDS OFFLINE PER-VOUCHER LIMIT (₹${voucherCap.toLocaleString('en-IN')})`, 'danger', 2500);
      return;
    }

    const myVpaNorm = currentUser.vpa.trim().toLowerCase();
    const payerNorm = v.payer.trim().toLowerCase();
    const payeeNorm = v.payee.trim().toLowerCase();

    // Strict recipient verification before recording or accepting offline
    if (payeeNorm !== myVpaNorm) {
      isScanningLocked = true;
      showBanner(`⚠ WRONG RECIPIENT: Voucher addressed to ${v.payee}, signed in as ${currentUser.vpa}`, 'danger', 2800);
      return;
    }
    if (payerNorm === myVpaNorm) {
      isScanningLocked = true;
      showBanner('⚠ SELF-PAYMENT VOUCHER REJECTED', 'danger', 2500);
      return;
    }

    // Timestamp & v2 expiry check (matches server +300s clock-skew tolerance; v2 exp remains strictly enforced)
    const now = Math.floor(Date.now() / 1000);
    if (v.t > now + 300 || v.t < now - 600 || (isV2 && now > v.exp)) {
      isScanningLocked = true;
      showBanner(`⚠ EXPIRED OR FUTURE VOUCHER (t=${v.t})`, 'danger', 2500);
      return;
    }

    // Cryptographic Ed25519 signature verification
    const canonical = isV2
      ? `2|${v.payer}|${v.payee}|${v.amt}|${v.n}|${v.t}|${v.exp}`
      : `${v.payer}|${v.payee}|${v.amt}|${v.n}|${v.t}`;
    const isValid = nacl.sign.detached.verify(
      new TextEncoder().encode(canonical),
      b64ToUint8(v.sig),
      b64ToUint8(v.pub)
    );
    if (!isValid) {
      isScanningLocked = true;
      showBanner('⚠ FRAUD ATTEMPT: INVALID ED25519 SIGNATURE!', 'danger', 2500);
      return;
    }

    // Demo public-key binding check (strictly public keys, zero private seeds)
    const payerUname = payerNorm.split('@')[0];
    if (payerNorm === `${payerUname}@airupi` && ALLOWED_DEMO_PUBKEYS_B64[payerUname]) {
      if (v.pub !== ALLOWED_DEMO_PUBKEYS_B64[payerUname]) {
        isScanningLocked = true;
        showBanner(`⚠ KEY BINDING MISMATCH: Unauthorized public key for ${v.payer}`, 'danger', 2500);
        return;
      }
    }

    const computedTxId = await computeTxId(v);
    if ((v.tx_id && v.tx_id !== computedTxId) || (v.txId && v.txId !== computedTxId)) {
      isScanningLocked = true;
      showBanner('⚠ TRANSACTION IDENTIFIER MISMATCH', 'danger', 2500);
      return;
    }

    // Replay check (per-account persistent replay set + scoped merchant ledger)
    const nonceKey = txIdentity(v);
    const mLedger = getLocalLedger('merchant');
    if (knownNonces.has(nonceKey) || mLedger.some((tx) => txIdentity(tx) === nonceKey)) {
      isScanningLocked = true;
      if (navigator.vibrate) navigator.vibrate([100, 50, 100]);
      showBanner(`⚠ DOUBLE-SPEND BLOCKED! (Nonce #${v.n} already verified)`, 'danger', 2500);
      return;
    }

    // Lock and persist receipt atomically BEFORE showing acceptance UI
    isScanningLocked = true;
    const scanOwnerVpa = myVpaNorm;
    const scanGen = sessionGeneration;

    const cleanRecord = {
      v: isV2 ? '2' : '1',
      payer: v.payer,
      payee: v.payee,
      amt: v.amt,
      n: v.n,
      t: v.t,
      ...(isV2 ? { exp: v.exp } : {}),
      pub: v.pub,
      sig: v.sig,
      tx_id: computedTxId,
      targetDeviceId: CURRENT_DEVICE_ID,
      synced: false,
      state: isV2 ? 'MERCHANT_ACCEPTED' : 'VERIFIED_OFFLINE',
      status: 'verified offline',
      syncStatus: 'verified offline',
    };

    let signedReceipt = null;
    if (isV2 && sessionAesKey) {
      let mPair = null;
      try {
        const mEnv = await loadKeyEnvelope(currentUser.username);
        if (mEnv) {
          mPair = await unsealPairWithAesKey(mEnv, sessionAesKey, currentUser.pub_key);
          signedReceipt = signMerchantReceiptWithPair(cleanRecord, mPair);
          cleanRecord.receipt = signedReceipt;
          cleanRecord.state = 'RECEIPT_ISSUED';
          cleanRecord.status = 'receipt_issued';
          cleanRecord.syncStatus = 'receipt_issued';
        }
      } catch (_) {
        signedReceipt = null;
      } finally {
        if (mPair && mPair.secretKey) mPair.secretKey.fill(0);
      }
    }

    const nextMerchantLedger = [cleanRecord, ...mLedger];
    knownNonces.add(nonceKey);
    await persistLedgerDurable('merchant', nextMerchantLedger);
    await persistNoncesDurable();

    if (scanGen !== sessionGeneration || !currentUser || currentUser.vpa.toLowerCase() !== scanOwnerVpa) {
      return;
    }

    banner?.classList.add('hidden');
    playSuccessChime();
    if (navigator.vibrate) navigator.vibrate(200);

    const recWrap = document.getElementById('merchantReceiptQrWrap');
    const unlockWrap = document.getElementById('receiptUnlockWrap');
    if (signedReceipt) {
      pendingReceiptVoucher = null;
      renderReceiptQrInModal(signedReceipt);
    } else if (isV2) {
      pendingReceiptVoucher = cleanRecord;
      if (recWrap) recWrap.classList.add('hidden');
      if (unlockWrap) unlockWrap.classList.remove('hidden');
    } else {
      pendingReceiptVoucher = null;
      if (recWrap) recWrap.classList.add('hidden');
      if (unlockWrap) unlockWrap.classList.add('hidden');
    }

    void triggerAutoSync('merchant');
    renderHomeActivity();
    void refreshUserBalances();

    setText('modalAmount', v.amt.toLocaleString('en-IN'));
    setText('modalPayer', v.payer);
    setText('modalNonce', '#' + v.n);
    setText('modalTime', new Date(v.t * 1000).toLocaleTimeString());

    document.getElementById('successModal')?.classList.remove('hidden');
    const nextBtn = document.getElementById('modalNextBtn');
    if (nextBtn) {
      nextBtn.disabled = true;
      nextBtn.textContent = 'VERIFYING (3s)...';
      let countdown = 3;
      clearInterval(modalCountdownTimer);
      modalCountdownTimer = setInterval(() => {
        countdown -= 1;
        if (countdown > 0) {
          nextBtn.textContent = `READY IN (${countdown}s)...`;
        } else {
          clearInterval(modalCountdownTimer);
          nextBtn.disabled = false;
          nextBtn.textContent = 'SCAN NEXT';
        }
      }, 1000);
    }
  }

  function dismissSuccessAndResume() {
    document.getElementById('successModal')?.classList.add('hidden');
    setTimeout(() => {
      isScanningLocked = false;
    }, 1200);
  }

  // -------------------------------------------------------------------------
  // 12. Safe DOM Ledger & History Rendering
  // -------------------------------------------------------------------------
  function getTxDirection(tx) {
    const myVpa = (currentUser && currentUser.vpa ? currentUser.vpa : '').trim().toLowerCase();
    const payerVpa = (tx.payer || '').trim().toLowerCase();
    const payeeVpa = (tx.payee || '').trim().toLowerCase();
    return {
      isOutgoing: Boolean(myVpa && payerVpa === myVpa),
      isIncoming: Boolean(myVpa && payeeVpa === myVpa),
    };
  }

  function makeStatusPill(status) {
    const st = String(status || 'pending').toLowerCase();
    const styles = {
      conflict: { text: 'Rejected — Conflict ⚠', color: 'var(--danger)', borderColor: 'var(--danger)', background: 'var(--danger-bg)' },
      double_spend: { text: 'Rejected — Conflict ⚠', color: 'var(--danger)', borderColor: 'var(--danger)', background: 'var(--danger-bg)' },
      expired: { text: 'Expired ⏱', color: 'var(--danger)', borderColor: 'var(--danger)', background: 'var(--danger-bg)' },
      cancelled: { text: 'Cancelled ✕', color: 'var(--mu)', borderColor: 'var(--ln)', background: 'rgba(148, 163, 184, 0.12)' },
      failed_insufficient_funds: { text: 'Rejected — Insufficient Funds ✕', color: 'var(--danger)', borderColor: 'var(--danger)', background: 'var(--danger-bg)' },
      rejected: { text: 'Rejected ✕', color: 'var(--danger)', borderColor: 'var(--danger)', background: 'var(--danger-bg)' },
      rejected_insufficient_funds: { text: 'Rejected — Insufficient Funds ✕', color: 'var(--danger)', borderColor: 'var(--danger)', background: 'var(--danger-bg)' },
      rejected_superseded: { text: 'Rejected (Superseded) ✕', color: 'var(--danger)', borderColor: 'var(--danger)', background: 'var(--danger-bg)' },
      settled: { text: 'Bank Settled ✓', color: 'var(--ok)', borderColor: 'var(--ok)', background: 'rgba(52, 211, 153, 0.12)', fontWeight: '800' },
      reconciled: { text: 'Uploaded — Awaiting Bank ⏳', color: 'var(--ac)', borderColor: 'var(--ac)', background: 'rgba(99, 102, 241, 0.12)' },
      'verified offline': { text: 'Offline — Pending ⏳', color: 'var(--warn)', borderColor: 'var(--warn)', background: 'rgba(245, 158, 11, 0.12)' },
      receipt_issued: { text: 'Offline — Pending ⏳', color: 'var(--warn)', borderColor: 'var(--warn)', background: 'rgba(245, 158, 11, 0.12)' },
      pending_settlement: { text: 'Offline — Pending ⏳', color: 'var(--warn)', borderColor: 'var(--warn)', background: 'rgba(245, 158, 11, 0.12)' },
      awaiting_payer: { text: 'Uploaded — Awaiting Bank ⏳', color: 'var(--warn)', borderColor: 'var(--warn)', background: 'rgba(245, 158, 11, 0.12)' },
      missing_payer: { text: 'Uploaded — Awaiting Bank ⏳', color: 'var(--warn)', borderColor: 'var(--warn)', background: 'rgba(245, 158, 11, 0.12)' },
      awaiting_recipient: { text: 'Uploaded — Awaiting Bank ⏳', color: 'var(--warn)', borderColor: 'var(--warn)', background: 'rgba(245, 158, 11, 0.12)' },
    };
    const cfg = styles[st] || {
      text: 'Offline — Pending ⏳',
      color: 'var(--warn)',
      borderColor: 'var(--warn)',
      background: 'rgba(245, 158, 11, 0.12)',
    };
    return el('span', {
      className: 'pill btn-sm',
      text: cfg.text,
      style: {
        color: cfg.color,
        borderColor: cfg.borderColor,
        background: cfg.background,
        ...(cfg.fontWeight ? { fontWeight: cfg.fontWeight } : {}),
      },
    });
  }

  function renderTxRow(tx) {
    const { isOutgoing, isIncoming } = getTxDirection(tx);
    let sign = '';
    let color = 'var(--mu)';
    let counterparty = `${tx.payer || 'sender'} → ${tx.payee || 'receiver'}`;
    if (isOutgoing) {
      sign = '−';
      color = 'var(--danger)';
      counterparty = `To ${tx.payee || 'payee@airupi'}`;
    } else if (isIncoming) {
      sign = '+';
      color = 'var(--ok)';
      counterparty = `From ${tx.payer || 'payer@airupi'}`;
    }

    const amt = (tx.amt || tx.amount || 0).toLocaleString('en-IN');
    const ts = new Date((tx.t || tx.timestamp || Date.now() / 1000) * 1000).toLocaleTimeString();
    const stLower = String(tx.status || tx.syncStatus || 'pending').toLowerCase();
    const actionNodes = [];
    if (isIncoming && tx.v === '2' && tx.receipt) {
      actionNodes.push(el('button', {
        type: 'button',
        className: 'pill btn-sm',
        text: 'Show Receipt QR',
        style: { marginTop: '4px', color: 'var(--ok)', borderColor: 'var(--ok)', fontSize: '10px', cursor: 'pointer' },
        onClick: () => openMerchantReceiptModal(tx),
      }));
    } else if (isIncoming && tx.hasLocalMerchantCopy && tx.v === '2' && !tx.receipt && !TERMINAL_STATES.has(stLower)) {
      actionNodes.push(el('button', {
        type: 'button',
        className: 'pill btn-sm',
        text: 'Sign Receipt QR',
        style: { marginTop: '4px', color: 'var(--warn)', borderColor: 'var(--warn)', fontSize: '10px', cursor: 'pointer' },
        onClick: () => openMerchantReceiptModal(tx),
      }));
    } else if (isIncoming && !tx.hasLocalMerchantCopy && !tx.receipt && stLower === 'awaiting_recipient') {
      actionNodes.push(el('button', {
        type: 'button',
        className: 'pill btn-sm',
        text: 'Scan Voucher QR',
        style: { marginTop: '4px', color: 'var(--ac)', borderColor: 'var(--ac)', fontSize: '10px', cursor: 'pointer' },
        onClick: () => {
          isScanningLocked = false;
          navGo('scan');
          if (!scannerStream) void toggleScanner();
        },
      }));
    }

    return el('li', { className: 'tx-row' }, [
      el('div', { style: { minWidth: '0', flex: '1' } }, [
        el('b', {
          text: counterparty,
          style: { display: 'block', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', fontSize: '13px' },
        }),
        el('small', {
          className: 'mono',
          text: `Nonce #${tx.n || tx.nonce || '--'} · ${ts}`,
          style: { color: 'var(--mu)', fontSize: '11px' },
        }),
      ]),
      el('div', { style: { textAlign: 'right', flexShrink: '0' } }, [
        el('b', { className: 'mono', text: `${sign}₹${amt}`, style: { color, fontSize: '15px' } }),
        el('br'),
        makeStatusPill(tx.status || tx.syncStatus || 'pending'),
        ...(actionNodes.length ? [el('br'), ...actionNodes] : []),
      ]),
    ]);
  }

  function getMergedTransactions() {
    const myVpa = (currentUser && currentUser.vpa ? currentUser.vpa : '').trim().toLowerCase();
    const txMap = new Map();
    const mLedger = getLocalLedger('merchant');
    const mIds = new Set(mLedger.map(txIdentity));

    for (const tx of [...getLocalLedger('payer'), ...mLedger]) {
      const payer = (tx.payer || '').trim().toLowerCase();
      const payee = (tx.payee || '').trim().toLowerCase();
      if (myVpa && (payer === myVpa || payee === myVpa)) {
        const idKey = txIdentity(tx);
        txMap.set(idKey, { ...tx, hasLocalMerchantCopy: mIds.has(idKey) });
      }
    }

    for (const stx of serverTxList) {
      const payer = (stx.payer || '').trim().toLowerCase();
      const payee = (stx.payee || '').trim().toLowerCase();
      if (!myVpa || (payer !== myVpa && payee !== myVpa)) continue;
      const idKey = txIdentity(stx);
      if (txMap.has(idKey)) {
        const item = txMap.get(idKey);
        const localSt = String(item.status || item.syncStatus || '').toLowerCase();
        const serverSt = String(stx.status || '').toLowerCase();
        if (TERMINAL_STATES.has(serverSt)) {
          item.status = stx.status;
        } else if (TERMINAL_STATES.has(localSt)) {
          // Keep confirmed terminal status against stale serverTxList entries
        } else if (item.v === '2' && item.receipt) {
          // Keep pending_settlement visible until bank confirms terminal outcome
          item.status = localSt === 'receipt_issued' ? 'receipt_issued' : 'pending_settlement';
        } else {
          item.status = stx.status;
        }
      } else {
        txMap.set(idKey, {
          ...stx,
          amt: stx.amount,
          n: stx.nonce,
          t: stx.timestamp,
          pub: stx.pub_key,
        });
      }
    }
    return Array.from(txMap.values()).sort((a, b) => (b.t || b.timestamp) - (a.t || a.timestamp));
  }

  function makeSignedOutPrompt(promptText) {
    return el('li', { style: { textAlign: 'center', padding: '20px 12px', color: 'var(--mu)' } }, [
      el('p', { text: promptText, style: { marginBottom: '8px', fontSize: '13px' } }),
      el('button', {
        type: 'button',
        className: 'btn btn-sm',
        text: 'Sign In / Register',
        onClick: () => {
          toggleAccountModal(true);
          switchAuthTab('login');
        },
      }),
    ]);
  }

  function renderHomeActivity() {
    const listEl = document.getElementById('homeTxList');
    if (!listEl) return;
    if (!currentUser) {
      listEl.replaceChildren(makeSignedOutPrompt('Please sign in to view your recent activity.'));
      return;
    }
    const combined = getMergedTransactions().slice(0, 4);
    if (combined.length === 0) {
      listEl.replaceChildren(el('li', {}, el('small', { text: 'No transactions recorded yet' })));
      return;
    }
    listEl.replaceChildren(...combined.map((tx) => renderTxRow(tx)));
  }

  function setHistFilter(f) {
    histFilter = f;
    document.getElementById('hfAll')?.classList.toggle('on', f === 'a');
    document.getElementById('hfSent')?.classList.toggle('on', f === 's');
    document.getElementById('hfRecv')?.classList.toggle('on', f === 'r');
    document.getElementById('hfSettled')?.classList.toggle('on', f === 'settled');
    renderFullLedger();
  }

  function renderFullLedger() {
    const listEl = document.getElementById('fullLedgerList');
    if (!listEl) return;
    if (!currentUser) {
      listEl.replaceChildren(makeSignedOutPrompt('Please sign in to view your transaction ledger.'));
      return;
    }
    let all = getMergedTransactions();
    if (histFilter === 's') all = all.filter((x) => getTxDirection(x).isOutgoing);
    if (histFilter === 'r') all = all.filter((x) => getTxDirection(x).isIncoming);
    if (histFilter === 'settled') all = all.filter((x) => (x.status || x.syncStatus || '').toLowerCase() === 'settled');

    if (all.length === 0) {
      listEl.replaceChildren(el('li', {}, el('small', { text: 'No records matching filter' })));
      return;
    }
    listEl.replaceChildren(...all.map((tx) => renderTxRow(tx)));
  }

  // -------------------------------------------------------------------------
  // 13. Background Auto-Sync Engine (Idempotent, Bounded, Session-Scoped)
  // -------------------------------------------------------------------------
  async function submitSettlementPackagesForRole(role) {
    if (!navigator.onLine || !currentUser || currentUser.role === 'admin') return;
    if (syncBusy.pkg) {
      pendingPkgRetry[role] = true;
      return;
    }
    if (Date.now() < syncRetryAfter.pkg) return;
    const gen = sessionGeneration;
    const myVpa = (currentUser.vpa || '').toLowerCase();
    // Always submit any non-terminal v2 voucher carrying a signed receipt, even if tx.synced was set before receipt arrived
    const ready = getLocalLedger(role).filter((tx) => {
      if (tx.v !== '2' || !tx.receipt) return false;
      const st = (tx.status || tx.syncStatus || '').toLowerCase();
      if (TERMINAL_STATES.has(st)) return false;
      const party = (role === 'payer' ? tx.payer : tx.payee) || '';
      return party.toLowerCase() === myVpa;
    });
    if (ready.length === 0) return;

    syncBusy.pkg = true;
    try {
      let changed = false;
      let latestBal = null;
      for (const tx of ready) {
        const targetId = txIdentity(tx);
        let csrfRetried = false;
        let res = null;
        let data = {};
        while (true) {
          const timeoutController = new AbortController();
          const onSessionAbort = () => timeoutController.abort();
          sessionAbortController.signal.addEventListener('abort', onSessionAbort, { once: true });
          const timeoutId = setTimeout(() => timeoutController.abort(), 8000);
          try {
            res = await apiFetch('/api/settlement/submit', {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({
                deviceId: CURRENT_DEVICE_ID,
                voucher: toCanonicalVoucher(tx),
                receipt: tx.receipt,
              }),
              signal: timeoutController.signal,
            });
            data = await res.json().catch(() => ({}));
          } finally {
            clearTimeout(timeoutId);
            sessionAbortController.signal.removeEventListener('abort', onSessionAbort);
          }
          if (gen !== sessionGeneration || !currentUser || currentUser.vpa.toLowerCase() !== myVpa) return;
          if (res.status === 403 && !csrfRetried && String(data.error || '').toLowerCase().includes('csrf')) {
            csrfRetried = true;
            try {
              const meRes = await fetch('/api/auth/me', { signal: sessionAbortController.signal });
              if (meRes.ok) {
                const meData = await meRes.json().catch(() => ({}));
                if (meData.csrf_token) csrfToken = meData.csrf_token;
                continue;
              }
            } catch (_) {}
          }
          break;
        }
        const rawSt = String(data.status || '').toUpperCase();
        // Always update the fresh ledger snapshot so concurrent receipt scans / mints are never overwritten
        if (res.ok && rawSt === 'SETTLED') {
          const fresh = getLocalLedger(role).map((item) => txIdentity(item) === targetId
            ? { ...item, synced: true, status: 'settled', syncStatus: 'settled', state: 'SETTLED' }
            : item);
          await persistLedgerDurable(role, fresh);
          if (typeof data.balance === 'number') latestBal = data.balance;
          changed = true;
          if (role === 'payer') await persistPendingLockDurable(myVpa, null);
        } else if (res.status === 409 && ['DOUBLE_SPEND', 'EXPIRED', 'CANCELLED', 'REJECTED'].includes(rawSt)) {
          const mapped = rawSt === 'DOUBLE_SPEND' ? 'double_spend'
            : rawSt === 'EXPIRED' ? 'expired'
            : rawSt === 'CANCELLED' ? 'cancelled'
            : (data.reason_code === 'INSUFFICIENT' ? 'failed_insufficient_funds' : 'rejected');
          const fresh = getLocalLedger(role).map((item) => txIdentity(item) === targetId
            ? { ...item, synced: true, status: mapped, syncStatus: mapped, state: rawSt, reason: data.error || '' }
            : item);
          await persistLedgerDurable(role, fresh);
          changed = true;
          if (role === 'payer') await persistPendingLockDurable(myVpa, null);
        } else if (res.status === 400 && rawSt === 'REJECTED') {
          const fresh = getLocalLedger(role).map((item) => txIdentity(item) === targetId
            ? { ...item, synced: true, status: 'rejected', syncStatus: 'rejected', state: 'REJECTED', reason: data.error || '' }
            : item);
          await persistLedgerDurable(role, fresh);
          changed = true;
          if (role === 'payer') await persistPendingLockDurable(myVpa, null);
          showBanner(`⚠ Settlement rejected: ${data.error || 'Invalid voucher or receipt package.'}`, 'danger', 4000);
        } else if (res.status === 401 || res.status === 403 || res.status === 409 || res.status === 429 || res.status >= 500) {
          syncRetryAfter.pkg = Date.now() + 10000;
          if (res.status === 401 || res.status === 403) {
            showBanner(`⚠ Settlement pending: ${data.error || 'Please sign in again to complete bank settlement.'}`, 'warn', 4000);
          }
        }
      }
      if (changed) {
        if (typeof latestBal === 'number') {
          currentUser.balance = latestBal;
          localStorage.setItem('airupi_auth_user', JSON.stringify(sanitizeUserForStorage(currentUser)));
        }
        renderBalance();
        renderSendLockState();
        renderHomeActivity();
        if (currentActiveView === 'hist') renderFullLedger();
        if (currentActiveView === 'receive') updateReceiveQrDisplay();
        void refreshUserBalances();
      }
    } catch (_) {
      updateNetworkBadge(false);
      syncRetryAfter.pkg = Date.now() + 10000;
    } finally {
      syncBusy.pkg = false;
      const nextRole = pendingPkgRetry.payer ? 'payer' : (pendingPkgRetry.merchant ? 'merchant' : null);
      if (nextRole) {
        pendingPkgRetry[nextRole] = false;
        if (navigator.onLine && currentUser && Date.now() >= syncRetryAfter.pkg) {
          void submitSettlementPackagesForRole(nextRole);
        }
      }
    }
  }

  async function triggerAutoSync(role) {
    if (!navigator.onLine) {
      updateNetworkBadge(false);
      return;
    }
    if (!currentUser || currentUser.role === 'admin') return;
    await submitSettlementPackagesForRole(role);
    if (syncBusy[role] || Date.now() < syncRetryAfter[role]) return;

    const gen = sessionGeneration;
    const myVpa = (currentUser.vpa || '').toLowerCase();
    const ledger = getLocalLedger(role);
    const unsynced = ledger
      .filter((tx) => {
        if (tx.synced) return false;
        if (tx.v === '2' && tx.receipt) return false;
        const st = (tx.status || tx.syncStatus || '').toLowerCase();
        if (TERMINAL_STATES.has(st)) return false;
        const party = (role === 'payer' ? tx.payer : tx.payee) || '';
        return party.toLowerCase() === myVpa;
      })
      .slice(0, 100);

    if (unsynced.length === 0) {
      updateNetworkBadge(true);
      return;
    }

    const endpoint = role === 'payer' ? '/api/sync/payer' : '/api/sync/merchant';
    syncBusy[role] = true;
    const timeoutController = new AbortController();
    const onSessionAbort = () => timeoutController.abort();
    sessionAbortController.signal.addEventListener('abort', onSessionAbort, { once: true });
    const timeoutId = setTimeout(() => timeoutController.abort(), 5000);

    try {
      const res = await apiFetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: CURRENT_DEVICE_ID, records: unsynced }),
        signal: timeoutController.signal,
      });
      if (gen !== sessionGeneration || !currentUser || currentUser.vpa.toLowerCase() !== myVpa) return;

      if (res.ok) {
        const data = await res.json();
        if (gen !== sessionGeneration || !currentUser || currentUser.vpa.toLowerCase() !== myVpa) return;
        if (data && Array.isArray(data.results)) {
          const resultMap = new Map(data.results.map((r) => [r.identity, r]));
          const updated = getLocalLedger(role).map((tx) => {
            const rec = resultMap.get(txIdentity(tx));
            if (!rec) return tx;
            const st = rec.status;
            const settSt = rec.settlement_status ? String(rec.settlement_status).toLowerCase() : null;
            const localSt = String(tx.status || tx.syncStatus || '').toLowerCase();
            if (localSt === 'settled') return tx;
            const isTerminalRej = st === 'rejected' || st === 'conflict' || (settSt && TERMINAL_STATES.has(settSt));
            if (TERMINAL_STATES.has(localSt) && !isTerminalRej) return tx;
            // Never let a voucher-only sync response downgrade a receipted v2 package awaiting settlement
            if (tx.v === '2' && tx.receipt && !isTerminalRej) {
              return { ...tx, synced: false, reason: rec.settlement_reason || rec.reason || tx.reason };
            }
            let effectiveStatus = st === 'received' || st === 'already_received'
              ? (settSt && TERMINAL_STATES.has(settSt)
                  ? settSt
                  : (role === 'payer' ? 'awaiting_recipient' : 'awaiting_payer'))
              : st;
            const isAccepted = st === 'received' || st === 'already_received';
            return {
              ...tx,
              synced: isAccepted || isTerminalRej,
              status: effectiveStatus,
              syncStatus: effectiveStatus,
              reason: rec.settlement_reason || rec.reason || tx.reason,
            };
          });
          await persistLedgerDurable(role, updated);

          if (role === 'payer') {
            const lock = getActivePendingPayment();
            if (lock) {
              const lockRec = resultMap.get(lockIdentity(lock));
              if (lockRec) {
                const settSt = lockRec.settlement_status ? String(lockRec.settlement_status).toLowerCase() : '';
                if (lockRec.status === 'rejected' || lockRec.status === 'conflict' || TERMINAL_STATES.has(settSt)) {
                  await persistPendingLockDurable(myVpa, null);
                } else if (lockRec.status === 'received' || lockRec.status === 'already_received') {
                  await persistPendingLockDurable(myVpa, { ...lock, source: 'server' });
                }
              }
            }
          }

          renderBalance();
          renderSendLockState();
          renderHomeActivity();
          if (currentActiveView === 'hist') renderFullLedger();
          updateNetworkBadge(true);
          void refreshUserBalances();
        }
      } else if (res.status >= 400) {
        syncRetryAfter[role] = Date.now() + 15000;
      }
    } catch (_) {
      updateNetworkBadge(false);
      syncRetryAfter[role] = Date.now() + 15000;
    } finally {
      clearTimeout(timeoutId);
      sessionAbortController.signal.removeEventListener('abort', onSessionAbort);
      syncBusy[role] = false;
    }
  }

  function updateNetworkBadge(isOnline) {
    const badge = document.getElementById('netPill');
    if (!badge) return;
    badge.replaceChildren(
      document.createTextNode('● '),
      el('span', { className: 'net-text', text: isOnline ? 'Online' : 'Offline' })
    );
    badge.style.color = isOnline ? 'var(--ok)' : 'var(--danger)';
    badge.style.borderColor = isOnline ? 'var(--ok)' : 'var(--danger)';
  }

  // -------------------------------------------------------------------------
  // 14. Admin Console Engine (Safe DOM Construction)
  // -------------------------------------------------------------------------
  async function refreshAdminData() {
    if (!currentUser || currentUser.role !== 'admin') return;
    const gen = sessionGeneration;
    const signal = sessionAbortController.signal;
    try {
      const [uRes, aRes, rRes] = await Promise.all([
        fetch('/api/admin/users', { signal }),
        fetch('/api/admin/audit', { signal }),
        fetch('/api/reconciliation', { signal }),
      ]);
      if (gen !== sessionGeneration || !currentUser || currentUser.role !== 'admin') return;

      const uTbody = document.querySelector('#adminUsersTable tbody');
      if (uRes.ok && uTbody) {
        const uData = await uRes.json();
        setText('adminCountUsers', uData.users.length);
        const rows = uData.users.map((u) =>
          el('tr', { className: 'mono' }, [
            el('td', {}, [el('b', { text: u.username }), el('br'), el('small', { text: u.name })]),
            el('td', {}, el('span', { className: 'pill btn-sm', text: u.role })),
            el('td', { text: u.vpa }),
            el('td', {}, el('b', { text: '₹' + (u.balance || 0).toLocaleString('en-IN') })),
            el('td', {}, el('small', { text: String(u.pub_key || '').substring(0, 16) + '...' })),
            el('td', {}, u.is_flagged
              ? el('span', { className: 'pill btn-sm', text: 'FLAGGED', style: { color: 'var(--danger)', borderColor: 'var(--danger)' } })
              : el('small', { text: 'OK', style: { color: 'var(--ok)' } })),
          ])
        );
        uTbody.replaceChildren(...rows);
      } else if (uRes.status === 403 && uTbody) {
        uTbody.replaceChildren(
          el('tr', {}, el('td', {
            attrs: { colspan: '6' },
            text: '🔒 Admin role required.',
            style: { color: 'var(--warn)', textAlign: 'center' },
          }))
        );
      }

      const rTbody = document.querySelector('#adminReconTable tbody');
      if (rRes.ok && rTbody) {
        const rData = await rRes.json();
        const results = rData.results || [];
        setText('adminCountConflicts', results.filter((r) => r.status === 'conflict').length);
        setText('adminCountPayer', results.filter((r) => r.status !== 'missing_payer').length);
        setText('adminCountMerchant', results.filter((r) => r.status !== 'missing_merchant').length);
        const rows = results.map((r) => {
          const stColor = r.status === 'reconciled' ? 'var(--ok)' : r.status === 'conflict' ? 'var(--danger)' : 'var(--warn)';
          return el('tr', { className: 'mono' }, [
            el('td', {}, el('small', { text: String(r.identity || '').substring(0, 20) + '...' })),
            el('td', {}, el('b', { text: String(r.status || '').toUpperCase(), style: { color: stColor } })),
            el('td', { text: r.status === 'missing_payer' ? '❌' : '✓ Observed' }),
            el('td', { text: r.status === 'missing_merchant' ? '❌' : '✓ Observed' }),
          ]);
        });
        rTbody.replaceChildren(...rows);
      }

      const aTbody = document.querySelector('#adminAuditTable tbody');
      if (aRes.ok && aTbody) {
        const aData = await aRes.json();
        const rows = (aData.audit_logs || []).map((l) =>
          el('tr', { className: 'mono' }, [
            el('td', {}, el('small', { text: new Date((l.timestamp || 0) * 1000).toLocaleTimeString() })),
            el('td', {}, el('b', { text: l.action })),
            el('td', { text: l.username || 'System' }),
            el('td', {}, el('small', { text: l.details })),
          ])
        );
        aTbody.replaceChildren(...rows);
      }
    } catch (_) {}
  }

  // -------------------------------------------------------------------------
  // 15. DOM Event Binding & App Initialization (Zero Inline Handlers)
  // -------------------------------------------------------------------------
  function bindEvents() {
    document.getElementById('userPill')?.addEventListener('click', () => toggleAccountModal(true));
    document.getElementById('themePill')?.addEventListener('click', () => {
      const next = document.documentElement.dataset.t === 'd' ? 'l' : 'd';
      document.documentElement.dataset.t = next;
      localStorage.setItem('airupi_theme', next);
    });

    document.getElementById('landingSignInBtn')?.addEventListener('click', () => {
      toggleAccountModal(true);
      switchAuthTab('login');
    });
    document.getElementById('landingRegisterBtn')?.addEventListener('click', () => {
      toggleAccountModal(true);
      switchAuthTab('register');
    });
    document.getElementById('btnToggleBalance')?.addEventListener('click', toggleBalanceVisibility);
    document.getElementById('btnViewAllHist')?.addEventListener('click', () => navGo('hist'));
    document.querySelectorAll('.qa button[data-go]').forEach((btn) => {
      btn.addEventListener('click', () => navGo(btn.dataset.go));
    });

    document.getElementById('pinBalanceForm')?.addEventListener('submit', (e) => void handlePinBalanceCheck(e));
    document.getElementById('btnRetryEnrollKey')?.addEventListener('click', () => void handleRetryEnrollKey());
    document.getElementById('btnVerifyMerchant')?.addEventListener('click', () => void verifyMerchantUpiId(false));
    document.getElementById('btnCancelReservation')?.addEventListener('click', () => void handleCancelReservation());
    document.getElementById('btnScanReceiptQr')?.addEventListener('click', () => {
      isScanningLocked = false;
      navGo('scan');
    });
    document.getElementById('btnSaveUpiPin')?.addEventListener('click', () => void handleSetUpiPin());
    document.getElementById('btnUnlockSignReceipt')?.addEventListener('click', () => void handleUnlockSignReceipt());
    document.getElementById('sendForm')?.addEventListener('submit', handleMintPayment);
    document.querySelectorAll('#recipientPillContainer button[data-vpa]').forEach((btn) => {
      btn.addEventListener('click', () => setSendRecipient(btn.dataset.vpa));
    });
    document.getElementById('sendRecipient')?.addEventListener('input', () => onSendInputChanged('payee'));
    document.getElementById('sendRecipient')?.addEventListener('change', () => onSendInputChanged('payee'));
    document.getElementById('sendAmount')?.addEventListener('input', () => onSendInputChanged('amount'));
    document.getElementById('sendAmount')?.addEventListener('change', () => onSendInputChanged('amount'));
    document.getElementById('sendUpiPin')?.addEventListener('input', () => onSendInputChanged('pin'));
    document.getElementById('sendUpiPin')?.addEventListener('change', () => onSendInputChanged('pin'));
    document.getElementById('sendKeyPassword')?.addEventListener('input', () => onSendInputChanged('pin'));
    document.querySelectorAll('button[data-amt-delta]').forEach((btn) => {
      btn.addEventListener('click', () => adjustAmount(parseInt(btn.dataset.amtDelta, 10)));
    });

    document.getElementById('btnReceiveOpenScan')?.addEventListener('click', () => {
      isScanningLocked = false;
      navGo('scan');
      if (!scannerStream) void toggleScanner();
    });
    document.getElementById('btnToggleCam')?.addEventListener('click', () => void toggleScanner());
    document.getElementById('btnSimulateScan')?.addEventListener('click', simulateScanLatestVoucher);
    document.getElementById('btnResetLocalView')?.addEventListener('click', clearCurrentRoleLedger);

    document.getElementById('hfAll')?.addEventListener('click', () => setHistFilter('a'));
    document.getElementById('hfSent')?.addEventListener('click', () => setHistFilter('s'));
    document.getElementById('hfRecv')?.addEventListener('click', () => setHistFilter('r'));
    document.getElementById('hfSettled')?.addEventListener('click', () => setHistFilter('settled'));

    document.getElementById('btnOpenAdminFromProfile')?.addEventListener('click', () => navGo('admin'));
    document.getElementById('profileSignInBtn')?.addEventListener('click', () => toggleAccountModal(true));
    document.getElementById('profileSignOutBtn')?.addEventListener('click', () => void handleSignOut());
    document.getElementById('btnAdminRefresh')?.addEventListener('click', () => void refreshAdminData());

    document.querySelectorAll('#bottomNav button[data-v]').forEach((btn) => {
      btn.addEventListener('click', () => navGo(btn.dataset.v));
    });

    document.getElementById('accountModal')?.addEventListener('click', (e) => {
      if (e.target === e.currentTarget) toggleAccountModal(false);
    });
    document.getElementById('closeAuthModalBtn')?.addEventListener('click', () => toggleAccountModal(false));
    document.getElementById('authTabBtnLogin')?.addEventListener('click', () => switchAuthTab('login'));
    document.getElementById('authTabBtnRegister')?.addEventListener('click', () => switchAuthTab('register'));
    document.getElementById('loginFormElement')?.addEventListener('submit', handleCustomLogin);
    document.getElementById('registerFormElement')?.addEventListener('submit', handleSignUp);
    document.getElementById('regUsername')?.addEventListener('input', (e) => updateRegVpaPreview(e.target.value));

    document.getElementById('successModal')?.addEventListener('click', (e) => {
      if (e.target === e.currentTarget) dismissSuccessAndResume();
    });
    document.getElementById('modalNextBtn')?.addEventListener('click', dismissSuccessAndResume);
  }

  async function init() {
    const savedTheme = localStorage.getItem('airupi_theme') || 'd';
    document.documentElement.dataset.t = savedTheme;

    bindEvents();
    if (currentUser) {
      await hydrateAccountScopedStorage(currentUser);
      await refreshSigningKeyStateFromStorage();
    }
    updateProfileUI();
    renderHomeActivity();
    updateNetworkBadge(navigator.onLine);
    await checkAuthSession();
    if (currentUser) await refreshSigningKeyStateFromStorage();
    global.__airupiReady = true;
    if (currentUser && navigator.onLine) {
      void recoverPendingTransactions();
    }

    global.addEventListener('online', () => {
      updateNetworkBadge(true);
      void recoverPendingTransactions();
    });
    global.addEventListener('offline', () => updateNetworkBadge(false));

    setInterval(() => {
      if (navigator.onLine && currentUser) {
        void triggerAutoSync('payer');
        void triggerAutoSync('merchant');
        void refreshUserBalances();
      }
    }, 5000);

    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('/sw.js')
        .then((reg) => console.log('[AirUPI] SW registered:', reg.scope))
        .catch((err) => console.warn('[AirUPI] SW registration failed:', err));
    }
  }

  // Expose strictly non-secret UI and verification APIs on window for navigation & Playwright tests
  Object.assign(global, {
    navGo,
    toggleAccountModal,
    switchAuthTab,
    toggleBalanceVisibility,
    hideWalletBalance,
    setSendRecipient,
    adjustAmount,
    clearCurrentRoleLedger,
    recoverPendingTransactions,
    setHistFilter,
    refreshAdminData,
    refreshUserBalances,
    triggerAutoSync,
    processScannedQr,
    simulateScanLatestVoucher,
    dismissSuccessAndResume,
    quickLogin,
    verifyMerchantUpiId,
    handlePinBalanceCheck,
    handleCancelReservation,
    handleRetryEnrollKey,
    getSigningKeyState: () => signingKeyState,
    getLatestMerchantReceipt: () => latestMerchantReceipt,
    getPendingOutgoingAmount,
    getSpendableBalance,
    getActivePendingPayment,
    toCanonicalVoucher,
    getLocalLedger,
    saveLocalLedger,
    txIdentity,
  });

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => void init());
  } else {
    void init();
  }
})(window);
