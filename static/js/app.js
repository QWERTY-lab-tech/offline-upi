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
  const IDB_NAME = 'airupi_secure_store';
  const IDB_VERSION = 2;

  const TERMINAL_STATES = new Set([
    'settled',
    'rejected',
    'rejected_insufficient_funds',
    'failed_insufficient_funds',
    'rejected_superseded',
    'conflict',
  ]);
  const PROTECTED_PENDING_STATES = new Set([
    'pending',
    'pending_lock',
    'verified offline',
    'received',
    'awaiting_recipient',
    'awaiting_payer',
    'reconciled',
    'failed_insufficient_funds',
    'rejected_insufficient_funds',
  ]);

  // Isolated in-memory session pipeline (never expose private seeds globally)
  let currentUser = safeJsonParse(localStorage.getItem('airupi_auth_user'), null);
  let sessionGeneration = 0;
  let balanceRefreshSeq = 0;
  let sessionAbortController = new AbortController();
  let balanceVisible = true;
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
  const syncBusy = { payer: false, merchant: false };
  const syncRetryAfter = { payer: 0, merchant: 0 };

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
    const payload = `${v.v}|${v.payer}|${v.payee}|${v.amt}|${v.n}|${v.t}|${v.pub}|${v.sig}`;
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
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => resolve(null);
      } catch (_) {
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
      localStorage.setItem(encryptedStorageKey(envelope.username), JSON.stringify(envelope));
    } else {
      localStorage.removeItem(encryptedStorageKey(envelope.username));
    }
  }

  async function loadKeyEnvelope(username) {
    const uname = String(username || '').toLowerCase();
    if (!uname) return null;
    const idbRec = await idbGet('keys', uname);
    if (idbRec) return idbRec;
    return safeJsonParse(localStorage.getItem(encryptedStorageKey(uname)), null);
  }

  async function syncAndSealUserKeyOnAuth(user, password, rawSeedBytesOpt = null) {
    const uname = (user.username || '').toLowerCase();
    let seed = rawSeedBytesOpt;
    let fromLegacy = false;

    const existingEnv = await loadKeyEnvelope(uname);
    if (existingEnv && existingEnv.pub_key === user.pub_key) {
      try {
        const pair = await unsealSeedEnvelope(existingEnv, password, user.pub_key);
        pair.secretKey.fill(0);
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
      return { status: existingEnv ? 'key_mismatch' : 'missing_device_key' };
    }

    try {
      const envelope = await sealSeedEnvelope(uname, user.pub_key, seed, password);
      // Verify decrypt round-trip BEFORE deleting any legacy backup
      const verifyPair = await unsealSeedEnvelope(envelope, password, user.pub_key);
      verifyPair.secretKey.fill(0);
      await storeKeyEnvelope(envelope);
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
    for (const tx of serverTxList || []) {
      if ((tx.payer || '').toLowerCase() !== myVpa) continue;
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
    const out = {
      v: v.v || '1',
      payer: v.payer,
      payee: v.payee,
      amt: v.amt !== undefined ? v.amt : v.amount,
      n: v.n !== undefined ? v.n : v.nonce,
      t: v.t !== undefined ? v.t : v.timestamp,
      pub: v.pub || v.pub_key,
      sig: v.sig || v.signature,
    };
    if (v.devId || v.device_id) out.devId = v.devId || v.device_id;
    if (v.tx_id || v.txId) out.tx_id = v.tx_id || v.txId;
    return out;
  }

  function renderSendLockState() {
    const banner = document.getElementById('sendPendingLockBanner');
    const bannerText = document.getElementById('sendPendingLockDetails');
    const btn = document.getElementById('btnMintVoucher');
    const qrContainer = document.getElementById('voucherQrContainer');
    const qrEl = document.getElementById('qrcode-display');
    const lock = getActivePendingPayment();

    if (btn && !mintBusy) {
      btn.disabled = Boolean(lock);
    }
    if (!lock) {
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
      bannerText.textContent =
        `Payment of ₹${(lock.amount || 0).toLocaleString('en-IN')} to ${lock.payee_vpa || 'recipient'} ` +
        `(Nonce #${lock.nonce}) is awaiting server SETTLED/REJECTED confirmation. ` +
        `Generating a new QR is locked (even across reloads or QR expiry) until server confirmation.`;
    }

    // Preserve active pending QR across reloads using strictly canonical QR fields
    const rawV = lock.voucher || getLocalLedger('payer').find((tx) => txIdentity(tx) === lockIdentity(lock));
    const v = toCanonicalVoucher(rawV);
    if (v && v.sig && qrEl && qrEl.childElementCount === 0 && typeof QRCode !== 'undefined') {
      latestMintedVoucher = v;
      clearChildren(qrEl);
      new QRCode(qrEl, {
        text: JSON.stringify(v),
        width: 220,
        height: 220,
        correctLevel: QRCode.CorrectLevel.M,
      });
      qrContainer?.classList.remove('hidden');
      setText('voucherDetailsPreview', `Payer: ${v.payer} | Nonce #${v.n} | ₹${v.amt} (Pending Lock)`);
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
        const mergedStatus = (prev.status === 'settled' || prev.syncStatus === 'settled')
          ? 'settled'
          : (item.status || prev.status);
        map.set(id, {
          ...prev,
          ...item,
          synced: Boolean(prev.synced || item.synced),
          status: mergedStatus,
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
    syncBusy.payer = false;
    syncBusy.merchant = false;
    syncRetryAfter.payer = 0;
    syncRetryAfter.merchant = 0;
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
    document.getElementById('voucherQrContainer')?.classList.add('hidden');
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
    const sendPin = document.getElementById('sendPin');
    if (sendPin) sendPin.value = '';
    document.getElementById('verdictBanner')?.classList.add('hidden');
    document.getElementById('successModal')?.classList.add('hidden');
  }

  function navGo(view) {
    if (view === 'qr') view = 'scan';
    if (view === 'admin' && (!currentUser || currentUser.role !== 'admin')) {
      showBanner('🔒 Access Denied: Administrator role required.', 'danger', 3000);
      view = 'home';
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

  function renderBalance() {
    const elBal = document.getElementById('heroBalance');
    const statAvail = document.getElementById('statAvailableBal');
    if (!elBal) return;
    if (!currentUser) {
      elBal.textContent = balanceVisible ? '₹0' : '₹ ••••••';
      if (statAvail) statAvail.textContent = balanceVisible ? '₹0' : '₹ ••••••';
      return;
    }
    const balStr = '₹' + (currentUser.balance || 0).toLocaleString('en-IN');
    const availStr = '₹' + getSpendableBalance().toLocaleString('en-IN');
    elBal.textContent = balanceVisible ? balStr : '₹ ••••••';
    if (statAvail) statAvail.textContent = balanceVisible ? availStr : '₹ ••••••';
    const sendAvail = document.getElementById('sendAvailableNotice');
    if (sendAvail) sendAvail.textContent = `Available: ${availStr}`;
  }

  function toggleBalanceVisibility() {
    balanceVisible = !balanceVisible;
    renderBalance();
  }

  function setText(id, val) {
    const node = document.getElementById(id);
    if (node) node.textContent = String(val);
  }

  function renderSignedOutUI() {
    setText('topUserName', 'Sign In');
    document.getElementById('signedOutLandingCard')?.classList.remove('hidden');
    setText('heroBalance', '₹0');
    setText('heroVpa', 'Not signed in');
    setText('walletRoleLabel', 'SIMULATED WALLET · ZERO-RF OPTICAL');
    setText('statAvailableBal', '₹0');
    setText('statPendingOut', '₹0');
    setText('statPendingIn', '₹0');
    document.getElementById('navAdminBtn')?.classList.add('hidden');

    setText('profileName', 'Guest (Signed Out)');
    setText('profileVpa', 'Not signed in');
    setText('profileRole', 'GUEST');
    setText('profileBalance', '₹0');
    setText('profileDeviceId', CURRENT_DEVICE_ID);
    setText('profilePubKey', '—');
    setText('profileAvatar', '👤');
    document.getElementById('adminAccessBtnWrap')?.classList.add('hidden');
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

    setText('sendAvailableNotice', 'Available: ₹0');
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
    setText('profileBalance', '₹' + (getSpendableBalance() || 0).toLocaleString('en-IN'));
    setText('profileDeviceId', CURRENT_DEVICE_ID);
    setText('profilePubKey', (currentUser.pub_key || '').substring(0, 24) + '...');
    setText('profileAvatar', (currentUser.name || currentUser.username)[0].toUpperCase());
    document.getElementById('adminAccessBtnWrap')?.classList.toggle('hidden', currentUser.role !== 'admin');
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

  async function finalizeAuthenticatedUser(userData, password, rawDemoSeedB64 = null, serverPendingLock = null) {
    resetSessionPipeline();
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
    const keyState = await syncAndSealUserKeyOnAuth(safeUser, password, seedBytes);
    await hydrateAccountScopedStorage(safeUser);
    if (serverPendingLock) {
      await persistPendingLockDurable(safeUser.vpa, { ...serverPendingLock, source: 'server' });
    }
    updateProfileUI();
    renderSendLockState();
    toggleAccountModal(false);
    if (keyState.status === 'missing_device_key' || keyState.status === 'key_mismatch') {
      showBanner('ℹ️ Signed in on a browser without your bound signing key (receive-only).', 'warn', 4500);
    }
    void triggerAutoSync('payer');
    void triggerAutoSync('merchant');
  }

  async function handleCustomLogin(e) {
    e.preventDefault();
    const u = document.getElementById('loginUsername').value.trim();
    const p = document.getElementById('loginPassword').value.trim();
    setText('loginErrorMsg', '');
    const gen = sessionGeneration;

    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: u, password: p }),
      });
      const data = await res.json();
      if (res.ok && data.user) {
        if (gen !== sessionGeneration) return;
        document.getElementById('loginPassword').value = '';
        await finalizeAuthenticatedUser(data.user, p, data.user.demo_seed || null, data.pending_lock || null);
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
    setText('regErrorMsg', '');

    if (username === 'admin') {
      setText('regErrorMsg', 'Username "admin" is reserved');
      return;
    }

    const keyPair = nacl.sign.keyPair();
    const pubB64 = uint8ToB64(keyPair.publicKey);
    const seedBytes = new Uint8Array(keyPair.secretKey.slice(0, 32));
    keyPair.secretKey.fill(0);

    try {
      const envelope = await sealSeedEnvelope(username, pubB64, seedBytes, password);
      const res = await fetch('/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, username, password, pub_key: pubB64 }),
      });
      const data = await res.json();
      if (res.ok && data.user) {
        await storeKeyEnvelope(envelope);
        document.getElementById('regPassword').value = '';
        await finalizeAuthenticatedUser(data.user, password, null);
        navGo('home');
      } else {
        setText('regErrorMsg', data.error || 'Registration failed');
      }
    } catch (_) {
      setText('regErrorMsg', 'Server unreachable (offline)');
    } finally {
      seedBytes.fill(0);
    }
  }

  async function handleSignOut() {
    try {
      await fetch('/api/auth/logout', { method: 'POST' });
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
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json();
      if (res.ok && data.user) {
        await finalizeAuthenticatedUser(data.user, password, data.user.demo_seed || null, data.pending_lock || null);
        navGo(currentUser.role === 'admin' ? 'admin' : 'home');
      }
    } catch (_) {}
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
        localStorage.setItem('airupi_auth_user', JSON.stringify(sanitizeUserForStorage(currentUser)));
      }

      const pLedger = getLocalLedger('payer');
      const mLedger = getLocalLedger('merchant');
      serverTxList = data.transactions || [];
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
        if (st && tx.status !== 'settled' && tx.status !== st) {
          tx.status = st;
          tx.syncStatus = st;
          if (st === 'settled' || st === 'reconciled' || st === 'awaiting_recipient' || TERMINAL_STATES.has(st)) {
            tx.synced = true;
          }
          pUpdated = true;
        }
      }
      if (pUpdated) await persistLedgerDurable('payer', pLedger);
      if (reqSeq !== balanceRefreshSeq || gen !== sessionGeneration || !currentUser || currentUser.vpa.toLowerCase() !== ownerVpa) return;

      let mUpdated = false;
      for (const tx of mLedger) {
        const st = serverStatusMap.get(txIdentity(tx));
        if (st && tx.status !== 'settled' && tx.status !== st) {
          tx.status = st;
          tx.syncStatus = st;
          if (st === 'settled' || st === 'reconciled' || st === 'awaiting_payer' || TERMINAL_STATES.has(st)) {
            tx.synced = true;
          }
          mUpdated = true;
        }
      }
      if (mUpdated) await persistLedgerDurable('merchant', mLedger);
      if (reqSeq !== balanceRefreshSeq || gen !== sessionGeneration || !currentUser || currentUser.vpa.toLowerCase() !== ownerVpa) return;

      // Authoritative reconciliation of single-pending-payment lock:
      // Never clear an unsynced local offline lock until server explicitly confirms SETTLED or REJECTED.
      if (data.pending_lock) {
        const existingLocal = (activePendingLock && lockIdentity(activePendingLock) === lockIdentity(data.pending_lock))
          ? activePendingLock.voucher
          : null;
        await persistPendingLockDurable(ownerVpa, { ...data.pending_lock, source: 'server', voucher: existingLocal });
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

      renderBalance();
      renderSendLockState();
      setText('statPendingOut', '₹' + pendingOut.toLocaleString('en-IN'));
      setText('statPendingIn', '₹' + pendingIn.toLocaleString('en-IN'));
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

  function validateSendForm(silent = false) {
    const msgEl = document.getElementById('sendResultMsg');
    const payeeEl = document.getElementById('sendRecipient');
    const amtEl = document.getElementById('sendAmount');
    const pinEl = document.getElementById('sendPin');

    const payee = payeeEl ? payeeEl.value.trim() : '';
    const rawAmt = amtEl ? amtEl.value.trim() : '';
    const pin = pinEl ? pinEl.value.trim() : '';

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
        msgEl.textContent = `🔒 Payment #${lock.nonce} (₹${lock.amount}) is still awaiting server SETTLED/REJECTED confirmation.`;
      }
      return { valid: false, reason: 'pending_payment_locked' };
    }
    if (!payee) {
      if (!silent && msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = '⚠ Recipient VPA is required.';
      }
      return { valid: false, reason: 'payee_required' };
    }
    if (!isSafeVpa(payee) || payee.toLowerCase() === currentUser.vpa.toLowerCase()) {
      if (!silent && msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = '⚠ Enter a valid recipient VPA different from your own.';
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
    if (numAmt > 1000000) {
      if (!silent && msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = '⚠ Amount exceeds maximum limit of ₹10,00,000.';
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

    if (!pin) {
      if (!silent && msgEl) {
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = '⚠ Signing password is required.';
      }
      return { valid: false, reason: 'pin_required' };
    }

    return { valid: true, payee, amount: numAmt, pin };
  }

  function onSendInputChanged(field) {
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
    } else if (field === 'pin' && (lastSendErrorReason === 'pin_required' || lastSendErrorReason === 'pin_incorrect')) {
      const pinVal = (document.getElementById('sendPin')?.value || '').trim();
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
    renderSendLockState();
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
      msgEl.textContent = '⏳ Signing voucher & acquiring single-pending lock...';
    }
    const pinInput = document.getElementById('sendPin');
    if (pinInput) pinInput.value = '';

    let unlockedPair = null;
    try {
      const envelope = await loadKeyEnvelope(ownerUser.username);
      if (!envelope) {
        const hasLegacy = Boolean(localStorage.getItem('airupi_privkey_' + ownerUser.username.toLowerCase()));
        lastSendErrorReason = 'pin_incorrect';
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = hasLegacy
          ? '⚠ Legacy wallet key found: sign in online once with your password to encrypt it before signing.'
          : '⚠ No bound signing key found on this device.';
        return;
      }

      try {
        unlockedPair = await unsealSeedEnvelope(envelope, check.pin, ownerUser.pub_key);
      } catch (_) {
        const nextThrottle = recordPinFailure(ownerUser.username);
        lastSendErrorReason = 'pin_incorrect';
        msgEl.style.color = 'var(--danger)';
        msgEl.textContent = nextThrottle.lockedUntil
          ? `⚠ Incorrect signing password. Signing paused for ${Math.ceil(PIN_LOCK_MS / 1000)}s.`
          : `⚠ Incorrect signing password (attempt ${nextThrottle.fails}/${MAX_PIN_FAILURES}).`;
        qrContainer?.classList.add('hidden');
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

      resetPinThrottle(ownerUser.username);
      lastSendErrorReason = null;

      const storedNonce = parseInt(localStorage.getItem('airupi_nonce_' + (ownerUser.username || '')) || '0', 10);
      const nextNonce = Math.max(currentNonce, storedNonce) + 1;
      const timestamp = Math.floor(Date.now() / 1000);
      const canonical = `${ownerUser.vpa}|${check.payee}|${check.amount}|${nextNonce}|${timestamp}`;
      const sigBytes = nacl.sign.detached(new TextEncoder().encode(canonical), unlockedPair.secretKey);

      const voucher = {
        v: '1',
        payer: ownerUser.vpa,
        payee: check.payee,
        amt: check.amount,
        n: nextNonce,
        t: timestamp,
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
        msgEl.textContent = `🔒 Active payment #${preCheckLock.nonce} is unresolved. Wait until server confirms SETTLED or REJECTED.`;
        renderSendLockState();
        return;
      }

      let serverLocked = false;
      let voucherSyncedOnLock = false;
      let lockVoucherStatus = 'pending';
      if (navigator.onLine) {
        try {
          const lockRes = await fetch('/api/payments/pending/lock', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ deviceId: CURRENT_DEVICE_ID, voucher }),
            signal: sessionAbortController.signal,
          });
          if (gen !== sessionGeneration || !currentUser || currentUser.vpa !== ownerUser.vpa) {
            return;
          }
          const lockData = await lockRes.json().catch(() => ({}));
          if (lockRes.status === 409) {
            if (lockData.active_payment) {
              await persistPendingLockDurable(ownerUser.vpa, { ...lockData.active_payment, source: 'server' });
            }
            lastSendErrorReason = 'pending_payment_locked';
            msgEl.style.color = 'var(--danger)';
            msgEl.textContent = `🔒 ${lockData.error || 'Another active payment is unresolved. Await SETTLED or REJECTED confirmation.'}`;
            qrContainer?.classList.add('hidden');
            renderSendLockState();
            void refreshUserBalances();
            return;
          }
          if (!lockRes.ok) {
            msgEl.style.color = 'var(--danger)';
            msgEl.textContent = `⚠ ${lockData.error || 'Payment rejected by server.'}`;
            qrContainer?.classList.add('hidden');
            return;
          }
          serverLocked = true;
          voucherSyncedOnLock = true;
          lockVoucherStatus = lockData.locked ? 'awaiting_recipient' : 'settled';
        } catch (_) {
          // Connectivity dropped mid-request: fall through cleanly to durable local offline lock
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
      });
      await persistLedgerDurable('payer', pLedger);
      if (lockVoucherStatus !== 'settled') {
        await persistPendingLockDurable(ownerUser.vpa, {
          payer_vpa: voucher.payer,
          payee_vpa: voucher.payee,
          tx_id: voucher.tx_id,
          pub_key: voucher.pub,
          nonce: voucher.n,
          amount: voucher.amt,
          created_at: voucher.t,
          status: 'PENDING',
          source: serverLocked ? 'server' : 'local',
          voucher,
        });
      }

      currentNonce = nextNonce;
      localStorage.setItem('airupi_nonce_' + ownerUser.username, String(currentNonce));
      latestMintedVoucher = voucher;

      const qrEl = document.getElementById('qrcode-display');
      clearChildren(qrEl);
      new QRCode(qrEl, {
        text: JSON.stringify(voucher),
        width: 220,
        height: 220,
        correctLevel: QRCode.CorrectLevel.M,
      });

      qrContainer?.classList.remove('hidden');
      setText('voucherDetailsPreview', `Payer: ${voucher.payer} | Nonce #${voucher.n} | ₹${voucher.amt}`);
      msgEl.style.color = 'var(--ok)';
      msgEl.textContent = serverLocked
        ? `✓ Voucher #${voucher.n} locked on switch · Awaiting recipient settlement.`
        : `✓ Signed offline voucher #${voucher.n} · Pending sync & server settlement.`;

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
      try {
        scannerStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
        const video = document.getElementById('webcamVideo');
        video.srcObject = scannerStream;
        if (btn) btn.textContent = 'STOP CAMERA SCANNER';
        if (camStatus) {
          camStatus.textContent = 'SCANNING...';
          camStatus.style.color = 'var(--ok)';
        }
        requestAnimationFrame(scanTick);
      } catch (_) {
        showBanner('Camera access denied or unavailable on this device.', 'danger', 3000);
      }
    }
  }

  function scanTick() {
    if (!scannerStream) return;
    const video = document.getElementById('webcamVideo');
    if (video && video.readyState === video.HAVE_ENOUGH_DATA && !isScanningLocked) {
      const canvas = document.getElementById('qrCanvas');
      const ctx = canvas.getContext('2d');
      canvas.width = video.videoWidth;
      canvas.height = video.videoHeight;
      ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
      const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(imgData.data, imgData.width, imgData.height, { inversionAttempts: 'dontInvert' });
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

  async function processScannedQr(text) {
    if (isScanningLocked) return;
    const banner = document.getElementById('verdictBanner');

    if (!currentUser || !currentUser.vpa) {
      isScanningLocked = true;
      showBanner('⚠ Sign in as recipient before accepting offline QR payments.', 'danger', 2500);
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

    const allowedKeys = new Set(['v', 'payer', 'payee', 'amt', 'n', 't', 'pub', 'sig', 'devId', 'tx_id', 'txId']);
    if (Object.keys(v).some((k) => !allowedKeys.has(k))) {
      isScanningLocked = true;
      showBanner('⚠ UNEXPECTED QR PAYLOAD FIELDS', 'danger', 2200);
      return;
    }

    if (
      v.v !== '1' ||
      !isSafeVpa(v.payer) ||
      !isSafeVpa(v.payee) ||
      !Number.isSafeInteger(v.amt) ||
      v.amt <= 0 ||
      v.amt > 1000000 ||
      !Number.isSafeInteger(v.n) ||
      v.n <= 0 ||
      !Number.isSafeInteger(v.t) ||
      v.t <= 0 ||
      !isCanonicalBase64Bytes(v.pub, 32) ||
      !isCanonicalBase64Bytes(v.sig, 64)
    ) {
      isScanningLocked = true;
      showBanner('⚠ INVALID OR MALFORMED VOUCHER FIELDS', 'danger', 2200);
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

    // Timestamp window check (-10m past, +60s future drift)
    const now = Math.floor(Date.now() / 1000);
    if (v.t > now + 60 || v.t < now - 600) {
      isScanningLocked = true;
      showBanner(`⚠ EXPIRED OR FUTURE VOUCHER (t=${v.t})`, 'danger', 2500);
      return;
    }

    // Cryptographic Ed25519 signature verification
    const canonical = `${v.payer}|${v.payee}|${v.amt}|${v.n}|${v.t}`;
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
      v: '1',
      payer: v.payer,
      payee: v.payee,
      amt: v.amt,
      n: v.n,
      t: v.t,
      pub: v.pub,
      sig: v.sig,
      tx_id: computedTxId,
      targetDeviceId: CURRENT_DEVICE_ID,
      synced: false,
      status: 'verified offline',
      syncStatus: 'verified offline',
    };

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
      conflict: { text: 'CONFLICT · REJECTED ⚠', color: 'var(--danger)', borderColor: 'var(--danger)', background: 'var(--danger-bg)' },
      failed_insufficient_funds: { text: 'REJECTED · INSUFFICIENT FUNDS ✕', color: 'var(--danger)', borderColor: 'var(--danger)', background: 'var(--danger-bg)' },
      rejected: { text: 'REJECTED ✕', color: 'var(--danger)', borderColor: 'var(--danger)', background: 'var(--danger-bg)' },
      rejected_insufficient_funds: { text: 'REJECTED · INSUFFICIENT FUNDS ✕', color: 'var(--danger)', borderColor: 'var(--danger)', background: 'var(--danger-bg)' },
      rejected_superseded: { text: 'REJECTED (SUPERSEDED) ✕', color: 'var(--danger)', borderColor: 'var(--danger)', background: 'var(--danger-bg)' },
      settled: { text: 'SETTLED ✓', color: 'var(--ok)', borderColor: 'var(--ok)', background: 'rgba(52, 211, 153, 0.12)', fontWeight: '800' },
      reconciled: { text: 'RECONCILED · PENDING SETTLEMENT ⏳', color: 'var(--ac)', borderColor: 'var(--ac)', background: 'rgba(99, 102, 241, 0.12)' },
      'verified offline': { text: 'VERIFIED OFFLINE · PENDING SYNC ⏳', color: 'var(--warn)', borderColor: 'var(--warn)', background: 'rgba(245, 158, 11, 0.12)' },
      awaiting_payer: { text: 'AWAITING PAYER SYNC ⏳', color: 'var(--warn)', borderColor: 'var(--warn)', background: 'rgba(245, 158, 11, 0.12)' },
      missing_payer: { text: 'AWAITING PAYER SYNC ⏳', color: 'var(--warn)', borderColor: 'var(--warn)', background: 'rgba(245, 158, 11, 0.12)' },
      awaiting_recipient: { text: 'SYNCED · AWAITING RECIPIENT ⏳', color: 'var(--warn)', borderColor: 'var(--warn)', background: 'rgba(245, 158, 11, 0.12)' },
    };
    const cfg = styles[st] || {
      text: 'PENDING CONFIRMATION ⏳',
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
      ]),
    ]);
  }

  function getMergedTransactions() {
    const myVpa = (currentUser && currentUser.vpa ? currentUser.vpa : '').trim().toLowerCase();
    const txMap = new Map();

    for (const tx of [...getLocalLedger('payer'), ...getLocalLedger('merchant')]) {
      const payer = (tx.payer || '').trim().toLowerCase();
      const payee = (tx.payee || '').trim().toLowerCase();
      if (myVpa && (payer === myVpa || payee === myVpa)) {
        txMap.set(txIdentity(tx), { ...tx });
      }
    }

    for (const stx of serverTxList) {
      const payer = (stx.payer || '').trim().toLowerCase();
      const payee = (stx.payee || '').trim().toLowerCase();
      if (!myVpa || (payer !== myVpa && payee !== myVpa)) continue;
      const idKey = txIdentity(stx);
      if (txMap.has(idKey)) {
        const item = txMap.get(idKey);
        item.status = stx.status;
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
  async function triggerAutoSync(role) {
    if (!navigator.onLine) {
      updateNetworkBadge(false);
      return;
    }
    if (!currentUser || currentUser.role === 'admin' || syncBusy[role]) return;
    if (Date.now() < syncRetryAfter[role]) return;

    const gen = sessionGeneration;
    const myVpa = (currentUser.vpa || '').toLowerCase();
    const ledger = getLocalLedger(role);
    const unsynced = ledger
      .filter((tx) => {
        if (tx.synced) return false;
        const st = (tx.status || tx.syncStatus || '').toLowerCase();
        if (st === 'rejected' || st === 'conflict' || st === 'settled') return false;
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
      const res = await fetch(endpoint, {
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
            let effectiveStatus = st === 'received' || st === 'already_received'
              ? (settSt && TERMINAL_STATES.has(settSt)
                  ? settSt
                  : (role === 'payer' ? 'awaiting_recipient' : 'awaiting_payer'))
              : st;
            const isAccepted = st === 'received' || st === 'already_received';
            const isTerminalRej = st === 'rejected' || st === 'conflict' || (settSt && TERMINAL_STATES.has(settSt));
            return {
              ...tx,
              synced: isAccepted || isTerminalRej,
              status: tx.status === 'settled' ? 'settled' : effectiveStatus,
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
          ])
        );
        uTbody.replaceChildren(...rows);
      } else if (uRes.status === 403 && uTbody) {
        uTbody.replaceChildren(
          el('tr', {}, el('td', {
            attrs: { colspan: '5' },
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

    document.getElementById('sendForm')?.addEventListener('submit', handleMintPayment);
    document.querySelectorAll('#recipientPillContainer button[data-vpa]').forEach((btn) => {
      btn.addEventListener('click', () => setSendRecipient(btn.dataset.vpa));
    });
    document.getElementById('sendRecipient')?.addEventListener('input', () => onSendInputChanged('payee'));
    document.getElementById('sendRecipient')?.addEventListener('change', () => onSendInputChanged('payee'));
    document.getElementById('sendAmount')?.addEventListener('input', () => onSendInputChanged('amount'));
    document.getElementById('sendAmount')?.addEventListener('change', () => onSendInputChanged('amount'));
    document.getElementById('sendPin')?.addEventListener('input', () => onSendInputChanged('pin'));
    document.getElementById('sendPin')?.addEventListener('change', () => onSendInputChanged('pin'));
    document.querySelectorAll('button[data-amt-delta]').forEach((btn) => {
      btn.addEventListener('click', () => adjustAmount(parseInt(btn.dataset.amtDelta, 10)));
    });

    document.getElementById('btnReceiveOpenScan')?.addEventListener('click', () => navGo('scan'));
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
    }
    updateProfileUI();
    renderHomeActivity();
    updateNetworkBadge(navigator.onLine);
    await checkAuthSession();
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
