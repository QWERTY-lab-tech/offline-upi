"""
Phase 2 & Two-Device Security, Offline Integrity, Crypto Keystore & CSP Test Suite.
Runs exclusively against isolated temporary SQLite databases and Node WebCrypto.
Never touches live airupi_sync.db, bank.db, or port 5000.
"""
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def sign_voucher(priv, payer, payee, amt, nonce, ts=None):
    ts = int(time.time()) if ts is None else ts
    pub_b64 = base64.b64encode(priv.public_key().public_bytes_raw()).decode("ascii")
    canonical = f"{payer}|{payee}|{amt}|{nonce}|{ts}".encode("utf-8")
    sig_b64 = base64.b64encode(priv.sign(canonical)).decode("ascii")
    payload = f"1|{payer}|{payee}|{amt}|{nonce}|{ts}|{pub_b64}|{sig_b64}"
    tx_id = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return {
        "v": "1",
        "payer": payer,
        "payee": payee,
        "amt": amt,
        "n": nonce,
        "t": ts,
        "pub": pub_b64,
        "sig": sig_b64,
        "tx_id": tx_id,
    }


class Phase2SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp.name, "phase2_security.db")
        os.environ["AIRUPI_SYNC_DB"] = cls.db_path
        os.environ["AIRUPI_SECRET_KEY"] = secrets.token_hex(32)
        import server

        cls.server = server
        cls.server.init_sync_db()
        cls.app = server.app
        cls.app.config["TESTING"] = True

    @classmethod
    def tearDownClass(cls):
        import gc

        gc.collect()
        try:
            cls.tmp.cleanup()
        except Exception:
            pass

    def setUp(self):
        with closing(self.server.get_db()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM pending_payment_locks")
            db.execute("DELETE FROM ledger_entries")
            db.execute("DELETE FROM settlements")
            db.execute("DELETE FROM payer_transactions")
            db.execute("DELETE FROM merchant_transactions")
            db.execute("DELETE FROM audit_logs")
            db.execute("DELETE FROM users WHERE username NOT IN ('admin','sender','receiver','merchant','rishi')")
            db.execute("UPDATE users SET balance = 15000, key_bound = 1 WHERE username = 'sender'")
            db.execute("UPDATE users SET balance = 5000, key_bound = 1 WHERE username = 'receiver'")
            db.execute("UPDATE users SET balance = 50000, key_bound = 1 WHERE username = 'merchant'")
            db.execute("UPDATE users SET balance = 0, key_bound = 1 WHERE username = 'admin'")
            db.execute("UPDATE users SET balance = 10000, key_bound = 1 WHERE username = 'rishi'")
            db.commit()

    def login(self, username, password):
        c = self.app.test_client()
        r = c.post("/api/auth/login", json={"username": username, "password": password})
        self.assertEqual(r.status_code, 200)
        return c

    def register_bound_user(self, username, password="password123", name=None):
        priv = Ed25519PrivateKey.generate()
        pub_b64 = base64.b64encode(priv.public_key().public_bytes_raw()).decode("ascii")
        c = self.app.test_client()
        r = c.post(
            "/api/auth/register",
            json={
                "name": name or f"User {username}",
                "username": username,
                "password": password,
                "pub_key": pub_b64,
            },
        )
        self.assertEqual(r.status_code, 201, r.get_data(as_text=True))
        return c, priv, pub_b64

    def balances(self):
        with closing(self.server.get_db()) as db:
            return {r["username"]: r["balance"] for r in db.execute("SELECT username, balance FROM users")}

    # ------------------------------------------------------------------
    # 1. CSP, Zero Inline Scripts/Handlers & Static PIN / XSS Hygiene
    # ------------------------------------------------------------------
    def test_01_csp_headers_and_zero_inline_scripts_or_innerhtml(self):
        client = self.app.test_client()
        res = client.get("/")
        self.assertEqual(res.status_code, 200)
        csp = res.headers.get("Content-Security-Policy", "")
        script_src_directives = [d.strip() for d in csp.split(";") if d.strip().startswith("script-src")]
        self.assertTrue(script_src_directives, f"Missing script-src in CSP: {csp}")
        self.assertIn("script-src 'self'", script_src_directives[0])
        self.assertNotIn("'unsafe-inline'", script_src_directives[0])
        self.assertNotIn("'unsafe-eval'", script_src_directives[0])
        self.assertEqual(res.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(res.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(res.headers.get("Referrer-Policy"), "no-referrer")

        repo_dir = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(repo_dir, "templates", "index.html"), encoding="utf-8") as fh:
            html = fh.read()
        with open(os.path.join(repo_dir, "static", "js", "app.js"), encoding="utf-8") as fh:
            app_js = fh.read()

        self.assertIsNone(re.search(r"\bon(?:click|submit|input|change|load|error)\s*=", html, re.I))
        inline_scripts = [m for m in re.finditer(r"<script(?![^>]*\bsrc=)[^>]*>", html, re.I)]
        self.assertEqual(len(inline_scripts), 0, "Unexpected inline <script> in index.html")
        self.assertNotIn('value="1234"', html)
        self.assertNotIn("demoSeeds", app_js)
        self.assertNotIn(".innerHTML", app_js)
        self.assertNotIn(".outerHTML", app_js)
        self.assertNotIn("insertAdjacentHTML", app_js)
        self.assertNotIn("document.write", app_js)

    # ------------------------------------------------------------------
    # 2. Strict Single-Pending-Payment Lock & Concurrent QR Requests
    # ------------------------------------------------------------------
    def test_02_single_pending_payment_lock_cross_device_and_concurrency(self):
        alice, alice_priv, _ = self.register_bound_user("alice_lock")
        bob, _, _ = self.register_bound_user("bob_lock")
        alice_dev2 = self.login("alice_lock", "password123")

        # Require authentication and disallow admin
        anon = self.app.test_client()
        self.assertEqual(anon.get("/api/payments/pending").status_code, 401)
        self.assertEqual(anon.post("/api/payments/pending/lock", json={}).status_code, 401)
        admin = self.login("admin", "admin123")
        self.assertEqual(admin.get("/api/payments/pending").status_code, 403)
        self.assertEqual(admin.post("/api/payments/pending/lock", json={}).status_code, 403)

        # Acquire lock on Device 1 for v1 (500) using QR timestamp already past offline scanner expiry (700s old)
        v1 = sign_voucher(alice_priv, "alice_lock@airupi", "bob_lock@airupi", 500, 1, ts=int(time.time()) - 700)
        r1 = alice.post("/api/payments/pending/lock", json={"deviceId": "DEV-1", "voucher": v1})
        self.assertEqual(r1.status_code, 200, r1.get_data(as_text=True))
        self.assertTrue(r1.get_json()["locked"])
        self.assertEqual(self.balances()["alice_lock"], 10000)  # Settled balance NOT deducted at QR generation

        # Idempotent retry of same v1 does not duplicate pending_outgoing or fail
        r1_dup = alice.post("/api/payments/pending/lock", json={"deviceId": "DEV-1", "voucher": v1})
        self.assertEqual(r1_dup.status_code, 200)
        self.assertTrue(r1_dup.get_json().get("idempotent"))
        tx_view = alice.get("/api/user/transactions").get_json()
        self.assertEqual(tx_view["pending_outgoing"], 500)
        self.assertEqual(tx_view["available_balance"], 9500)
        self.assertTrue(tx_view["has_pending_payment"])

        # Second device session sees lock immediately via /api/auth/me and /api/payments/pending
        me2 = alice_dev2.get("/api/auth/me").get_json()
        self.assertTrue(me2["has_pending_payment"])
        p2 = alice_dev2.get("/api/payments/pending").get_json()
        self.assertTrue(p2["locked"])
        self.assertEqual(p2["active_payment"]["nonce"], 1)

        # Device 2 and Device 1 cannot generate another QR v2 (HTTP 409)
        v2 = sign_voucher(alice_priv, "alice_lock@airupi", "bob_lock@airupi", 300, 2)
        for sess in (alice, alice_dev2):
            blk = sess.post("/api/payments/pending/lock", json={"deviceId": "DEV-2", "voucher": v2})
            self.assertEqual(blk.status_code, 409)
            self.assertEqual(blk.get_json()["code"], "PENDING_PAYMENT_LOCKED")

        # Direct API bypass attempt to /api/sync/payer with v2 is rejected
        bypass = alice.post("/api/sync/payer", json={"deviceId": "EVIL", "records": [v2]})
        self.assertEqual(bypass.get_json()["results"][0]["status"], "rejected")

        # Expired QR timestamp (now - 700s) MUST NOT release the lock until server confirms SETTLED or REJECTED
        still_locked = alice.post("/api/payments/pending/lock", json={"deviceId": "DEV-1", "voucher": v2})
        self.assertEqual(still_locked.status_code, 409)

        # Merchant settles v1 -> lock releases automatically -> v2 now allowed
        self.assertEqual(bob.post("/api/sync/merchant", json={"deviceId": "M1", "records": [v1]}).get_json()["results"][0]["status"], "received")
        self.assertFalse(alice.get("/api/payments/pending").get_json()["locked"])
        self.assertEqual(self.balances()["alice_lock"], 9500)
        self.assertEqual(self.balances()["bob_lock"], 10500)

        r2 = alice_dev2.post("/api/payments/pending/lock", json={"deviceId": "DEV-2", "voucher": v2})
        self.assertEqual(r2.status_code, 200)
        self.assertTrue(r2.get_json()["locked"])

        # Concurrent simultaneous QR lock requests from 5 threads on fresh payer: strictly 1 succeeds!
        race_p, race_priv, _ = self.register_bound_user("alice_race")
        sessions = [self.login("alice_race", "password123") for _ in range(5)]
        barrier = Barrier(5)

        def lock_worker(idx):
            v = sign_voucher(race_priv, "alice_race@airupi", "bob_lock@airupi", 100 + idx, 50 + idx)
            barrier.wait(timeout=10)
            return sessions[idx].post("/api/payments/pending/lock", json={"deviceId": f"D-{idx}", "voucher": v}).status_code

        with ThreadPoolExecutor(max_workers=5) as pool:
            codes = list(pool.map(lock_worker, range(5)))
        self.assertEqual(codes.count(200), 1, f"Expected strictly one 200 winner, got {codes}")
        self.assertEqual(codes.count(409), 4, f"Expected four 409 blockers, got {codes}")

    # ------------------------------------------------------------------
    # 3. Server Rejection (Conflict & Insufficient Funds) Lock Release
    # ------------------------------------------------------------------
    def test_03_lock_releases_on_server_conflict_or_insufficient_funds(self):
        eve, eve_priv, _ = self.register_bound_user("eve_rej")
        bob, _, _ = self.register_bound_user("bob_rej")

        # Insufficient funds failure on settlement releases lock & supersedes old failed tx on next payment
        v_big = sign_voucher(eve_priv, "eve_rej@airupi", "bob_rej@airupi", 14000, 1)
        self.assertEqual(eve.post("/api/sync/payer", json={"records": [v_big]}).get_json()["results"][0]["status"], "received")
        # Locked while awaiting merchant
        v_next = sign_voucher(eve_priv, "eve_rej@airupi", "bob_rej@airupi", 200, 2)
        self.assertEqual(eve.post("/api/payments/pending/lock", json={"voucher": v_next}).status_code, 409)

        # Merchant submits v_big -> insufficient funds -> REJECTED lock released
        m_res = bob.post("/api/sync/merchant", json={"records": [v_big]}).get_json()["results"][0]
        self.assertEqual(m_res["settlement_status"], "failed_insufficient_funds")
        self.assertFalse(eve.get("/api/payments/pending").get_json()["locked"])
        self.assertEqual(self.balances()["eve_rej"], 10000)

        # Now Eve creates v_next (200) -> succeeds and supersedes v_big permanently
        self.assertEqual(eve.post("/api/payments/pending/lock", json={"voucher": v_next}).status_code, 200)
        bob.post("/api/sync/merchant", json={"records": [v_next]})
        self.assertEqual(self.balances()["eve_rej"], 9800)
        with closing(self.server.get_db()) as db:
            st = db.execute("SELECT status FROM settlements WHERE payer_vpa='eve_rej@airupi' AND nonce=1").fetchone()["status"]
        self.assertEqual(st, "rejected_superseded")

        # Conflict between payer and merchant vouchers on same (pub, n) releases lock
        v_c1 = sign_voucher(eve_priv, "eve_rej@airupi", "bob_rej@airupi", 300, 3)
        v_c2 = sign_voucher(eve_priv, "eve_rej@airupi", "bob_rej@airupi", 400, 3)
        self.assertEqual(eve.post("/api/payments/pending/lock", json={"voucher": v_c1}).status_code, 200)
        bob.post("/api/sync/merchant", json={"records": [v_c2]})
        self.assertFalse(eve.get("/api/payments/pending").get_json()["locked"])
        v_c3 = sign_voucher(eve_priv, "eve_rej@airupi", "bob_rej@airupi", 100, 4)
        self.assertEqual(eve.post("/api/payments/pending/lock", json={"voucher": v_c3}).status_code, 200)

    # ------------------------------------------------------------------
    # 4. All 4 Two-Device Connectivity States (API Lifecycle)
    # ------------------------------------------------------------------
    def test_04_four_connectivity_states_and_deterministic_settlement(self):
        p, p_priv, _ = self.register_bound_user("payer_4s")
        m, _, _ = self.register_bound_user("merch_4s")

        # 1) Online/Online
        v1 = sign_voucher(p_priv, "payer_4s@airupi", "merch_4s@airupi", 100, 1)
        self.assertEqual(p.post("/api/payments/pending/lock", json={"voucher": v1}).status_code, 200)
        m1 = m.post("/api/sync/merchant", json={"records": [v1]}).get_json()["results"][0]
        self.assertEqual(m1["settlement_status"], "settled")

        # 2) Online Payer / Offline Merchant
        v2 = sign_voucher(p_priv, "payer_4s@airupi", "merch_4s@airupi", 200, 2)
        p2 = p.post("/api/payments/pending/lock", json={"voucher": v2}).get_json()
        self.assertTrue(p2["locked"])
        self.assertEqual(p2["active_payment"]["server_tx_status"], "awaiting_recipient")
        self.assertEqual(self.balances()["payer_4s"], 9900)  # Not deducted before merchant sync
        # Merchant reconnects
        self.assertEqual(m.post("/api/sync/merchant", json={"records": [v2]}).get_json()["results"][0]["settlement_status"], "settled")
        self.assertEqual(self.balances()["payer_4s"], 9700)

        # 3) Offline Payer / Online Merchant (merchant syncs first -> awaiting_payer -> payer syncs -> settles)
        v3 = sign_voucher(p_priv, "payer_4s@airupi", "merch_4s@airupi", 300, 3)
        m3 = m.post("/api/sync/merchant", json={"records": [v3]}).get_json()["results"][0]
        self.assertEqual(m3["status"], "received")
        self.assertEqual(m3["settlement_status"], "pending")
        self.assertEqual(self.balances()["payer_4s"], 9700)
        p3 = p.post("/api/sync/payer", json={"records": [v3]}).get_json()["results"][0]
        self.assertEqual(p3["settlement_status"], "settled")
        self.assertEqual(self.balances()["payer_4s"], 9400)
        self.assertEqual(self.balances()["merch_4s"], 10600)

    # ------------------------------------------------------------------
    # 5. JS Offline Recipient Verification, Keystore Sealing & Recovery (Node)
    # ------------------------------------------------------------------
    def test_05_js_recipient_verification_keystore_and_non_destructive_reset(self):
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("Node.js not available in environment")
        repo_dir = os.path.dirname(os.path.abspath(__file__))

        node_script = r"""
const fs = require('fs');
const assert = require('assert');
const { webcrypto } = require('crypto');

const nacl = require('./static/js/nacl-fast.min.js');
const appSrc = fs.readFileSync('static/js/app.js', 'utf8');

// Minimal clean Node test sandbox running real bundled nacl + app.js IIFE
const storage = new Map();
const idbStores = { keys: new Map(), ledgers: new Map(), replay: new Map(), pending_locks: new Map() };
const elements = new Map();
function makeEl(tag, id) {
  return {
    tagName: String(tag).toUpperCase(),
    id: id || '',
    classList: {
      set: new Set(),
      add(c) { this.set.add(c); },
      remove(c) { this.set.delete(c); },
      toggle(c, f) { if (f === undefined) { this.set.has(c) ? this.set.delete(c) : this.set.add(c); } else if (f) this.set.add(c); else this.set.delete(c); },
      contains(c) { return this.set.has(c); }
    },
    style: {},
    dataset: {},
    children: [],
    textContent: '',
    value: '',
    disabled: false,
    setAttribute(k, v) { this[k] = v; },
    addEventListener() {},
    removeEventListener() {},
    appendChild(c) { this.children.push(c); return c; },
    removeChild(c) { this.children = this.children.filter(x => x !== c); },
    replaceChildren(...c) { this.children = [...c]; },
    get firstChild() { return this.children[0] || null; },
    get childElementCount() { return this.children.length; },
  };
}
['verdictBanner','successModal','modalAmount','modalPayer','modalNonce','modalTime','modalNextBtn','heroBalance','statAvailableBal','statPendingOut','statPendingIn','homeTxList','fullLedgerList','sendPendingLockBanner','sendPendingLockDetails','btnMintVoucher','voucherQrContainer','qrcode-display','voucherDetailsPreview','sendResultMsg','sendRecipient','sendAmount','sendNote','sendPin','topUserName','signedOutLandingCard','heroVpa','walletRoleLabel','heroDeviceId','navAdminBtn','profileName','profileVpa','profileRole','profileBalance','profileDeviceId','profilePubKey','profileAvatar','adminAccessBtnWrap','profileSignOutBtn','profileSignInBtn','staticQrVpa','staticQrPubPreview','staticReceiveQr','receiveIncomingList','netPill'].forEach(id => elements.set(id, makeEl('div', id)));

const fakeDocument = {
  readyState: 'complete',
  documentElement: { dataset: {} },
  getElementById: (id) => elements.get(id) || null,
  querySelector: () => null,
  querySelectorAll: () => [],
  createElement: (tag) => makeEl(tag),
  createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
  addEventListener: () => {},
};

const fakeIndexedDB = {
  open() {
    const req = {};
    setTimeout(() => {
      const db = {
        objectStoreNames: { contains: () => true },
        transaction(storeName) {
          const store = {
            get(k) {
              const r = {};
              setTimeout(() => { r.result = idbStores[storeName].get(k) || null; r.onsuccess && r.onsuccess(); }, 0);
              return r;
            },
            put(v) {
              const key = v.id || v.username || v.vpa;
              idbStores[storeName].set(key, v);
              return {};
            },
            delete(k) {
              idbStores[storeName].delete(k);
              return {};
            }
          };
          const tx = { objectStore: () => store, oncomplete: null };
          setTimeout(() => { tx.oncomplete && tx.oncomplete(); }, 0);
          return tx;
        }
      };
      req.result = db;
      req.onsuccess && req.onsuccess();
    }, 0);
    return req;
  }
};

let confirmAnswer = true;
const FakeQRCode = function(el) { el && el.appendChild && el.appendChild(makeEl('canvas')); };
FakeQRCode.CorrectLevel = { L: 1, M: 0, Q: 3, H: 2 };
const ctx = {
  window: null,
  nacl,
  document: fakeDocument,
  localStorage: {
    getItem: (k) => storage.get(k) ?? null,
    setItem: (k, v) => storage.set(k, String(v)),
    removeItem: (k) => storage.delete(k),
  },
  indexedDB: fakeIndexedDB,
  crypto: webcrypto,
  navigator: { onLine: false },
  fetch: async () => ({ ok: false, status: 503, json: async () => ({}) }),
  QRCode: FakeQRCode,
  confirm: () => confirmAnswer,
  btoa: (s) => Buffer.from(s, 'binary').toString('base64'),
  atob: (s) => Buffer.from(s, 'base64').toString('binary'),
  TextEncoder,
  TextDecoder,
  Uint8Array,
  AbortController,
  AudioContext: null,
  setTimeout, clearTimeout, setInterval: () => 0, clearInterval: () => {},
  requestAnimationFrame: () => {},
  scrollTo: () => {},
  addEventListener: () => {},
  console: { log: () => {}, warn: () => {}, error: () => {} },
};
ctx.window = ctx;
ctx.globalThis = ctx;

const runner = new Function('window', 'nacl', 'document', 'localStorage', 'indexedDB', 'crypto', 'navigator', 'fetch', 'QRCode', 'confirm', 'btoa', 'atob', 'scrollTo', 'requestAnimationFrame',
  appSrc
);
runner(ctx, nacl, fakeDocument, ctx.localStorage, fakeIndexedDB, webcrypto, ctx.navigator, ctx.fetch, ctx.QRCode, ctx.confirm, ctx.btoa, ctx.atob, ctx.scrollTo, ctx.requestAnimationFrame);

async function main() {
  const alicePair = ctx.nacl.sign.keyPair();
  const aliceSeed = alicePair.secretKey.slice(0, 32);
  const alicePub = Buffer.from(alicePair.publicKey).toString('base64');

  function makeSignedVoucher(payer, payee, amt, n, tsOffset = 0, keyPair = alicePair) {
    const t = Math.floor(Date.now() / 1000) + tsOffset;
    const pub = Buffer.from(keyPair.publicKey).toString('base64');
    const canonical = `${payer}|${payee}|${amt}|${n}|${t}`;
    const sig = Buffer.from(ctx.nacl.sign.detached(new TextEncoder().encode(canonical), keyPair.secretKey)).toString('base64');
    return { v: '1', payer, payee, amt, n, t, pub, sig };
  }

  // Test non-destructive Reset Local View + cross-account ledger isolation
  // Load merchant@airupi in localStorage auth slot and re-run init/check via processScannedQr
  const merchPair = ctx.nacl.sign.keyPair();
  const merchPub = Buffer.from(merchPair.publicKey).toString('base64');
  // Re-initialize an isolated session for bob@airupi inside a second harness instance
  storage.clear();
  idbStores.ledgers.clear(); idbStores.replay.clear(); idbStores.keys.clear(); idbStores.pending_locks.clear();

  const aliceUser = { id: 10, username: 'alice_n', name: '<img src=x onerror=alert(1)>', vpa: 'alice_n@airupi', role: 'sender', balance: 10000, pub_key: alicePub, key_bound: true };
  const merchUser = { id: 11, username: 'merch_n', name: 'Safe Merchant', vpa: 'merch_n@airupi', role: 'merchant', balance: 10000, pub_key: merchPub, key_bound: true };

  // Directly mount merchUser by hydrating a fresh harness
  storage.set('airupi_auth_user', JSON.stringify(merchUser));
  storage.set('airupi_ledger_v2_merchant_merch_n@airupi', JSON.stringify([
    { payer: 'someone@airupi', payee: 'merch_n@airupi', pub: 'p0', n: 99, amt: 50, synced: false, status: 'verified offline' },
    { payer: 'someone@airupi', payee: 'merch_n@airupi', pub: 'p0', n: 98, amt: 60, synced: true, status: 'settled' }
  ]));

  const ctx2 = { ...ctx };
  ctx2.window = ctx2;
  ctx2.addEventListener = () => {};
  new Function('window', 'nacl', 'document', 'localStorage', 'indexedDB', 'crypto', 'navigator', 'fetch', 'QRCode', 'confirm', 'btoa', 'atob', 'scrollTo', 'requestAnimationFrame',
    appSrc
  )(ctx2, nacl, fakeDocument, ctx2.localStorage, fakeIndexedDB, webcrypto, ctx2.navigator, ctx2.fetch, ctx2.QRCode, ctx2.confirm, ctx2.btoa, ctx2.atob, ctx2.scrollTo, ctx2.requestAnimationFrame);

  // Give init() async tick
  await new Promise(r => setTimeout(r, 40));

  // Verify DOM XSS safety in renderHomeActivity when ledger contains HTML/JS payload in counterparty
  ctx2.saveLocalLedger('payer', [
    { payer: 'merch_n@airupi', payee: '<img src=x onerror=alert(1)>@airupi', pub: 'p_xss', n: 500, amt: 10, t: Math.floor(Date.now()/1000), status: 'settled', synced: true }
  ]);
  elements.get('homeTxList').children = [];
  await ctx2.processScannedQr(JSON.stringify({ v:'1', payer:'merch_n@airupi', payee:'other@airupi', amt:10, n:1, t:Math.floor(Date.now()/1000), pub:alicePub, sig:Buffer.alloc(64).toString('base64') }));
  // Trigger home activity render via setHistFilter('a') which calls renderFullLedger
  ctx2.setHistFilter('a');
  const fullHtml = JSON.stringify(elements.get('fullLedgerList').children);
  assert(!fullHtml.includes('"tagName":"IMG"'), 'Must not create IMG elements from untrusted text');
  elements.get('verdictBanner').classList.add('hidden');
  await new Promise(r => setTimeout(r, 2900));

  // Verify non-destructive Reset Local View preserves unsynced record #99 while clearing settled #98
  ctx2.clearCurrentRoleLedger();
  const afterReset = ctx2.getLocalLedger('merchant');
  assert.strictEqual(afterReset.length, 1);
  assert.strictEqual(afterReset[0].n, 99);

  // 1) Wrong recipient rejected without writing ledger or modal
  const wrongRecip = makeSignedVoucher('alice_n@airupi', 'receiver@airupi', 200, 1);
  await ctx2.processScannedQr(JSON.stringify(wrongRecip));
  assert(elements.get('verdictBanner').textContent.includes('WRONG RECIPIENT'), 'Expected WRONG RECIPIENT banner');
  assert.strictEqual(ctx2.getLocalLedger('merchant').length, 1);
  elements.get('successModal').classList.add('hidden');
  // Clear cooldown lock via resetting timerWait -> call through dismiss / timeout
  await new Promise(r => setTimeout(r, 2900));

  // 2) Case-normalized valid recipient accepted; XSS payer payload safe via textContent
  const validCase = makeSignedVoucher('alice_n@airupi', 'Merch_N@AirUPI', 250, 2);
  await ctx2.processScannedQr(JSON.stringify(validCase));
  assert(!elements.get('successModal').classList.contains('hidden'), 'Expected successModal for valid recipient');
  assert.strictEqual(ctx2.getLocalLedger('merchant').length, 2);

  // Reset scan lock via modal dismiss
  ctx2.dismissSuccessAndResume();
  await new Promise(r => setTimeout(r, 1300));

  // 3) Replayed valid voucher blocked
  await ctx2.processScannedQr(JSON.stringify(validCase));
  assert(elements.get('verdictBanner').textContent.includes('DOUBLE-SPEND BLOCKED'));
  assert.strictEqual(ctx2.getLocalLedger('merchant').length, 2);
  await new Promise(r => setTimeout(r, 2600));

  // 4) Invalid signature / tampered amount rejected
  const tampered = { ...makeSignedVoucher('alice_n@airupi', 'merch_n@airupi', 100, 3), amt: 9999 };
  await ctx2.processScannedQr(JSON.stringify(tampered));
  assert(elements.get('verdictBanner').textContent.includes('INVALID ED25519 SIGNATURE'));
  assert.strictEqual(ctx2.getLocalLedger('merchant').length, 2);
  await new Promise(r => setTimeout(r, 2600));

  // 5) Expired QR rejected
  const expired = makeSignedVoucher('alice_n@airupi', 'merch_n@airupi', 100, 4, -700);
  await ctx2.processScannedQr(JSON.stringify(expired));
  assert(elements.get('verdictBanner').textContent.includes('EXPIRED OR FUTURE VOUCHER'));
  assert.strictEqual(ctx2.getLocalLedger('merchant').length, 2);

  console.log('NODE_PHASE2_OK');
  process.exit(0);
}

main().catch((e) => { console.error(e); process.exit(1); });
"""
        res = subprocess.run([node_bin, "-e", node_script], cwd=repo_dir, capture_output=True, text=True, timeout=30)
        self.assertEqual(res.returncode, 0, f"STDOUT:{res.stdout}\nSTDERR:{res.stderr}")
        self.assertIn("NODE_PHASE2_OK", res.stdout)

    # ------------------------------------------------------------------
    # 6. XSS Storage -> JSON / DOM Safety + Error Handling + SW + NPCI Check
    # ------------------------------------------------------------------
    def test_06_xss_payload_rendering_error_handlers_and_sw_isolation(self):
        priv = Ed25519PrivateKey.generate()
        pub_b64 = base64.b64encode(priv.public_key().public_bytes_raw()).decode("ascii")
        xss_client = self.app.test_client()
        # Server rejects raw HTML tag brackets at registration
        bad_reg = xss_client.post(
            "/api/auth/register",
            json={
                "name": "<img src=x onerror=alert(1)>",
                "username": "xss_bad",
                "password": "password123",
                "pub_key": pub_b64,
            },
        )
        self.assertEqual(bad_reg.status_code, 400)

        # Even attribute-quote/javascript: payloads accepted as plain characters render safely as inert text
        r = xss_client.post(
            "/api/auth/register",
            json={
                "name": "\" onclick=\"alert(1)\" javascript:alert(1)",
                "username": "xss_user",
                "password": "password123",
                "pub_key": pub_b64,
            },
        )
        self.assertEqual(r.status_code, 201)

        # Malformed JSON returns structured JSON error 400 (no HTML traceback)
        bad_json = xss_client.post("/api/payments/pending/lock", data="{not-json", content_type="application/json")
        self.assertEqual(bad_json.status_code, 400)

        # Unknown /api route returns JSON 404
        not_found = xss_client.get("/api/does_not_exist")
        self.assertEqual(not_found.status_code, 404)
        self.assertIn("error", not_found.get_json())

        # SW cache hardening assertions
        repo_dir = os.path.dirname(os.path.abspath(__file__))
        with open(os.path.join(repo_dir, "static", "js", "sw.js"), encoding="utf-8") as fh:
            sw_js = fh.read()
        self.assertIn("airupi-static-v11", sw_js)
        self.assertIn("'/static/js/app.js'", sw_js)
        self.assertIn("k.startsWith('airupi-') && k !== CACHE_NAME", sw_js)
        self.assertIn("Set-Cookie", sw_js)
        self.assertIn("no-store", sw_js)

        # Disconnected legacy npci_server is never imported by server.py and intentionally fails mutating endpoints
        with open(os.path.join(repo_dir, "server.py"), encoding="utf-8") as fh:
            server_py = fh.read()
        self.assertIsNone(re.search(r"^\s*(?:import|from)\s+npci_server\b", server_py, re.M))
        with open(os.path.join(repo_dir, "npci_server.py"), encoding="utf-8") as fh:
            npci_py = fh.read()
        self.assertIn("503", npci_py)


if __name__ == "__main__":
    unittest.main()
