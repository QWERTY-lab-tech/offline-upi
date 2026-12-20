"""
Phase 1 Critical Backend Security & Ledger Integrity Test Suite.
Runs exclusively against isolated temporary SQLite databases.
"""
import base64
import json
import os
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from flask import Flask
from flask.sessions import SecureCookieSessionInterface


def sign_voucher(priv, payer, payee, amt, nonce, ts=None):
    ts = int(time.time()) if ts is None else ts
    pub_b64 = base64.b64encode(priv.public_key().public_bytes_raw()).decode("ascii")
    canonical = f"{payer}|{payee}|{amt}|{nonce}|{ts}".encode("utf-8")
    sig_b64 = base64.b64encode(priv.sign(canonical)).decode("ascii")
    return {
        "v": "1",
        "payer": payer,
        "payee": payee,
        "amt": amt,
        "n": nonce,
        "t": ts,
        "pub": pub_b64,
        "sig": sig_b64,
    }


class Phase1SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp.name, "phase1_security.db")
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
        client = self.app.test_client()
        res = client.post("/api/auth/login", json={"username": username, "password": password})
        self.assertEqual(res.status_code, 200)
        return client

    def register_bound_user(self, username, password="password123", name=None):
        priv = Ed25519PrivateKey.generate()
        pub_b64 = base64.b64encode(priv.public_key().public_bytes_raw()).decode("ascii")
        client = self.app.test_client()
        res = client.post(
            "/api/auth/register",
            json={
                "name": name or f"User {username}",
                "username": username,
                "password": password,
                "pub_key": pub_b64,
            },
        )
        self.assertEqual(res.status_code, 201, res.get_json())
        return client, priv, pub_b64

    def balances(self):
        with closing(self.server.get_db()) as db:
            return dict(db.execute("SELECT username, balance FROM users").fetchall())

    # ------------------------------------------------------------------
    # 1. Startup Secret & Session Forgery
    # ------------------------------------------------------------------
    def test_01_startup_fails_without_strong_secret_key(self):
        repo_dir = os.path.dirname(os.path.abspath(__file__))
        for bad_val in ("", "short", "airupi-demo-dev-secret-key-2026-auth-prod"):
            env = os.environ.copy()
            env["AIRUPI_SYNC_DB"] = os.path.join(self.tmp.name, "startup_check.db")
            if bad_val:
                env["AIRUPI_SECRET_KEY"] = bad_val
            else:
                env.pop("AIRUPI_SECRET_KEY", None)
            proc = subprocess.run(
                [sys.executable, "-c", "import server"],
                cwd=repo_dir,
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertNotEqual(proc.returncode, 0, f"Server started unexpectedly with secret={bad_val!r}")
            self.assertIn("AIRUPI_SECRET_KEY", proc.stderr)

    def test_02_forged_session_cookie_with_legacy_secret_rejected(self):
        dummy = Flask("forger")
        dummy.secret_key = "airupi-demo-dev-secret-key-2026-auth-prod"
        serializer = SecureCookieSessionInterface().get_signing_serializer(dummy)
        forged_cookie = serializer.dumps({"user_id": 1, "username": "admin", "role": "admin"})

        client = self.app.test_client()
        client.set_cookie("session", forged_cookie)
        self.assertEqual(client.get("/api/admin/users").status_code, 403)
        self.assertEqual(client.get("/api/auth/me").status_code, 401)
        self.assertEqual(client.get("/api/ledger/full").status_code, 401)

    # ------------------------------------------------------------------
    # 2. Unauthenticated & Unauthorized Role Access
    # ------------------------------------------------------------------
    def test_03_unauthenticated_and_non_admin_access_blocked(self):
        anon = self.app.test_client()
        user_client = self.login("sender", "sender123")
        admin_client = self.login("admin", "admin123")

        # Sensitive endpoints reject anonymous clients
        self.assertEqual(anon.get("/api/ledger/full").status_code, 401)
        self.assertEqual(anon.get("/api/reconciliation").status_code, 401)
        self.assertEqual(anon.post("/api/settlement/process").status_code, 401)
        self.assertEqual(anon.get("/api/auth/users/public").status_code, 401)
        self.assertEqual(anon.get("/api/user/transactions").status_code, 401)
        self.assertEqual(anon.post("/api/auth/enroll-key", json={"pub_key": "x"}).status_code, 401)
        self.assertEqual(anon.post("/api/sync/payer", json={"records": []}).status_code, 401)
        self.assertEqual(anon.post("/api/sync/merchant", json={"records": []}).status_code, 401)
        self.assertEqual(anon.get("/api/admin/users").status_code, 403)
        self.assertEqual(anon.get("/api/admin/audit").status_code, 403)

        # Authenticated regular user can read recipient directory without keys, cannot hit admin routes
        pub_dir = user_client.get("/api/auth/users/public")
        self.assertEqual(pub_dir.status_code, 200)
        for u in pub_dir.get_json()["users"]:
            self.assertNotIn("pub_key", u)
            self.assertNotIn("password_hash", u)

        self.assertEqual(user_client.get("/api/ledger/full").status_code, 403)
        self.assertEqual(user_client.get("/api/reconciliation").status_code, 403)
        self.assertEqual(user_client.post("/api/settlement/process").status_code, 403)
        self.assertEqual(user_client.get("/api/admin/users").status_code, 403)
        self.assertEqual(user_client.get("/api/admin/audit").status_code, 403)

        # Admin cannot submit payment vouchers as payer or merchant
        v = sign_voucher(
            Ed25519PrivateKey.from_private_bytes(self.server.get_user_seed("sender")),
            "sender@airupi",
            "merchant@airupi",
            100,
            1,
        )
        self.assertEqual(admin_client.post("/api/sync/payer", json={"records": [v]}).status_code, 403)
        self.assertEqual(admin_client.post("/api/sync/merchant", json={"records": [v]}).status_code, 403)

        # Admin can access admin endpoints
        self.assertEqual(admin_client.get("/api/ledger/full").status_code, 200)
        self.assertEqual(admin_client.get("/api/reconciliation").status_code, 200)
        self.assertEqual(admin_client.post("/api/settlement/process").status_code, 200)

    # ------------------------------------------------------------------
    # 3. Scenario A — Legitimate Transaction
    # ------------------------------------------------------------------
    def test_04_scenario_a_legitimate_transaction(self):
        alice_client, alice_priv, _ = self.register_bound_user("alice_legit")
        bob_client, _, _ = self.register_bound_user("bob_legit")
        before = self.balances()

        voucher = sign_voucher(alice_priv, "alice_legit@airupi", "bob_legit@airupi", 1250, 1)
        r_p = alice_client.post("/api/sync/payer", json={"deviceId": "ALICE-DEV", "records": [voucher]})
        self.assertEqual(r_p.status_code, 200)
        self.assertEqual(r_p.get_json()["results"][0]["status"], "received")

        # Pending outgoing reservation appears before merchant syncs
        tx_view = alice_client.get("/api/user/transactions").get_json()
        self.assertEqual(tx_view["balance"], 10000)
        self.assertEqual(tx_view["pending_outgoing"], 1250)
        self.assertEqual(tx_view["available_balance"], 8750)

        r_m = bob_client.post("/api/sync/merchant", json={"deviceId": "BOB-DEV", "records": [voucher]})
        self.assertEqual(r_m.status_code, 200)
        self.assertEqual(r_m.get_json()["results"][0]["status"], "received")

        after = self.balances()
        self.assertEqual(after["alice_legit"], before["alice_legit"] - 1250)
        self.assertEqual(after["bob_legit"], before["bob_legit"] + 1250)

    # ------------------------------------------------------------------
    # 4. Scenario B & Rishi Bypass — Identity Substitution & Key Bypass
    # ------------------------------------------------------------------
    def test_05_scenario_b_rishi_bypass_and_identity_substitution_blocked(self):
        rishi_client = self.login("rishi", "rishi123")
        merch_client = self.login("merchant", "merchant123")
        before = self.balances()

        # Attacker key claiming rishi@airupi (exact & mixed-case)
        evil_priv = Ed25519PrivateKey.generate()
        forged_rishi = sign_voucher(evil_priv, "rishi@airupi", "merchant@airupi", 500, 3001)
        forged_rishi_case = sign_voucher(evil_priv, "Rishi@airupi", "merchant@airupi", 500, 3002)

        res1 = rishi_client.post("/api/sync/payer", json={"deviceId": "EVIL", "records": [forged_rishi, forged_rishi_case]})
        self.assertEqual([r["status"] for r in res1.get_json()["results"]], ["rejected", "rejected"])

        # Even if merchant receives a forged voucher claiming rishi@airupi, merchant sync rejects it
        res2 = merch_client.post("/api/sync/merchant", json={"deviceId": "MERCH", "records": [forged_rishi]})
        self.assertEqual(res2.get_json()["results"][0]["status"], "rejected")

        # Attacker user tries to submit voucher claiming sender@airupi
        attacker_client, attacker_priv, _ = self.register_bound_user("attacker_b")
        impersonated = sign_voucher(attacker_priv, "sender@airupi", "merchant@airupi", 400, 3003)
        res3 = attacker_client.post("/api/sync/payer", json={"deviceId": "EVIL", "records": [impersonated]})
        self.assertEqual(res3.get_json()["results"][0]["status"], "rejected")

        # Valid rishi key still works legitimately
        rishi_priv = Ed25519PrivateKey.from_private_bytes(self.server.get_user_seed("rishi"))
        legit_rishi = sign_voucher(rishi_priv, "rishi@airupi", "merchant@airupi", 250, 3004)
        self.assertEqual(rishi_client.post("/api/sync/payer", json={"deviceId": "R", "records": [legit_rishi]}).get_json()["results"][0]["status"], "received")
        self.assertEqual(merch_client.post("/api/sync/merchant", json={"deviceId": "M", "records": [legit_rishi]}).get_json()["results"][0]["status"], "received")

        after = self.balances()
        self.assertEqual(after["rishi"], before["rishi"] - 250)
        self.assertEqual(after["merchant"], before["merchant"] + 250)

    # ------------------------------------------------------------------
    # 5. Scenario C & Unauthorized Participant Submission
    # ------------------------------------------------------------------
    def test_06_scenario_c_unauthorized_sync_and_merchant_mismatch(self):
        alice_client, alice_priv, _ = self.register_bound_user("alice_c")
        bob_client, _, _ = self.register_bound_user("bob_c")
        eve_client, _, _ = self.register_bound_user("eve_c")
        anon = self.app.test_client()
        before = self.balances()

        voucher = sign_voucher(alice_priv, "alice_c@airupi", "bob_c@airupi", 300, 1)

        # Unauthenticated attacker cannot sync
        self.assertEqual(anon.post("/api/sync/payer", json={"records": [voucher]}).status_code, 401)
        self.assertEqual(anon.post("/api/sync/merchant", json={"records": [voucher]}).status_code, 401)

        # Alice cannot self-submit as merchant to force settlement without Bob
        res_p = alice_client.post("/api/sync/payer", json={"records": [voucher]}).get_json()["results"][0]["status"]
        res_fake_m = alice_client.post("/api/sync/merchant", json={"records": [voucher]}).get_json()["results"][0]["status"]
        self.assertEqual(res_p, "received")
        self.assertEqual(res_fake_m, "rejected")

        # Unrelated third party Eve cannot submit as merchant OR as payer
        self.assertEqual(eve_client.post("/api/sync/merchant", json={"records": [voucher]}).get_json()["results"][0]["status"], "rejected")
        self.assertEqual(eve_client.post("/api/sync/payer", json={"records": [voucher]}).get_json()["results"][0]["status"], "rejected")

        # Bob cannot forge payer sync on Alice's behalf
        self.assertEqual(bob_client.post("/api/sync/payer", json={"records": [voucher]}).get_json()["results"][0]["status"], "rejected")

        # Balances untouched until Bob actually syncs /api/sync/merchant
        self.assertEqual(self.balances(), before)

    # ------------------------------------------------------------------
    # 6. Scenario D & E — Replay & Concurrent Settlement
    # ------------------------------------------------------------------
    def test_07_scenario_d_and_e_replay_and_concurrent_settlement(self):
        alice_client, alice_priv, _ = self.register_bound_user("alice_conc")
        bob_client, _, _ = self.register_bound_user("bob_conc")
        before = self.balances()

        v1 = sign_voucher(alice_priv, "alice_conc@airupi", "bob_conc@airupi", 500, 10)
        v2 = sign_voucher(alice_priv, "alice_conc@airupi", "bob_conc@airupi", 700, 11)
        # Strict single-pending-payment rule rejects a simultaneous second unresolved voucher in the same batch
        p_res = alice_client.post("/api/sync/payer", json={"records": [v1, v2]}).get_json()["results"]
        self.assertEqual([r["status"] for r in p_res], ["received", "rejected"])

        # Multiple concurrent merchant threads hitting /api/sync/merchant + /api/user/transactions for v1
        merchant_sessions = [self.login("bob_conc", "password123") for _ in range(4)]
        start = Barrier(5)

        def submit_merchant(idx):
            start.wait(timeout=10)
            res = merchant_sessions[idx].post("/api/sync/merchant", json={"deviceId": f"M{idx}", "records": [v1]})
            return [r["status"] for r in res.get_json()["results"]]

        def poll_txs():
            start.wait(timeout=10)
            return alice_client.get("/api/user/transactions").status_code

        with ThreadPoolExecutor(max_workers=5) as pool:
            futs = [pool.submit(submit_merchant, i) for i in range(4)]
            poll_fut = pool.submit(poll_txs)
            m_results = [f.result() for f in futs]
            poll_code = poll_fut.result()

        self.assertEqual(poll_code, 200)
        # Exactly one thread received nonce 10; others got already_received
        nonce10_statuses = [r[0] for r in m_results]
        self.assertEqual(nonce10_statuses.count("received"), 1)
        self.assertEqual(nonce10_statuses.count("already_received"), 3)

        # Replay multiple times after settlement
        for _ in range(3):
            self.assertEqual(bob_client.post("/api/sync/merchant", json={"records": [v1]}).get_json()["results"][0]["status"], "already_received")
            self.assertEqual(alice_client.post("/api/sync/payer", json={"records": [v1]}).get_json()["results"][0]["status"], "already_received")

        # After v1 settles, pending lock releases and v2 can now be synced and settled cleanly
        self.assertEqual(alice_client.post("/api/sync/payer", json={"records": [v2]}).get_json()["results"][0]["status"], "received")
        self.assertEqual(bob_client.post("/api/sync/merchant", json={"records": [v2]}).get_json()["results"][0]["status"], "received")

        after = self.balances()
        self.assertEqual(after["alice_conc"], before["alice_conc"] - 1200)
        self.assertEqual(after["bob_conc"], before["bob_conc"] + 1200)

    # ------------------------------------------------------------------
    # 7. Scenario F — Offline Overspending + Pending Reservations
    # ------------------------------------------------------------------
    def test_08_scenario_f_offline_overspend_ledger_integrity(self):
        alice_client, alice_priv, _ = self.register_bound_user("alice_over")
        m1_client, _, _ = self.register_bound_user("merch_over_1")
        m2_client, _, _ = self.register_bound_user("merch_over_2")

        # Alice starts with 10,000; signs two 7,000 vouchers across isolated offline devices (combined 14,000 > 10,000)
        v1 = sign_voucher(alice_priv, "alice_over@airupi", "merch_over_1@airupi", 7000, 1)
        v2 = sign_voucher(alice_priv, "alice_over@airupi", "merch_over_2@airupi", 7000, 2)

        # Single-pending-payment lock rejects v2 while v1 is unresolved
        res_batch = alice_client.post("/api/sync/payer", json={"records": [v1, v2]}).get_json()["results"]
        self.assertEqual([r["status"] for r in res_batch], ["received", "rejected"])
        m1_client.post("/api/sync/merchant", json={"records": [v1]})

        # Even if offline device 2 later submits pre-signed v2 after v1 settled, server refuses overdraft
        alice_client.post("/api/sync/payer", json={"records": [v2]})
        m2_client.post("/api/sync/merchant", json={"records": [v2]})

        bals = self.balances()
        self.assertEqual(bals["alice_over"], 3000)
        self.assertEqual(bals["merch_over_1"], 17000)
        self.assertEqual(bals["merch_over_2"], 10000)  # Second voucher must NOT settle or make balance negative

        with closing(self.server.get_db()) as db:
            statuses = dict(db.execute("SELECT nonce, status FROM settlements WHERE payer_vpa='alice_over@airupi'").fetchall())
        self.assertEqual(statuses[1], "settled")
        self.assertEqual(statuses[2], "failed_insufficient_funds")

        # Verify client JS spendableBalance also accounts for pending outgoing vouchers (if Node is available)
        node_bin = shutil.which("node")
        if node_bin:
            repo_dir = os.path.dirname(os.path.abspath(__file__))
            js_test = r"""
const fs = require('fs');
const script = fs.readFileSync('static/js/app.js', 'utf8');
const storage = new Map();
const localStorage = { getItem: k => storage.get(k) ?? null, setItem: (k, v) => storage.set(k, v), removeItem: k => storage.delete(k) };
const extract = (s, e) => script.slice(script.indexOf(s), script.indexOf(e, script.indexOf(s)));
const harness = (store) => new Function('localStorage', `
  let currentUser = {username:'alice', vpa:'alice@airupi', balance:10000};
  let serverTxList = [];
  let activePendingLock = null;
  let cachedLedgers = { payer: [], merchant: [] };
  const safeJsonParse = (r, f) => { try { return r ? JSON.parse(r) : f; } catch(_) { return f; } };
  const idbPut = async () => true;
  const idbDelete = async () => true;
  const txIdentity = tx => (tx.pub || tx.pub_key) + ':' + (tx.n !== undefined ? tx.n : tx.nonce);
  ${extract('const TERMINAL_STATES = new Set', 'let currentUser =')}
  ${extract('function scopedLedgerLsKey', 'function lockIdentity')}
  ${extract('function scopedPendingLockLsKey', 'function renderSendLockState')}
  ${extract('function getLocalLedger', 'async function persistLedgerDurable')}
  ${extract('function getPendingOutgoingAmount', 'function renderBalance')}
  return { saveLocalLedger, getPendingOutgoingAmount, getSpendableBalance };
`)(store);
const api = harness(localStorage);
api.saveLocalLedger('payer', [
  {payer:'alice@airupi', payee:'m1@airupi', pub:'p', n:1, amt:7000, status:'pending'},
  {payer:'alice@airupi', payee:'m2@airupi', pub:'p', n:2, amt:500, status:'failed_insufficient_funds'}
]);
if (api.getPendingOutgoingAmount() !== 7000) process.exit(2);
if (api.getSpendableBalance() !== 3000) process.exit(3);
// Simulate second device with empty localStorage but populated serverTxList
const apiDevice2 = new Function('localStorage', `
  let currentUser = {username:'alice', vpa:'alice@airupi', balance:10000};
  let serverTxList = [{payer:'alice@airupi', payee:'m1@airupi', pub_key:'p', nonce:1, amount:7000, status:'awaiting_recipient'}];
  let activePendingLock = null;
  let cachedLedgers = { payer: [], merchant: [] };
  const safeJsonParse = (r, f) => { try { return r ? JSON.parse(r) : f; } catch(_) { return f; } };
  const idbPut = async () => true;
  const idbDelete = async () => true;
  const txIdentity = tx => (tx.pub || tx.pub_key) + ':' + (tx.n !== undefined ? tx.n : tx.nonce);
  ${extract('const TERMINAL_STATES = new Set', 'let currentUser =')}
  ${extract('function scopedLedgerLsKey', 'function lockIdentity')}
  ${extract('function scopedPendingLockLsKey', 'function renderSendLockState')}
  ${extract('function getLocalLedger', 'async function persistLedgerDurable')}
  ${extract('function getPendingOutgoingAmount', 'function renderBalance')}
  return { getPendingOutgoingAmount, getSpendableBalance };
`)({ getItem: () => null, setItem: () => {}, removeItem: () => {} });
if (apiDevice2.getPendingOutgoingAmount() !== 7000) process.exit(4);
if (apiDevice2.getSpendableBalance() !== 3000) process.exit(5);
"""
            res = subprocess.run([node_bin, "-e", js_test], cwd=repo_dir, capture_output=True, text=True, timeout=10)
            self.assertEqual(res.returncode, 0, res.stderr)

    # ------------------------------------------------------------------
    # 8. Scenario G — Insufficient Funds & Safe Retry After Funding
    # ------------------------------------------------------------------
    def test_09_scenario_g_insufficient_funds_retryable_after_topup(self):
        alice_client, alice_priv, _ = self.register_bound_user("alice_retry")
        bob_client, bob_priv, _ = self.register_bound_user("bob_retry")
        admin_client = self.login("admin", "admin123")

        # Alice has 10,000, tries to settle 14,000
        v_big = sign_voucher(alice_priv, "alice_retry@airupi", "bob_retry@airupi", 14000, 1)
        alice_client.post("/api/sync/payer", json={"records": [v_big]})
        bob_client.post("/api/sync/merchant", json={"records": [v_big]})

        bals = self.balances()
        self.assertEqual(bals["alice_retry"], 10000)
        self.assertEqual(bals["bob_retry"], 10000)

        with closing(self.server.get_db()) as db:
            row = db.execute("SELECT status, retry_count FROM settlements WHERE payer_vpa='alice_retry@airupi'").fetchone()
            self.assertEqual(row["status"], "failed_insufficient_funds")
            self.assertEqual(row["retry_count"], 1)

        # Retry before funding -> still fails, retry_count increments, balances unchanged
        self.assertEqual(admin_client.post("/api/settlement/process").status_code, 200)
        self.assertEqual(self.balances()["alice_retry"], 10000)

        # Bob sends Alice 5,000 legitimately -> Alice now has 15,000 -> failed voucher cleanly settles to 1,000!
        v_fund = sign_voucher(bob_priv, "bob_retry@airupi", "alice_retry@airupi", 5000, 1)
        bob_client.post("/api/sync/payer", json={"records": [v_fund]})
        alice_client.post("/api/sync/merchant", json={"records": [v_fund]})

        bals_after = self.balances()
        self.assertEqual(bals_after["alice_retry"], 1000)
        self.assertEqual(bals_after["bob_retry"], 19000)

        # Subsequent retries never double-settle
        self.assertEqual(admin_client.post("/api/settlement/process").status_code, 200)
        self.assertEqual(self.balances(), bals_after)

    # ------------------------------------------------------------------
    # 9. Scenario H — Unknown Payer & Malformed/Future/Sub-identity Checks
    # ------------------------------------------------------------------
    def test_10_scenario_h_unknown_payer_and_malformed_inputs(self):
        merch_client = self.login("merchant", "merchant123")
        before = self.balances()

        ghost_priv = Ed25519PrivateKey.generate()
        v_ghost = sign_voucher(ghost_priv, "ghost@airupi", "merchant@airupi", 999, 1)
        res = merch_client.post("/api/sync/merchant", json={"records": [v_ghost]}).get_json()["results"][0]
        self.assertEqual(res["status"], "rejected")

        # Unknown recipient also rejected even when signed by legitimate bound payer
        alice_client, alice_priv, _ = self.register_bound_user("alice_h")
        v_bad_payee = sign_voucher(alice_priv, "alice_h@airupi", "nobody@airupi", 100, 1)
        self.assertEqual(alice_client.post("/api/sync/payer", json={"records": [v_bad_payee]}).get_json()["results"][0]["status"], "rejected")

        # Self-payment rejected
        v_self = sign_voucher(alice_priv, "alice_h@airupi", "alice_h@airupi", 100, 2)
        self.assertEqual(alice_client.post("/api/sync/payer", json={"records": [v_self]}).get_json()["results"][0]["status"], "rejected")

        # Future timestamp > now + 300 rejected
        v_future = sign_voucher(alice_priv, "alice_h@airupi", "merchant@airupi", 100, 3, ts=int(time.time()) + 3600)
        self.assertEqual(alice_client.post("/api/sync/payer", json={"records": [v_future]}).get_json()["results"][0]["status"], "rejected")

        with closing(self.server.get_db()) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM settlements").fetchone()[0], 0)
        self.assertEqual(self.balances()["merchant"], before["merchant"])

    # ------------------------------------------------------------------
    # 10. Key Enrollment Security & Replacement Protection
    # ------------------------------------------------------------------
    def test_11_key_enrollment_replacement_collision_and_pop(self):
        alice_client, alice_priv, alice_pub = self.register_bound_user("alice_key")
        other_priv = Ed25519PrivateKey.generate()
        other_pub = base64.b64encode(other_priv.public_key().public_bytes_raw()).decode("ascii")

        # Bound user cannot replace their key
        self.assertEqual(alice_client.post("/api/auth/enroll-key", json={"pub_key": other_pub}).status_code, 409)
        # Idempotent re-enrollment of own bound key returns 200
        self.assertEqual(alice_client.post("/api/auth/enroll-key", json={"pub_key": alice_pub}).status_code, 200)

        # Registering with duplicate public key or malformed 44-char key is rejected
        dup_reg = self.app.test_client().post(
            "/api/auth/register",
            json={"name": "Thief", "username": "thief_key", "password": "password123", "pub_key": alice_pub},
        )
        self.assertEqual(dup_reg.status_code, 409)
        bad_reg = self.app.test_client().post(
            "/api/auth/register",
            json={"name": "Bad Key", "username": "badkey_reg", "password": "password123", "pub_key": "!" * 44},
        )
        self.assertEqual(bad_reg.status_code, 400)

        # Legacy unbound API registration (without pub_key) enforces password + PoP once, then locks
        unbound_client = self.app.test_client()
        r_unb = unbound_client.post(
            "/api/auth/register",
            json={"name": "Unbound User", "username": "unbound1", "password": "password123"},
        )
        self.assertEqual(r_unb.status_code, 201)
        new_priv = Ed25519PrivateKey.generate()
        new_pub = base64.b64encode(new_priv.public_key().public_bytes_raw()).decode("ascii")
        # Collision with Alice's pub_key blocked
        self.assertEqual(unbound_client.post("/api/auth/enroll-key", json={"pub_key": alice_pub, "password": "password123"}).status_code, 409)
        # Wrong password blocked
        pop_sig = base64.b64encode(new_priv.sign(f"ENROLL:unbound1@airupi:{new_pub}".encode("utf-8"))).decode("ascii")
        self.assertEqual(unbound_client.post("/api/auth/enroll-key", json={"pub_key": new_pub, "password": "wrong", "sig": pop_sig}).status_code, 403)
        # Missing/wrong PoP signature blocked
        self.assertEqual(unbound_client.post("/api/auth/enroll-key", json={"pub_key": new_pub, "password": "password123", "sig": "bad"}).status_code, 400)
        # Valid first-time enrollment succeeds and locks key_bound=1
        self.assertEqual(unbound_client.post("/api/auth/enroll-key", json={"pub_key": new_pub, "password": "password123", "sig": pop_sig}).status_code, 200)
        # Subsequent replacement blocked
        self.assertEqual(unbound_client.post("/api/auth/enroll-key", json={"pub_key": other_pub, "password": "password123", "sig": pop_sig}).status_code, 409)

    # ------------------------------------------------------------------
    # 11. Atomic Rollback on Failed Credit / Mid-Settlement Fault
    # ------------------------------------------------------------------
    def test_12_atomic_rollback_on_settlement_fault(self):
        alice_client, alice_priv, _ = self.register_bound_user("alice_atom")
        bob_client, _, _ = self.register_bound_user("bob_atom")
        before = self.balances()

        voucher = sign_voucher(alice_priv, "alice_atom@airupi", "bob_atom@airupi", 600, 1)
        self.assertEqual(alice_client.post("/api/sync/payer", json={"records": [voucher]}).get_json()["results"][0]["status"], "received")

        with closing(self.server.get_db()) as db:
            db.execute("""
                CREATE TRIGGER abort_credit BEFORE UPDATE OF balance ON users
                WHEN NEW.balance > OLD.balance
                BEGIN
                    SELECT RAISE(ABORT, 'simulated credit failure');
                END
            """)
            db.commit()

        try:
            with self.assertRaises(sqlite3.IntegrityError):
                bob_client.post("/api/sync/merchant", json={"records": [voucher]})
            # Payer was NOT debited AND merchant observation rolled back cleanly
            self.assertEqual(self.balances(), before)
            with closing(self.server.get_db()) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM merchant_transactions WHERE payer='alice_atom@airupi'").fetchone()[0], 0)
                self.assertEqual(db.execute("SELECT COUNT(*) FROM settlements WHERE payer_vpa='alice_atom@airupi'").fetchone()[0], 0)
        finally:
            with closing(self.server.get_db()) as db:
                db.execute("DROP TRIGGER IF EXISTS abort_credit")
                db.commit()

        # After recovery, clean sync settles once accurately
        self.assertEqual(bob_client.post("/api/sync/merchant", json={"records": [voucher]}).get_json()["results"][0]["status"], "received")
        after = self.balances()
        self.assertEqual(after["alice_atom"], before["alice_atom"] - 600)
        self.assertEqual(after["bob_atom"], before["bob_atom"] + 600)

    # ------------------------------------------------------------------
    # 12. Historical Unauthenticated Row Protection
    # ------------------------------------------------------------------
    def test_13_legacy_unsubmitted_rows_cannot_settle_without_auth_owner(self):
        alice_client, alice_priv, alice_pub = self.register_bound_user("alice_leg")
        bob_client, _, _ = self.register_bound_user("bob_leg")
        before = self.balances()

        v = sign_voucher(alice_priv, "alice_leg@airupi", "bob_leg@airupi", 200, 1)
        with closing(self.server.get_db()) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT INTO payer_transactions (device_id,payer,payee,amount,nonce,timestamp,pub_key,signature,received_at,submitted_by) VALUES (?,?,?,?,?,?,?,?,?,NULL)",
                ("LEGACY", v["payer"], v["payee"], v["amt"], v["n"], v["t"], v["pub"], v["sig"], 1700000000),
            )
            db.execute(
                "INSERT INTO merchant_transactions (device_id,payer,payee,amount,nonce,timestamp,pub_key,signature,received_at,submitted_by) VALUES (?,?,?,?,?,?,?,?,?,NULL)",
                ("LEGACY", v["payer"], v["payee"], v["amt"], v["n"], v["t"], v["pub"], v["sig"], 1700000000),
            )
            db.commit()

        admin_client = self.login("admin", "admin123")
        self.assertEqual(admin_client.post("/api/settlement/process").status_code, 200)
        self.assertEqual(self.balances(), before)

        # Authenticated owners retrying exact same legacy records cleanly backfill submitted_by and settle once
        self.assertEqual(alice_client.post("/api/sync/payer", json={"records": [v]}).get_json()["results"][0]["status"], "already_received")
        self.assertEqual(bob_client.post("/api/sync/merchant", json={"records": [v]}).get_json()["results"][0]["status"], "already_received")
        after = self.balances()
        self.assertEqual(after["alice_leg"], before["alice_leg"] - 200)
        self.assertEqual(after["bob_leg"], before["bob_leg"] + 200)


if __name__ == "__main__":
    unittest.main()
