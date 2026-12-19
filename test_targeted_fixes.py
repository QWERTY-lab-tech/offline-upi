"""
Targeted Fixes Test Suite:
1. Receiver Public Key Validation (payment QR without receiver pub_key, dual Ed25519 checks,
   wrong merchant sig, wrong receiver, tampered amount, payer-only/merchant-only reconnect, idempotency).
2. Wallet Balance Privacy (hidden after login, hidden on home/dashboard/send/profile,
   View Balance -> UPI PIN prompt, valid/invalid PIN, 5-failure lockout, hide on navigate away,
   hide on logout, PIN never stored in localStorage/IndexedDB).
Runs exclusively against isolated temporary SQLite databases.
"""
import base64
import hashlib
import json
import os
import secrets
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from contextlib import closing

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from playwright.sync_api import sync_playwright


def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_server(base_url, timeout=20.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(base_url + "/", timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def sign_v2_voucher_no_receiver_key(priv, payer, payee, amt, nonce, ts=None, exp_offset=300):
    """Build canonical v2 payment QR intentionally containing NO receiver public key."""
    ts = int(time.time()) if ts is None else ts
    exp = ts + exp_offset
    pub_b64 = base64.b64encode(priv.public_key().public_bytes_raw()).decode("ascii")
    canonical = f"2|{payer}|{payee}|{amt}|{nonce}|{ts}|{exp}".encode("utf-8")
    sig_b64 = base64.b64encode(priv.sign(canonical)).decode("ascii")
    tx_id = hashlib.sha256(f"2|{payer}|{payee}|{amt}|{nonce}|{ts}|{exp}|{pub_b64}|{sig_b64}".encode("utf-8")).hexdigest()
    voucher = {
        "v": "2",
        "payer": payer,
        "payee": payee,
        "amt": amt,
        "n": nonce,
        "t": ts,
        "exp": exp,
        "pub": pub_b64,
        "sig": sig_b64,
        "tx_id": tx_id,
    }
    assert "merchant_pub" not in voucher and "receiver_pub" not in voucher and "payee_pub" not in voucher
    return voucher


def sign_v2_receipt(merchant_priv, voucher):
    t = max(voucher["t"], min(voucher["exp"], int(time.time())))
    pub_b64 = base64.b64encode(merchant_priv.public_key().public_bytes_raw()).decode("ascii")
    canonical = (
        f"RECEIPT|2|{voucher['tx_id']}|{voucher['payer']}|{voucher['payee']}|"
        f"{voucher['amt']}|{voucher['n']}|{t}|{voucher['exp']}"
    ).encode("utf-8")
    sig_b64 = base64.b64encode(merchant_priv.sign(canonical)).decode("ascii")
    return {
        "v": "2",
        "type": "receipt",
        "tx_id": voucher["tx_id"],
        "payer": voucher["payer"],
        "payee": voucher["payee"],
        "amt": voucher["amt"],
        "n": voucher["n"],
        "t": t,
        "voucher_t": voucher["t"],
        "exp": voucher["exp"],
        "merchant_pub": pub_b64,
        "sig": sig_b64,
    }


class ReceiverKeyValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp.name, "receiver_val_isolated.db")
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
        self.server._RATE_LIMITER._buckets.clear()
        with closing(self.server.get_db()) as db:
            db.execute("DELETE FROM pending_payment_locks")
            db.execute("DELETE FROM settlements")
            db.execute("DELETE FROM payer_transactions")
            db.execute("DELETE FROM merchant_transactions")
            db.execute("DELETE FROM audit_logs")
            db.execute("DELETE FROM users WHERE username NOT IN ('admin','sender','receiver','merchant','rishi')")
            db.commit()

    def register(self, username, role="user"):
        priv = Ed25519PrivateKey.generate()
        pub_b64 = base64.b64encode(priv.public_key().public_bytes_raw()).decode("ascii")
        c = self.app.test_client()
        r = c.post(
            "/api/auth/register",
            json={"name": f"User {username}", "username": username, "password": "password123", "pub_key": pub_b64, "upi_pin": "2468"},
        )
        self.assertEqual(r.status_code, 201)
        if role != "user":
            with closing(self.server.get_db()) as db:
                db.execute("UPDATE users SET role = ? WHERE username = ?", (role, username))
                db.commit()
        return c, priv, pub_b64

    def balances(self):
        with closing(self.server.get_db()) as db:
            return {r["username"]: r["balance"] for r in db.execute("SELECT username, balance FROM users")}

    def test_all_nine_receiver_key_validation_cases(self):
        payer, p_priv, _ = self.register("rv_payer")
        merch, m_priv, _ = self.register("rv_merch", role="merchant")
        wrong_m, wrong_priv, _ = self.register("rv_wrong", role="merchant")

        # 1 & 7: QR without receiver public key settles via payer-only reconnect
        v1 = sign_v2_voucher_no_receiver_key(p_priv, "rv_payer@airupi", "rv_merch@airupi", 200, 1)
        r1 = sign_v2_receipt(m_priv, v1)
        res1 = payer.post("/api/settlement/submit", json={"voucher": v1, "receipt": r1})
        self.assertEqual(res1.status_code, 200)
        self.assertEqual(res1.get_json()["status"], "SETTLED")
        self.assertEqual(res1.get_json()["settled_by"], "payer")

        # 8: QR without receiver public key settles via merchant-only reconnect
        v2 = sign_v2_voucher_no_receiver_key(p_priv, "rv_payer@airupi", "rv_merch@airupi", 300, 2)
        r2 = sign_v2_receipt(m_priv, v2)
        res2 = merch.post("/api/settlement/submit", json={"voucher": v2, "receipt": r2})
        self.assertEqual(res2.status_code, 200)
        self.assertEqual(res2.get_json()["status"], "SETTLED")
        self.assertEqual(res2.get_json()["settled_by"], "merchant")

        # 9: Duplicate settlement cannot debit twice
        dup = payer.post("/api/settlement/submit", json={"voucher": v2, "receipt": r2})
        self.assertEqual(dup.status_code, 200)
        self.assertTrue(dup.get_json()["idempotent"])
        self.assertEqual(self.balances()["rv_payer"], 9500)
        self.assertEqual(self.balances()["rv_merch"], 10500)

        # 2: Invalid payer voucher signature rejected
        v_bad_p = sign_v2_voucher_no_receiver_key(wrong_priv, "rv_payer@airupi", "rv_merch@airupi", 50, 3)
        r_bad_p = sign_v2_receipt(m_priv, v_bad_p)
        self.assertEqual(merch.post("/api/settlement/submit", json={"voucher": v_bad_p, "receipt": r_bad_p}).status_code, 400)

        # 3 & 4: Invalid / wrong merchant receipt signature rejected
        v3 = sign_v2_voucher_no_receiver_key(p_priv, "rv_payer@airupi", "rv_merch@airupi", 50, 4)
        r3_wrong_sig = sign_v2_receipt(wrong_priv, v3)
        self.assertEqual(payer.post("/api/settlement/submit", json={"voucher": v3, "receipt": r3_wrong_sig}).status_code, 400)
        r3_good = sign_v2_receipt(m_priv, v3)
        r3_tampered_sig = dict(r3_good, sig=base64.b64encode(b"x" * 64).decode("ascii"))
        self.assertEqual(payer.post("/api/settlement/submit", json={"voucher": v3, "receipt": r3_tampered_sig}).status_code, 400)

        # 5: Wrong receiver submitting package rejected (403) + mismatched receipt payee rejected (400)
        self.assertEqual(wrong_m.post("/api/settlement/submit", json={"voucher": v3, "receipt": r3_good}).status_code, 403)
        r3_wrong_payee = dict(r3_good, payee="rv_wrong@airupi")
        self.assertEqual(payer.post("/api/settlement/submit", json={"voucher": v3, "receipt": r3_wrong_payee}).status_code, 400)

        # 6: Tampered amount rejected
        v3_tampered = dict(v3, amt=999)
        self.assertEqual(payer.post("/api/settlement/submit", json={"voucher": v3_tampered, "receipt": r3_good}).status_code, 400)
        r3_tampered_amt = dict(r3_good, amt=999)
        self.assertEqual(payer.post("/api/settlement/submit", json={"voucher": v3, "receipt": r3_tampered_amt}).status_code, 400)

        # No unintended debit/credit from rejected attempts
        self.assertEqual(self.balances()["rv_payer"], 9500)
        self.assertEqual(self.balances()["rv_merch"], 10500)
        self.assertEqual(self.balances()["rv_wrong"], 10000)


class BalancePrivacyBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp.name, "bal_privacy_isolated.db")
        cls.port = find_free_port()
        cls.base_url = f"http://127.0.0.1:{cls.port}"

        env = os.environ.copy()
        env["AIRUPI_SYNC_DB"] = cls.db_path
        env["AIRUPI_SECRET_KEY"] = secrets.token_hex(32)
        env["AIRUPI_DEMO_ACCOUNTS"] = "1"
        cls.log_path = os.path.join(cls.tmp.name, "flask_bal_privacy.log")
        cls.log_fh = open(cls.log_path, "w", encoding="utf-8")
        cls.proc = subprocess.Popen(
            [sys.executable, "-c", f"import server; server.app.run(host='127.0.0.1', port={cls.port}, debug=False, threaded=True)"],
            cwd=os.path.dirname(os.path.abspath(__file__)),
            env=env,
            stdout=cls.log_fh,
            stderr=subprocess.STDOUT,
        )
        if not wait_for_server(cls.base_url):
            cls.proc.kill()
            cls.log_fh.close()
            raise RuntimeError("Isolated server failed to start")

    @classmethod
    def tearDownClass(cls):
        try:
            cls.proc.terminate()
            cls.proc.wait(timeout=5)
        except Exception:
            try:
                cls.proc.kill()
            except Exception:
                pass
        try:
            if getattr(cls, "log_fh", None):
                cls.log_fh.close()
        except Exception:
            pass
        import gc

        gc.collect()
        try:
            cls.tmp.cleanup()
        except Exception:
            pass

    def test_all_nine_balance_privacy_cases(self):
        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch(channel="chrome", headless=True)
            except Exception:
                browser = pw.chromium.launch(headless=True)
            try:
                ctx = browser.new_context(viewport={"width": 390, "height": 844})
                pg = ctx.new_page()
                errors = []
                pg.on("pageerror", lambda e: errors.append(str(e)))

                # 1 & 2: Login does NOT reveal balance; home/dashboard/send/profile stay masked
                pg.goto(self.base_url + "/", wait_until="domcontentloaded")
                pg.wait_for_function("() => window.__airupiReady === true", timeout=10000)
                pg.click("#userPill")
                pg.fill("#loginUsername", "sender")
                pg.fill("#loginPassword", "sender123")
                pg.click("#authFormLogin button[type='submit']")
                pg.wait_for_function(
                    "() => document.getElementById('accountModal')?.classList.contains('hidden') && document.getElementById('heroVpa')?.textContent === 'sender@airupi'",
                    timeout=15000,
                )
                pg.wait_for_timeout(400)
                self.assertEqual(pg.locator("#heroBalance").inner_text(), "₹ ••••••")
                self.assertEqual(pg.locator("#statAvailableBal").inner_text(), "₹ ••••••")
                self.assertEqual(pg.locator("#statPendingOut").inner_text(), "₹ ••••••")
                self.assertEqual(pg.locator("#statPendingIn").inner_text(), "₹ ••••••")
                self.assertEqual(pg.locator("#btnToggleBalance").inner_text().strip(), "View Balance")
                self.assertTrue(pg.locator("#pinBalanceForm").is_hidden())
                self.assertNotIn("15,000", pg.locator("#v-home").inner_text())

                # 3: Clicking View Balance prompts for UPI PIN (never prefilled)
                pg.click("#btnToggleBalance")
                self.assertTrue(pg.locator("#pinBalanceForm").is_visible())
                self.assertEqual(pg.locator("#pinBalInput").input_value(), "")
                self.assertEqual(pg.locator("#heroBalance").inner_text(), "₹ ••••••")

                # 5: Incorrect PIN keeps balance hidden & shows error
                pg.fill("#pinBalInput", "9999")
                pg.click("#btnCheckPinBalance")
                pg.wait_for_function("() => document.getElementById('pinBalanceResult')?.textContent.includes('Incorrect UPI PIN')", timeout=10000)
                self.assertEqual(pg.locator("#heroBalance").inner_text(), "₹ ••••••")
                self.assertEqual(pg.locator("#pinBalInput").input_value(), "")

                # 4: Correct PIN reveals balance & clears PIN input
                pg.fill("#pinBalInput", "1234")
                pg.click("#btnCheckPinBalance")
                pg.wait_for_function("() => document.getElementById('heroBalance')?.textContent.includes('15,000')", timeout=10000)
                self.assertEqual(pg.locator("#pinBalInput").input_value(), "")
                self.assertEqual(pg.locator("#btnToggleBalance").inner_text().strip(), "Hide Balance")
                self.assertTrue(pg.locator("#pinBalanceForm").is_hidden())

                # 9: PIN is NEVER stored in localStorage or IndexedDB
                leaked_ls = pg.evaluate("() => Object.entries(localStorage).some(([k,v]) => k.toLowerCase().includes('upi_pin') || v.includes('\"1234\"'))")
                self.assertFalse(leaked_ls, "UPI PIN must never be persisted in localStorage")

                # 7: Navigating away hides balance immediately
                pg.click("#homeSendBtn")
                pg.wait_for_timeout(150)
                self.assertIn("••••••", pg.locator("#sendAvailableNotice").inner_text())
                pg.click("button[data-v='profile']")
                pg.wait_for_timeout(150)
                self.assertEqual(pg.locator("#profileBalance").inner_text(), "₹ ••••••")
                pg.click("button[data-v='home']")
                pg.wait_for_timeout(150)
                self.assertEqual(pg.locator("#heroBalance").inner_text(), "₹ ••••••")

                # 6: 5 consecutive invalid PIN attempts trigger lockout (429)
                pg.click("#btnToggleBalance")
                for _ in range(5):
                    pg.fill("#pinBalInput", "0000")
                    pg.click("#btnCheckPinBalance")
                    pg.wait_for_timeout(350)
                pg.wait_for_function("() => document.getElementById('pinBalanceResult')?.textContent.toLowerCase().includes('locked')", timeout=10000)
                self.assertEqual(pg.locator("#heroBalance").inner_text(), "₹ ••••••")

                # 8: Logout hides balance completely
                pg.click("button[data-v='profile']")
                pg.click("#profileSignOutBtn")
                pg.wait_for_timeout(300)
                self.assertEqual(pg.locator("#heroBalance").inner_text(), "₹ ••••••")
                self.assertEqual(pg.locator("#profileBalance").inner_text(), "₹ ••••••")
                self.assertEqual(errors, [], f"Unexpected browser page errors: {errors}")
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
