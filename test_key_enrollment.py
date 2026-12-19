"""
Bound Signing Key Automatic Enrollment & Protection Test Suite (API + Playwright Chrome).
Runs exclusively against isolated temporary SQLite databases and ephemeral localhost ports.
NEVER touches live airupi_sync.db, bank.db, or port 5000.
"""
import base64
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


class KeyEnrollmentApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp.name, "enroll_api_isolated.db")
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

    def test_01_tampered_unauth_collision_and_overwrite_rejected(self):
        anon = self.app.test_client()
        priv_a = Ed25519PrivateKey.generate()
        pub_a = base64.b64encode(priv_a.public_key().public_bytes_raw()).decode("ascii")
        priv_b = Ed25519PrivateKey.generate()
        pub_b = base64.b64encode(priv_b.public_key().public_bytes_raw()).decode("ascii")

        # Unauthenticated enrollment blocked
        self.assertEqual(anon.post("/api/auth/enroll-key", json={"pub_key": pub_a}).status_code, 401)

        # Tampered / malformed public keys rejected at register and enroll
        self.assertEqual(
            anon.post("/api/auth/register", json={"name": "Bad Key", "username": "badkey1", "password": "password123", "pub_key": "not-valid-b64"}).status_code,
            400,
        )
        # Valid unbound account (no pub_key)
        c_unbound = self.app.test_client()
        reg_u = c_unbound.post("/api/auth/register", json={"name": "Unbound User", "username": "unbound1", "password": "password123", "upi_pin": "2468"})
        self.assertEqual(reg_u.status_code, 201)
        self.assertFalse(reg_u.get_json()["user"]["key_bound"])
        self.assertEqual(c_unbound.post("/api/auth/enroll-key", json={"pub_key": "AAAA" * 11}).status_code, 400)

        # Bound user A
        c_a = self.app.test_client()
        reg_a = c_a.post("/api/auth/register", json={"name": "User A", "username": "enra1", "password": "password123", "pub_key": pub_a, "upi_pin": "1111"})
        self.assertEqual(reg_a.status_code, 201)
        self.assertTrue(reg_a.get_json()["user"]["key_bound"])

        # Same pub_key verify is idempotent and returns key_bound=True, already_bound=True
        sig_a = base64.b64encode(priv_a.sign(f"ENROLL:enra1@airupi:{pub_a}".encode("utf-8"))).decode("ascii")
        idem = c_a.post("/api/auth/enroll-key", json={"pub_key": pub_a, "password": "password123", "sig": sig_a})
        self.assertEqual(idem.status_code, 200)
        self.assertTrue(idem.get_json()["key_bound"])
        self.assertTrue(idem.get_json()["already_bound"])

        # Overwriting User A's already-bound key with key B rejected (409)
        sig_b_for_a = base64.b64encode(priv_b.sign(f"ENROLL:enra1@airupi:{pub_b}".encode("utf-8"))).decode("ascii")
        self.assertEqual(
            c_a.post("/api/auth/enroll-key", json={"pub_key": pub_b, "password": "password123", "sig": sig_b_for_a}).status_code,
            409,
        )

        # Unbound user trying to steal User A's public key rejected (409)
        self.assertEqual(
            c_unbound.post("/api/auth/enroll-key", json={"pub_key": pub_a, "password": "password123", "sig": sig_a}).status_code,
            409,
        )

        # Valid first-time PoP enrollment for unbound user succeeds with key_bound=True, already_bound=False
        sig_u = base64.b64encode(priv_b.sign(f"ENROLL:unbound1@airupi:{pub_b}".encode("utf-8"))).decode("ascii")
        ok = c_unbound.post("/api/auth/enroll-key", json={"pub_key": pub_b, "password": "password123", "sig": sig_u})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(ok.get_json()["pub_key"], pub_b)
        self.assertTrue(ok.get_json()["key_bound"])
        self.assertFalse(ok.get_json()["already_bound"])


class KeyEnrollmentBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp.name, "enroll_browser_isolated.db")
        cls.port = find_free_port()
        cls.base_url = f"http://127.0.0.1:{cls.port}"

        env = os.environ.copy()
        env["AIRUPI_SYNC_DB"] = cls.db_path
        env["AIRUPI_SECRET_KEY"] = secrets.token_hex(32)
        env["AIRUPI_DEMO_ACCOUNTS"] = "1"
        runner_code = (
            "import server; "
            f"server.app.run(host='127.0.0.1', port={cls.port}, debug=False, threaded=True)"
        )
        cls.log_path = os.path.join(cls.tmp.name, "flask_enroll_browser.log")
        cls.log_fh = open(cls.log_path, "w", encoding="utf-8")
        cls.proc = subprocess.Popen(
            [sys.executable, "-c", runner_code],
            cwd=os.path.dirname(os.path.abspath(__file__)),
            env=env,
            stdout=cls.log_fh,
            stderr=subprocess.STDOUT,
        )
        if not wait_for_server(cls.base_url):
            cls.proc.kill()
            cls.log_fh.close()
            out = open(cls.log_path, encoding="utf-8", errors="replace").read()
            raise RuntimeError(f"Enrollment test server failed:\n{out}")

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

    def ui_login(self, page, username, password):
        page.goto(self.base_url + "/", wait_until="domcontentloaded")
        page.wait_for_function("() => window.__airupiReady === true", timeout=10000)
        if page.locator("#topUserName").inner_text().strip() != "Sign In":
            page.click("button[data-v='profile']")
            page.click("#profileSignOutBtn")
            page.wait_for_timeout(300)
        else:
            page.click("#userPill")
        page.fill("#loginUsername", username)
        page.fill("#loginPassword", password)
        page.click("#authFormLogin button[type='submit']")
        page.wait_for_function(
            "() => document.getElementById('accountModal')?.classList.contains('hidden') && document.getElementById('heroVpa')?.textContent.includes('@')",
            timeout=15000,
        )
        page.wait_for_timeout(300)

    def db_user(self, username):
        con = sqlite3.connect(self.db_path)
        con.row_factory = sqlite3.Row
        row = con.execute("SELECT username, pub_key, key_bound, balance FROM users WHERE username = ?", (username,)).fetchone()
        con.close()
        return dict(row) if row else None

    def test_02_full_browser_enrollment_lifecycle(self):
        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch(channel="chrome", headless=True)
            except Exception:
                browser = pw.chromium.launch(headless=True)
            try:
                dev1_ctx = browser.new_context(viewport={"width": 390, "height": 844})
                dev2_ctx = browser.new_context(viewport={"width": 390, "height": 844})
                merch_ctx = browser.new_context(viewport={"width": 390, "height": 844})
                d1 = dev1_ctx.new_page()
                d2 = dev2_ctx.new_page()
                m1 = merch_ctx.new_page()
                errors = []
                for pg in (d1, d2, m1):
                    pg.on("pageerror", lambda err: errors.append(str(err)))

                # Scenario 1: Fresh account registration -> auto key gen -> auto enroll-key verify
                d1.goto(self.base_url + "/", wait_until="domcontentloaded")
                d1.wait_for_function("() => window.__airupiReady === true", timeout=10000)
                enroll_hits = {"count": 0}
                d1.on("response", lambda r: enroll_hits.__setitem__("count", enroll_hits["count"] + 1) if "/api/auth/enroll-key" in r.url and r.status == 200 else None)

                d1.click("#userPill")
                d1.click("#authTabBtnRegister")
                d1.fill("#regName", "Fresh Payer")
                d1.fill("#regUsername", "freshpayer")
                d1.fill("#regPassword", "FreshPass123")
                d1.fill("#regUpiPin", "2468")
                d1.click("#authFormRegister button[type='submit']")
                d1.wait_for_function("() => document.getElementById('heroVpa')?.textContent === 'freshpayer@airupi'", timeout=15000)
                d1.wait_for_timeout(400)

                self.assertGreaterEqual(enroll_hits["count"], 1, "Expected /api/auth/enroll-key confirmation on registration")
                self.assertEqual(d1.evaluate("() => window.getSigningKeyState()"), "ready")
                u_after_reg = self.db_user("freshpayer")
                self.assertEqual(u_after_reg["key_bound"], 1)
                original_pub = u_after_reg["pub_key"]
                # Confirm encrypted envelope exists in IndexedDB (not plaintext)
                has_env = d1.evaluate("""async () => {
                    const db = await new Promise(res => { const r = indexedDB.open('airupi_secure_store', 2); r.onsuccess = () => res(r.result); });
                    const rec = await new Promise(res => { const g = db.transaction('keys','readonly').objectStore('keys').get('freshpayer'); g.onsuccess = () => res(g.result); });
                    return !!rec && rec.v === 2 && rec.kdf === 'PBKDF2-SHA256' && !!rec.ciphertext;
                }""")
                self.assertTrue(has_env)

                # Scenario 2 & 4: Logout -> login on same device preserves exact key without replacement
                d1.click("button[data-v='profile']")
                d1.click("#profileSignOutBtn")
                d1.wait_for_timeout(300)
                self.ui_login(d1, "freshpayer", "FreshPass123")
                self.assertEqual(d1.evaluate("() => window.getSigningKeyState()"), "ready")
                self.assertEqual(self.db_user("freshpayer")["pub_key"], original_pub)

                # Scenario 6: Browser reload -> locked -> unlock with account password -> ready & sign works
                d1.reload(wait_until="domcontentloaded")
                d1.wait_for_function("() => window.__airupiReady === true", timeout=10000)
                d1.evaluate("() => window.navGo('send')")
                d1.wait_for_timeout(300)
                self.assertEqual(d1.evaluate("() => window.getSigningKeyState()"), "locked")
                self.assertTrue(d1.locator("#sendKeyPasswordWrap").is_visible())
                self.assertTrue(d1.locator("#signingKeyStatusBanner").is_visible())
                self.assertFalse(d1.locator("#btnMintVoucher").is_disabled())

                # Scenario 10: Complete payer-to-merchant payment flow after reload unlock!
                self.ui_login(m1, "merchant", "merchant123")
                d1.fill("#sendRecipient", "merchant@airupi")
                d1.fill("#sendAmount", "180")
                d1.fill("#sendUpiPin", "2468")
                d1.fill("#sendKeyPassword", "FreshPass123")
                d1.click("#btnMintVoucher")
                d1.wait_for_function(
                    "() => !document.getElementById('voucherQrContainer')?.classList.contains('hidden') && (window.getLocalLedger('payer')[0]?.n || 0) >= 1",
                    timeout=15000,
                )
                self.assertEqual(d1.evaluate("() => window.getSigningKeyState()"), "ready")
                v_paid = d1.evaluate("() => window.toCanonicalVoucher(window.getLocalLedger('payer')[0])")
                m1.evaluate("() => window.navGo('scan')")
                m1.evaluate("(txt) => window.processScannedQr(txt)", json.dumps(v_paid))
                m1.wait_for_function("() => !document.getElementById('successModal').classList.contains('hidden')", timeout=5000)
                m1.evaluate("() => window.dismissSuccessAndResume()")
                m1.wait_for_function(
                    "async () => { await window.refreshUserBalances(); return (JSON.parse(localStorage.getItem('airupi_auth_user')||'{}').balance) === 50180; }",
                    timeout=10000,
                )
                d1.wait_for_function(
                    "async () => { await window.refreshUserBalances(); return (JSON.parse(localStorage.getItem('airupi_auth_user')||'{}').balance) === 9820; }",
                    timeout=10000,
                )

                # Scenario 5: Second device logs into already-bound account -> receive-only, clear explanation, NEVER overwrites key!
                self.ui_login(d2, "freshpayer", "FreshPass123")
                d2.evaluate("() => window.navGo('send')")
                d2.wait_for_timeout(300)
                self.assertEqual(d2.evaluate("() => window.getSigningKeyState()"), "missing_bound_key")
                self.assertTrue(d2.locator("#btnMintVoucher").is_disabled())
                banner_txt = d2.locator("#signingKeyStatusBanner").inner_text()
                self.assertIn("another device", banner_txt.lower())
                self.assertIn("receive money", banner_txt.lower())
                self.assertEqual(self.db_user("freshpayer")["pub_key"], original_pub)

                # Scenario 3 & 7: Existing unbound account (created via API with no pub_key):
                # first fail enroll-key (500) -> verify disabled + actionable error -> remove fault -> retry enroll succeeds!
                reg_req = urllib.request.Request(
                    self.base_url + "/api/auth/register",
                    data=json.dumps({"name": "Legacy Unbound", "username": "legacyunb", "password": "LegacyPass123", "upi_pin": "1357"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(reg_req, timeout=5) as resp:
                    self.assertEqual(resp.status, 201)
                self.assertEqual(self.db_user("legacyunb")["key_bound"], 0)
                placeholder_pub = self.db_user("legacyunb")["pub_key"]

                # Block enroll-key temporarily to test Scenario 7 (failed enrollment)
                d2.route("**/api/auth/enroll-key", lambda route: route.fulfill(status=500, content_type="application/json", body=json.dumps({"error": "Simulated enrollment outage"})))
                self.ui_login(d2, "legacyunb", "LegacyPass123")
                d2.evaluate("() => window.navGo('send')")
                d2.wait_for_timeout(300)
                self.assertEqual(d2.evaluate("() => window.getSigningKeyState()"), "enrollment_failed")
                self.assertTrue(d2.locator("#btnMintVoucher").is_disabled())
                self.assertTrue(d2.locator("#retryEnrollWrap").is_visible())
                self.assertIn("Simulated enrollment outage", d2.locator("#signingKeyStatusDetails").inner_text())
                self.assertEqual(self.db_user("legacyunb")["key_bound"], 0)

                # Unblock enroll-key and click Enroll Device Key -> succeeds automatically (Scenario 3!)
                d2.unroute("**/api/auth/enroll-key")
                d2.fill("#enrollKeyPassword", "LegacyPass123")
                d2.click("#btnRetryEnrollKey")
                d2.wait_for_function("() => window.getSigningKeyState() === 'ready'", timeout=15000)
                self.assertFalse(d2.locator("#btnMintVoucher").is_disabled())
                u_enrolled = self.db_user("legacyunb")
                self.assertEqual(u_enrolled["key_bound"], 1)
                self.assertNotEqual(u_enrolled["pub_key"], placeholder_pub)

                # Confirm newly enrolled unbound account can actually sign a valid payment QR!
                d2.fill("#sendRecipient", "merchant@airupi")
                d2.fill("#sendAmount", "75")
                d2.fill("#sendUpiPin", "1357")
                d2.click("#btnMintVoucher")
                d2.wait_for_function("() => !document.getElementById('voucherQrContainer')?.classList.contains('hidden')", timeout=15000)
                v_unb = d2.evaluate("() => window.toCanonicalVoucher(window.getLocalLedger('payer')[0])")
                self.assertEqual(v_unb["pub"], u_enrolled["pub_key"])

                # Scenario 3b: Existing unbound account auto-enrolls immediately on login with zero user action
                reg_req2 = urllib.request.Request(
                    self.base_url + "/api/auth/register",
                    data=json.dumps({"name": "Auto Enroll User", "username": "legacyauto", "password": "AutoPass123", "upi_pin": "1357"}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(reg_req2, timeout=5) as resp:
                    self.assertEqual(resp.status, 201)
                self.assertEqual(self.db_user("legacyauto")["key_bound"], 0)
                auto_placeholder = self.db_user("legacyauto")["pub_key"]
                self.ui_login(d2, "legacyauto", "AutoPass123")
                self.assertEqual(d2.evaluate("() => window.getSigningKeyState()"), "ready")
                u_auto = self.db_user("legacyauto")
                self.assertEqual(u_auto["key_bound"], 1)
                self.assertNotEqual(u_auto["pub_key"], auto_placeholder)

                self.assertEqual(errors, [], f"Unexpected browser page errors: {errors}")
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
