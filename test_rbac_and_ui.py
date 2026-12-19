"""
Air-UPI RBAC, Security Hardening, Theme System, Responsive Layout & Multi-Role UI Suite.
Runs strictly against isolated temporary SQLite databases (never touches live DBs).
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

os.environ.setdefault("AIRUPI_SECRET_KEY", "test-rbac-ui-secret-key-min-32-chars-0001")
os.environ.setdefault("AIRUPI_DEMO_ACCOUNTS", "1")

import server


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
            time.sleep(0.2)
    return False


class RbacAndSecurityApiTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp.name, "rbac_test.db")
        self.prev_db = os.environ.get("AIRUPI_SYNC_DB")
        os.environ["AIRUPI_SYNC_DB"] = self.db_path
        server.init_sync_db()
        server._RATE_LIMITER._buckets.clear()

    def tearDown(self):
        if self.prev_db is not None:
            os.environ["AIRUPI_SYNC_DB"] = self.prev_db
        else:
            os.environ.pop("AIRUPI_SYNC_DB", None)
        import gc
        gc.collect()
        self.tmp.cleanup()

    def login(self, username, password):
        c = server.app.test_client()
        r = c.post("/api/auth/login", json={"username": username, "password": password})
        return c, r

    def test_01_role_isolation_and_privilege_escalation_blocked(self):
        # Public registration always forces role='user' even if client passes privileged roles
        for attempted_role in ("admin", "bank_operator", "merchant"):
            c = server.app.test_client()
            uname = f"cust_{attempted_role[:4]}"
            r = c.post("/api/auth/register", json={
                "name": f"Test {attempted_role}",
                "username": uname,
                "password": "password123",
                "role": attempted_role,
            })
            self.assertEqual(r.status_code, 201)
            self.assertEqual(r.get_json()["user"]["role"], "user")

        # Reserved usernames blocked
        c_res = server.app.test_client()
        for reserved in ("admin", "bank", "operator", "root", "system"):
            rr = c_res.post("/api/auth/register", json={"name": "Bad User", "username": reserved, "password": "password123"})
            self.assertEqual(rr.status_code, 400)

        sender_c, sr = self.login("sender", "sender123")
        self.assertEqual(sr.status_code, 200)
        merch_c, mr = self.login("merchant", "merchant123")
        self.assertEqual(mr.status_code, 200)
        bank_c, br = self.login("bank", "bank123")
        self.assertEqual(br.status_code, 200)
        self.assertEqual(br.get_json()["user"]["role"], "bank_operator")
        admin_c, ar = self.login("admin", "admin123")
        self.assertEqual(ar.status_code, 200)
        self.assertEqual(ar.get_json()["user"]["role"], "admin")

        # Customers & merchants blocked from ALL admin & bank endpoints
        for client in (sender_c, merch_c):
            for ep in ("/api/admin/overview", "/api/admin/users", "/api/admin/transactions", "/api/admin/merchant-requests", "/api/bank/overview", "/api/bank/settlements", "/api/bank/reconciliation", "/api/bank/audit"):
                self.assertEqual(client.get(ep).status_code, 403, f"Expected 403 on {ep}")
            self.assertEqual(client.post("/api/bank/settlement/process").status_code, 403)

        # Bank operator blocked from admin routes & wallet/payment routes
        for ep in ("/api/admin/overview", "/api/admin/users", "/api/admin/audit", "/api/admin/merchant-requests"):
            self.assertEqual(bank_c.get(ep).status_code, 403)
        self.assertEqual(bank_c.post("/api/wallet/balance", json={"upi_pin": "1234"}).status_code, 403)
        self.assertEqual(bank_c.get("/api/payments/pending").status_code, 403)
        self.assertEqual(bank_c.post("/api/payments/reserve", json={}).status_code, 403)
        self.assertEqual(bank_c.post("/api/sync/payer", json={"records": []}).status_code, 403)
        self.assertEqual(bank_c.post("/api/settlement/submit", json={}).status_code, 403)

        # Admin blocked from bank operator routes & wallet routes
        self.assertEqual(admin_c.get("/api/bank/overview").status_code, 403)
        self.assertEqual(admin_c.post("/api/bank/settlement/process").status_code, 403)
        self.assertEqual(admin_c.post("/api/wallet/balance", json={"upi_pin": "1234"}).status_code, 403)

        # Bank operator & admin hidden from public recipients and merchant lookup
        pub_vpas = {u["vpa"] for u in sender_c.get("/api/auth/users/public").get_json()["users"]}
        self.assertNotIn("bank@airupi", pub_vpas)
        self.assertNotIn("admin@airupi", pub_vpas)
        self.assertEqual(sender_c.get("/api/merchants/lookup?vpa=bank@airupi").status_code, 404)

    def test_02_merchant_approval_suspend_flag_password_and_login_lockout(self):
        # Register customer
        cust_c = server.app.test_client()
        r = cust_c.post("/api/auth/register", json={"name": "Shop Owner", "username": "shopowner", "password": "password123", "upi_pin": "1234"})
        self.assertEqual(r.status_code, 201)
        uid = r.get_json()["user"]["id"]

        # Submit merchant upgrade request
        req_r = cust_c.post("/api/merchant/request", json={"business_name": "Sun Bakery", "reason": "Offline POS"})
        self.assertEqual(req_r.status_code, 201)
        req_id = req_r.get_json()["request"]["id"]
        # Duplicate pending request blocked
        self.assertEqual(cust_c.post("/api/merchant/request", json={"business_name": "Sun Bakery"}).status_code, 409)

        # Admin reviews & approves merchant request
        admin_c, _ = self.login("admin", "admin123")
        self.assertEqual(len(admin_c.get("/api/admin/merchant-requests").get_json()["requests"]), 1)
        appr = admin_c.post(f"/api/admin/merchant-requests/{req_id}/review", json={"decision": "approved"})
        self.assertEqual(appr.status_code, 200)
        self.assertEqual(cust_c.get("/api/auth/me").get_json()["user"]["role"], "merchant")

        # Admin flags & suspends account -> session invalidated & login blocked
        self.assertEqual(admin_c.post(f"/api/admin/users/{uid}/flag", json={"is_flagged": True, "reason": "Audit check"}).status_code, 200)
        self.assertEqual(admin_c.post(f"/api/admin/users/{uid}/status", json={"account_status": "suspended"}).status_code, 200)
        self.assertEqual(cust_c.get("/api/auth/me").status_code, 401)
        _, susp_login = self.login("shopowner", "password123")
        self.assertEqual(susp_login.status_code, 403)

        # Reactivate & rotate password
        self.assertEqual(admin_c.post(f"/api/admin/users/{uid}/status", json={"account_status": "active"}).status_code, 200)
        cust_c2, ok_login = self.login("shopowner", "password123")
        self.assertEqual(ok_login.status_code, 200)
        self.assertEqual(cust_c2.post("/api/auth/change-password", json={"current_password": "wrong", "new_password": "newpassword456"}).status_code, 403)
        self.assertEqual(cust_c2.post("/api/auth/change-password", json={"current_password": "password123", "new_password": "newpassword456"}).status_code, 200)
        _, old_try = self.login("shopowner", "password123")
        self.assertEqual(old_try.status_code, 401)
        _, new_try = self.login("shopowner", "newpassword456")
        self.assertEqual(new_try.status_code, 200)

        # Login lockout MUST block correct password once 10 failures reached
        c_lock = server.app.test_client()
        for _ in range(10):
            c_lock.post("/api/auth/login", json={"username": "sender", "password": "wrongpassword"})
        locked_valid = c_lock.post("/api/auth/login", json={"username": "sender", "password": "sender123"})
        self.assertEqual(locked_valid.status_code, 429)

    def test_03_legacy_v1_disabled_flag(self):
        prev_v1 = server.ALLOW_LEGACY_V1
        try:
            server.ALLOW_LEGACY_V1 = False
            priv = Ed25519PrivateKey.generate()
            pub_b64 = base64.b64encode(priv.public_key().public_bytes_raw()).decode()
            now = int(time.time())
            sig_b64 = base64.b64encode(priv.sign(f"sender@airupi|merchant@airupi|100|1|{now}".encode())).decode()
            with self.assertRaisesRegex(ValueError, "legacy v1"):
                server.validate({"v": "1", "payer": "sender@airupi", "payee": "merchant@airupi", "amt": 100, "n": 1, "t": now, "pub": pub_b64, "sig": sig_b64})
        finally:
            server.ALLOW_LEGACY_V1 = prev_v1


class MultiRoleUiAndThemeBrowserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db_path = os.path.join(cls.tmp.name, "rbac_ui_browser.db")
        cls.port = find_free_port()
        cls.base_url = f"http://127.0.0.1:{cls.port}"

        env = os.environ.copy()
        env["AIRUPI_SYNC_DB"] = cls.db_path
        env["AIRUPI_SECRET_KEY"] = secrets.token_hex(32)
        env["AIRUPI_DEMO_ACCOUNTS"] = "1"
        env["AIRUPI_REG_RATE_LIMIT"] = "200"
        cls.log_path = os.path.join(cls.tmp.name, "flask_ui.log")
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
            raise RuntimeError("Isolated UI server failed to start")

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
        page.click("#userPill")
        page.click("#authTabBtnLogin")
        page.fill("#loginUsername", username)
        page.fill("#loginPassword", password)
        page.click("#authFormLogin button[type='submit']")
        page.wait_for_function("() => document.getElementById('accountModal')?.classList.contains('hidden')", timeout=15000)
        page.wait_for_timeout(300)

    def ui_logout(self, page):
        page.click("button[data-v='profile']")
        page.click("#profileSignOutBtn")
        page.wait_for_function("() => !document.getElementById('accountModal')?.classList.contains('hidden')", timeout=10000)

    def test_theme_roles_dashboards_and_responsive_layouts(self):
        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch(channel="chrome", headless=True)
            except Exception:
                browser = pw.chromium.launch(headless=True)
            try:
                ctx = browser.new_context(viewport={"width": 390, "height": 844}, color_scheme="dark")
                page = ctx.new_page()
                errors = []
                page.on("pageerror", lambda e: errors.append(str(e)))

                page.goto(self.base_url + "/", wait_until="domcontentloaded")
                page.wait_for_function("() => window.__airupiReady === true", timeout=10000)

                # Signed-out welcome card visible + no DEV-INIT + guest Send/Receive buttons prompt sign-in!
                self.assertTrue(page.locator("#signedOutLandingCard").is_visible())
                self.assertNotIn("DEV-INIT", page.locator("body").inner_text())
                self.assertEqual(page.locator("#heroBalance").inner_text().strip(), "₹ ••••••")
                self.assertEqual(page.locator("#bottomNav button:visible").count(), 3)
                self.assertEqual(page.locator("#homeTxList").count(), 0)
                self.assertEqual(page.locator("#btnResetLocalView").count(), 0)
                self.assertEqual(page.locator("#recipientPillContainer").count(), 0)
                # Guest clicking Send Money & Receive Money opens Sign In modal cleanly
                page.click("#homeSendBtn")
                self.assertTrue(page.locator("#accountModal").is_visible())
                page.click("#closeAuthModalBtn")
                page.click("#homeReceiveBtn")
                self.assertTrue(page.locator("#accountModal").is_visible())
                page.click("#closeAuthModalBtn")

                page.click("#landingSignInBtn")
                self.assertEqual(page.locator("#loginPassword").get_attribute("type"), "password")
                page.click("[data-toggle-pwd='loginPassword']")
                self.assertEqual(page.locator("#loginPassword").get_attribute("type"), "text")
                page.click("[data-toggle-pwd='loginPassword']")
                page.click("#authTabBtnRegister")
                page.fill("#regName", "Mismatch Test")
                page.fill("#regUsername", "mismatchu")
                page.fill("#regPassword", "password123")
                page.fill("#regPasswordConfirm", "different123")
                page.click("#btnRegisterSubmit")
                self.assertIn("do not match", page.locator("#regErrorMsg").inner_text())
                page.click("#closeAuthModalBtn")

                # 3-mode theme persistence across reload & logout/login (Light -> Dark -> System)
                page.click("button[data-v='profile']")
                page.click("#themeSegLight")
                self.assertEqual(page.evaluate("() => document.documentElement.dataset.t"), "l")
                page.reload(wait_until="domcontentloaded")
                page.wait_for_function("() => window.__airupiReady === true", timeout=10000)
                self.assertEqual(page.evaluate("() => document.documentElement.dataset.t"), "l")
                self.assertEqual(page.evaluate("() => document.documentElement.dataset.themePref"), "l")

                # Switch to dark mode & verify persistence across login/logout
                page.click("button[data-v='profile']")
                page.click("#themeSegDark")
                self.assertEqual(page.evaluate("() => document.documentElement.dataset.t"), "d")

                # 3-language selector (English -> తెలుగు -> हिन्दी -> reload persistence -> English)
                page.click("button[data-v='profile']")
                page.click("#langSegTe")
                self.assertEqual(page.evaluate("() => document.documentElement.lang"), "te")
                self.assertEqual(page.locator("button[data-v='home']").inner_text().strip().split("\n")[-1], "హోమ్")
                page.reload(wait_until="domcontentloaded")
                page.wait_for_function("() => window.__airupiReady === true", timeout=10000)
                self.assertEqual(page.evaluate("() => document.documentElement.lang"), "te")
                self.assertEqual(page.locator("#homeSendBtn").inner_text().strip(), "డబ్బు పంపండి")
                page.click("button[data-v='profile']")
                page.click("#langSegHi")
                self.assertEqual(page.evaluate("() => document.documentElement.lang"), "hi")
                self.assertEqual(page.locator("#homeSendBtn").inner_text().strip(), "पैसे भेजें")
                page.click("#langSegEn")
                self.assertEqual(page.evaluate("() => document.documentElement.lang"), "en")

                # Customer login -> strictly 3 nav items, Home buttons work, masked balance ₹ ••••••,
                # History filters & search, friendly Account security copy, submit merchant request
                self.ui_login(page, "sender", "sender123")
                self.assertTrue(page.locator("#v-home").is_visible())
                self.assertEqual(page.locator("#bottomNav button:visible").count(), 3)
                self.assertEqual(page.locator("#heroBalance").inner_text().strip(), "₹ ••••••")
                self.assertIn("Hello,", page.locator("#homeGreeting").inner_text())
                self.assertNotIn("Balance Hidden", page.locator("body").inner_text())
                self.assertNotIn("DEV-INIT", page.locator("body").inner_text())
                # Verify Home Send Money & Receive Money navigate cleanly
                page.click("#homeSendBtn")
                self.assertTrue(page.locator("#v-send").is_visible())
                self.assertTrue(page.locator("#btnSendScanQr").is_visible())
                page.click("#btnSendScanQr")
                self.assertTrue(page.locator("#v-scan").is_visible())
                self.assertTrue(page.locator("#btnScanManualFallback").is_visible())
                page.click("#btnScanManualFallback")
                self.assertTrue(page.locator("#v-send").is_visible())
                page.click("button[data-v='home']")
                page.click("#homeReceiveBtn")
                self.assertTrue(page.locator("#v-receive").is_visible())
                # Friendly Account security copy after reload
                page.reload(wait_until="domcontentloaded")
                page.wait_for_function("() => window.__airupiReady === true", timeout=10000)
                page.click("#homeSendBtn")
                page.wait_for_timeout(200)
                self.assertIn("Account security", page.locator("#signingKeyStatusBanner").inner_text())
                self.assertNotIn("Signing Key Locked", page.locator("#signingKeyStatusBanner").inner_text())
                page.click("button[data-v='hist']")
                page.fill("#histSearch", "nonexistent-xyz")
                page.fill("#histSearch", "")
                page.click("#hfPending")
                page.click("#hfIssues")
                page.click("#hfAll")
                page.click("button[data-v='profile']")
                self.assertEqual(page.evaluate("() => document.documentElement.dataset.t"), "d")
                page.fill("#mreqBizName", "Aarav Mart")
                page.click("#btnSubmitMerchantReq")
                page.wait_for_function("() => document.getElementById('mreqMsg')?.textContent.includes('submitted')", timeout=5000)
                self.ui_logout(page)
                self.assertEqual(page.evaluate("() => document.documentElement.dataset.t"), "d")

                # Merchant login -> dedicated Merchant Dashboard + Dynamic Amount QR + pixel jsQR roundtrip
                page.click("#closeAuthModalBtn")
                self.ui_login(page, "merchant", "merchant123")
                self.assertTrue(page.locator("#v-merchant").is_visible())
                self.assertEqual(page.locator("#merchantDashBal").inner_text().strip(), "₹ ••••••")
                self.assertFalse(page.locator("#navSendBtn").is_visible())
                self.assertFalse(page.locator("#navAdminBtn").is_visible())
                self.assertFalse(page.locator("#navBankBtn").is_visible())
                page.click("#btnMerchShowReceive")
                self.assertTrue(page.locator("#v-receive").is_visible())
                page.click("#qrModeDynamic")
                self.assertTrue(page.locator("#dynQrPanel").is_visible())
                page.fill("#dynQrAmount", "275")
                page.fill("#dynQrNote", "Chai")
                page.click("#btnGenerateDynQr")
                page.wait_for_function("() => !document.getElementById('dynQrMeta')?.classList.contains('hidden')", timeout=5000)
                dyn_ref = page.locator("#dynQrRef").inner_text().strip()
                self.assertIn("REF-", dyn_ref)
                self.assertIn("Expires", page.locator("#dynQrExpiryBadge").inner_text())
                dyn_uri = page.evaluate("""async () => {
                    const box = document.getElementById('staticReceiveQr');
                    const canvas = box.querySelector('canvas');
                    const img = box.querySelector('img');
                    let dataCanvas = canvas;
                    if (!dataCanvas && img) {
                        const c = document.createElement('canvas');
                        c.width = img.naturalWidth || 228;
                        c.height = img.naturalHeight || 228;
                        c.getContext('2d').drawImage(img, 0, 0, c.width, c.height);
                        dataCanvas = c;
                    }
                    const ctx = dataCanvas.getContext('2d');
                    const id = ctx.getImageData(0, 0, dataCanvas.width, dataCanvas.height);
                    const res = window.jsQR(id.data, dataCanvas.width, dataCanvas.height, { inversionAttempts: 'attemptBoth' });
                    return res ? res.data : null;
                }""")
                self.assertIsNotNone(dyn_uri)
                self.assertTrue(dyn_uri.startswith("upi://pay?pa=merchant%40airupi"))
                self.assertIn("am=275", dyn_uri)
                # Merchant scanning own QR -> self-payment rejected
                page.evaluate("() => window.navGo('scan')")
                page.evaluate("(u) => window.processScannedQr(u)", dyn_uri)
                page.wait_for_timeout(150)
                self.assertIn("SELF-PAYMENT", page.locator("#verdictBanner").inner_text())
                self.ui_logout(page)

                # Customer scans dynamic merchant QR -> populates Send Money without auto-paying, rejects expired & malformed QRs
                page.click("#closeAuthModalBtn")
                self.ui_login(page, "sender", "sender123")
                page.evaluate("() => window.navGo('scan')")
                page.evaluate("(u) => window.processScannedQr(u)", dyn_uri)
                page.wait_for_function("() => !document.getElementById('v-send').classList.contains('hidden')", timeout=5000)
                self.assertEqual(page.locator("#sendRecipient").input_value(), "merchant@airupi")
                self.assertEqual(page.locator("#sendAmount").input_value(), "275")
                self.assertIn("Chai", page.locator("#sendNote").input_value())
                self.assertIn("REF-", page.locator("#sendNote").input_value())
                # Expired QR rejected cleanly
                expired_uri = "upi://pay?pa=merchant%40airupi&am=100&exp=1700000000"
                page.evaluate("() => window.navGo('scan')")
                page.evaluate("(u) => window.processScannedQr(u)", expired_uri)
                page.wait_for_timeout(150)
                self.assertIn("EXPIRED", page.locator("#verdictBanner").inner_text())
                # Malformed upi://pay QR rejected cleanly
                page.evaluate("() => window.navGo('scan')")
                page.evaluate("(u) => window.processScannedQr(u)", "upi://pay?pa=bad%20vpa!&am=-5")
                page.wait_for_timeout(150)
                self.assertIn("INVALID", page.locator("#verdictBanner").inner_text())
                # Duplicate scan lock stays engaged without re-opening/mutating
                page.evaluate("(u) => window.processScannedQr(u)", dyn_uri)
                page.wait_for_timeout(100)
                self.assertFalse(page.locator("#v-send").is_visible())
                # Verify camera cleanup on nav away with a real stubbed MediaStream track
                stopped = page.evaluate("""async () => {
                    let stoppedCount = 0;
                    const fakeTrack = { stop: () => { stoppedCount += 1; } };
                    const fakeStream = { getTracks: () => [fakeTrack] };
                    const origGUM = navigator.mediaDevices ? navigator.mediaDevices.getUserMedia : null;
                    if (!navigator.mediaDevices) {
                        Object.defineProperty(navigator, 'mediaDevices', { value: {}, configurable: true });
                    }
                    navigator.mediaDevices.getUserMedia = async () => fakeStream;
                    try {
                        window.navGo('scan');
                        document.getElementById('btnToggleCam').click();
                        await new Promise(r => setTimeout(r, 150));
                        window.navGo('home');
                        await new Promise(r => setTimeout(r, 100));
                        return stoppedCount >= 1;
                    } finally {
                        if (origGUM) navigator.mediaDevices.getUserMedia = origGUM;
                    }
                }""")
                self.assertTrue(stopped, "Camera MediaStream track.stop() must be called when leaving scanner")
                self.ui_logout(page)

                # Bank operator login -> Simulated Demo Bank Console (all 5 tabs + queue run)
                page.click("#closeAuthModalBtn")
                self.ui_login(page, "bank", "bank123")
                self.assertTrue(page.locator("#v-bank").is_visible())
                self.assertIn("SIMULATED DEMO BANK", page.locator("#v-bank").inner_text())
                for tab in ("queue", "txs", "recon", "audit", "overview"):
                    page.click(f"[data-bank-tab='{tab}']")
                    self.assertTrue(page.locator(f"#bankTab-{tab}").is_visible())
                page.click("#btnBankProcessQueue")
                page.wait_for_function("() => document.getElementById('bankActionMsg')?.textContent.includes('processed')", timeout=5000)
                self.ui_logout(page)

                # Admin login -> Admin Console (all 6 tabs + approve merchant request in UI)
                page.click("#closeAuthModalBtn")
                self.ui_login(page, "admin", "admin123")
                self.assertTrue(page.locator("#v-admin").is_visible())
                for tab in ("users", "merchants", "txs", "security", "settings", "overview"):
                    page.click(f"[data-admin-tab='{tab}']")
                    self.assertTrue(page.locator(f"#adminTab-{tab}").is_visible())
                page.click("[data-admin-tab='merchants']")
                page.wait_for_function("() => document.getElementById('adminMerchantReqTable')?.innerText.includes('Aarav Mart')", timeout=5000)
                page.locator("#adminMerchantReqTable button", has_text="Approve").first.click()
                page.wait_for_function("() => document.getElementById('adminMerchantReqTable')?.innerText.includes('APPROVED')", timeout=5000)

                # Responsive check across mobile, tablet, desktop in both Dark & Light modes
                for theme_btn in ("#themeSegDark", "#themeSegLight"):
                    page.click("button[data-v='profile']")
                    page.click(theme_btn)
                    page.click("button[data-v='admin']")
                    for vp in ({"width": 320, "height": 700}, {"width": 390, "height": 844}, {"width": 768, "height": 1024}, {"width": 1280, "height": 800}):
                        page.set_viewport_size(vp)
                        page.wait_for_timeout(120)
                        overflow = page.evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
                        self.assertLessEqual(overflow, 1, f"Horizontal overflow {overflow}px at {vp} theme={theme_btn}")

                self.assertEqual(errors, [], f"Unexpected browser page errors: {errors}")
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
